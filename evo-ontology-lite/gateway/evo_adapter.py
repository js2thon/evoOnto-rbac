# SPDX-License-Identifier: Apache-2.0
"""EvoOntology workspace adapter with per-caller RBAC filtering and evolution isolation."""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .construction_engine import build_ontology_from_schema
from .evolution_rules import (
    propose_from_trajectories,
    validate_candidate_against_ontology,
)
from .ontology_guard import (
    CallerContext,
    UserDataPolicy,
    _table_key_matches,
    is_sensitive_column_name,
)
from .reasoning_engine import (
    check_consistency as run_consistency_check,
    find_paths as run_find_paths,
    reason_over_ontology as run_reasoning,
)

VERSION_FILES = (
    "terms.json",
    "mappings.json",
    "relations.json",
    "constraints.json",
    "evidence.json",
)

_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")


def _tokenize(text: str) -> set[str]:
    normalized = str(text or "").lower().replace("_", " ")
    tokens: set[str] = set()
    for raw in re.findall(r"\w+", normalized, flags=re.UNICODE):
        if len(raw) <= 1:
            continue
        if re.fullmatch(r"[a-z0-9]+", raw):
            tok = raw
            if len(tok) > 4 and tok.endswith("ies"):
                tok = tok[:-3] + "y"
            elif len(tok) > 3 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
                tok = tok[:-1]
            tokens.add(tok)
        else:
            tokens.add(raw)
            for run in re.findall(r"[\u4e00-\u9fff]+", raw):
                if len(run) <= 2:
                    tokens.add(run)
                else:
                    for i in range(len(run) - 1):
                        tokens.add(run[i : i + 2])
            for ascii_tok in re.findall(r"[a-z0-9]{2,}", raw):
                tokens.add(ascii_tok)
    return tokens


def _matches_trigger_keywords(constraint: dict[str, Any], query_low: str, q_tokens: set[str]) -> bool:
    for kw in constraint.get("trigger_keywords") or []:
        kw_low = str(kw or "").strip().lower()
        if not kw_low:
            continue
        if kw_low in query_low:
            return True
        if _tokenize(kw_low) & q_tokens:
            return True
    return False


class GuardedEvoOntology:
    """Loads a real EvoOntology versioned workspace and enforces per-user RBAC filtering.

    Compatible with ``ruc-datalab/EvoOntology`` v1.1.0 disk layout:
      ``<workspace>/active.json``
      ``<workspace>/versions/<v>/{terms,mappings,relations,constraints,evidence}.json``

    Evolution isolation:
      User queries NEVER mutate the active ontology directly. Candidate edits are staged
      under ``<workspace>/evolution_proposals/`` (sanitized of sensitive results) and only
      an admin can publish a new version ``vN+1``.
    """

    def __init__(self, workspace_path: str | Path) -> None:
        self.workspace = Path(workspace_path).resolve()
        self.proposals_dir = self.workspace / "evolution_proposals"
        self.trajectories_dir = self.workspace / "sanitized_trajectories"
        self._lock = threading.Lock()

    def active_version(self) -> str:
        active_file = self.workspace / "active.json"
        if not active_file.is_file():
            return "uninitialized"
        data = json.loads(active_file.read_text(encoding="utf-8"))
        return str(data.get("active_version") or data.get("version") or "uninitialized")

    def _safe_version(self, version: str | None) -> str:
        ver = (version or self.active_version()).strip()
        if ver == "uninitialized":
            return ver
        if not _SAFE_VERSION_RE.match(ver) or ".." in ver:
            raise ValueError(f"Invalid ontology version identifier: {ver!r}")
        return ver

    def load_records(self, version: str | None = None) -> tuple[str, dict[str, list[dict[str, Any]]]]:
        ver = self._safe_version(version)
        if ver == "uninitialized":
            return ver, {name[:-5]: [] for name in VERSION_FILES}
        vdir = (self.workspace / "versions" / ver).resolve()
        if not str(vdir).startswith(str(self.workspace) + "/"):
            raise ValueError("Ontology version path escapes workspace")
        records: dict[str, list[dict[str, Any]]] = {}
        for fname in VERSION_FILES:
            fpath = vdir / fname
            records[fname[:-5]] = json.loads(fpath.read_text(encoding="utf-8")) if fpath.is_file() else []
        return ver, records

    def _filter_records(
        self,
        records: dict[str, list[dict[str, Any]]],
        policy: UserDataPolicy,
        *,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> tuple[dict[str, list[dict[str, Any]]], int]:
        """Strip unauthorized mappings, terms, relations, constraints, and evidence."""
        if policy.is_admin_bypass:
            return records, 0

        hidden_count = 0
        # Map each term to its mapped physical table domain (explicit tableBindings first, then majority)
        tbl_dom_stats: dict[str, tuple[dict[str, int], dict[str, int]]] = {}
        for m in records.get("mappings", []):
            tid = str(m.get("term_id") or m.get("target_term") or "").strip()
            tbl_raw = str(m.get("table") or "").strip().lower()
            if not tid or not tbl_raw:
                continue
            dom = policy.resolve_table_domain(tbl_raw)
            if not dom:
                continue
            is_explicit_tbl = any(
                v and _table_key_matches(tbl_raw, k)
                for k, v in (policy.table_domains or {}).items()
            )
            exp_map, inf_map = tbl_dom_stats.setdefault(tid, ({}, {}))
            target_map = exp_map if is_explicit_tbl else inf_map
            target_map[dom] = target_map.get(dom, 0) + 1

        def _top_dom(counts: dict[str, int]) -> str:
            if not counts:
                return ""
            return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

        term_domain_by_id: dict[str, str] = {}
        term_explicit_ids: set[str] = set()
        for t in records.get("terms", []):
            tid = str(t.get("id") or "").strip()
            if not tid:
                continue
            scope = str(t.get("scope") or "").strip()
            scope_fb = scope if scope and scope.lower() != "global" else ""
            exp_map, inf_map = tbl_dom_stats.get(tid, ({}, {}))
            tbl_exp = _top_dom(exp_map)
            tbl_inf = _top_dom(inf_map)
            fallback = tbl_exp or tbl_inf or scope_fb
            eff_term_domain = policy.resolve_entity_domain(tid, fallback)
            if eff_term_domain:
                term_domain_by_id[tid] = eff_term_domain
                if tbl_exp or (policy.entity_domains and tid in policy.entity_domains):
                    term_explicit_ids.add(tid)

        allowed_mappings: list[dict[str, Any]] = []
        allowed_term_ids: set[str] = set()
        blocked_term_ids: set[str] = set()
        all_term_ids_with_mapping: set[str] = set()

        for m in records.get("mappings", []):
            term_id = str(m.get("term_id") or m.get("target_term") or "")
            if term_id:
                all_term_ids_with_mapping.add(term_id)
            tbl = str(m.get("table") or "").strip().lower()
            tbl_domain = policy.resolve_table_domain(tbl)
            is_explicit_tbl = any(
                v and _table_key_matches(tbl, k)
                for k, v in (policy.table_domains or {}).items()
            )
            col = str(m.get("column") or "").strip().lower()
            dom_cands = (tbl_domain,) if (is_explicit_tbl or term_id in term_explicit_ids) else (tbl_domain, term_domain_by_id.get(term_id, ""))
            if policy.is_domain_denied(*dom_cands):
                hidden_count += 1
                continue
            if term_id and policy.is_entity_denied(term_id):
                hidden_count += 1
                continue
            if not tbl or not policy.is_table_allowed(tbl):
                hidden_count += 1
                continue
            prop_key = f"{term_id}.{col}" if term_id and col else ""
            map_id = str(m.get("id") or "").strip()
            prop_mode = policy.property_mode(prop_key) if prop_key else "allow"
            if prop_mode == "allow" and map_id:
                prop_mode = policy.property_mode(map_id)
            if prop_mode == "deny":
                hidden_count += 1
                continue
            if col and hide_denied_columns and policy.column_mode(tbl, col) == "deny":
                hidden_count += 1
                continue

            m_copy = dict(m)
            mode = policy.column_mode(tbl, col) if col else "allow"
            if mode == "mask" or prop_mode == "mask":
                m_copy["masked_for_user"] = True
                m_copy.pop("sample_values", None)
            elif disable_sensitive_samples and col and is_sensitive_column_name(col):
                m_copy.pop("sample_values", None)
            allowed_mappings.append(m_copy)
            if term_id:
                allowed_term_ids.add(term_id)

        blocked_term_ids = all_term_ids_with_mapping - allowed_term_ids

        allowed_terms: list[dict[str, Any]] = []
        allowed_evidence_refs: set[str] = set()
        for t in records.get("terms", []):
            tid = str(t.get("id") or "")
            scope = str(t.get("scope") or "").strip()
            is_unmapped = tid not in all_term_ids_with_mapping
            is_global = scope.lower() == "global"
            eff_term_dom = term_domain_by_id.get(tid) or ("" if is_global else scope)
            if (
                (eff_term_dom and policy.is_domain_denied(eff_term_dom))
                or (tid and policy.is_entity_denied(tid))
                or tid in blocked_term_ids
                or (is_unmapped and not is_global)
            ):
                hidden_count += 1
                continue
            allowed_terms.append(dict(t))
            for ref in t.get("evidence_refs") or t.get("evidence") or []:
                allowed_evidence_refs.add(str(ref))

        for m in allowed_mappings:
            for ref in m.get("evidence_refs") or []:
                allowed_evidence_refs.add(str(ref))
            validation = m.get("validation")
            if isinstance(validation, dict):
                for ref in validation.get("evidence") or []:
                    allowed_evidence_refs.add(str(ref))

        valid_term_ids = {str(t.get("id")) for t in allowed_terms}

        allowed_relations = [
            dict(r)
            for r in records.get("relations", [])
            if not policy.is_relation_denied(str(r.get("id") or ""))
            and str(r.get("source") or r.get("from_term") or "") in valid_term_ids
            and str(r.get("target") or r.get("to_term") or "") in valid_term_ids
        ]
        hidden_count += len(records.get("relations", [])) - len(allowed_relations)

        allowed_constraints = [
            dict(c)
            for c in records.get("constraints", [])
            if (
                not (str(c.get("scope") or "").strip() and policy.is_domain_denied(str(c.get("scope") or "").strip()))
                and (
                    (bool(c.get("target")) and str(c.get("target")) in valid_term_ids)
                    or (
                        not c.get("target")
                        and (
                            str(c.get("scope") or "").strip().lower() == "global"
                            or str(c.get("constraint_type") or "").strip().lower() == "security"
                        )
                    )
                )
            )
        ]
        hidden_count += len(records.get("constraints", [])) - len(allowed_constraints)

        # Strip evidence entries belonging to denied items AND redact raw query result previews
        allowed_evidence: list[dict[str, Any]] = []
        for ev in records.get("evidence", []):
            if str(ev.get("id")) not in allowed_evidence_refs:
                hidden_count += 1
                continue
            ev_copy = dict(ev)
            if disable_sensitive_samples:
                ev_copy["result"] = "[redacted_for_policy]"
            allowed_evidence.append(ev_copy)

        return (
            {
                "terms": allowed_terms,
                "mappings": allowed_mappings,
                "relations": allowed_relations,
                "constraints": allowed_constraints,
                "evidence": allowed_evidence,
            },
            hidden_count,
        )

    def list_versions(self) -> list[str]:
        vroot = self.workspace / "versions"
        if not vroot.is_dir():
            return []
        vers = [d.name for d in vroot.iterdir() if d.is_dir() and _SAFE_VERSION_RE.match(d.name)]
        def _sort_key(v: str) -> tuple[int, int, str]:
            m = re.match(r"^v(\d+)$", v)
            return (0, -int(m.group(1)), v) if m else (1, 0, v)
        return sorted(vers, key=_sort_key)

    def workspace_snapshot(
        self,
        policy: UserDataPolicy,
        *,
        version: str | None = None,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> dict[str, Any]:
        ver, raw = self.load_records(version)
        filtered, hidden = self._filter_records(
            raw,
            policy,
            hide_denied_columns=hide_denied_columns,
            disable_sensitive_samples=disable_sensitive_samples,
        )
        return {
            "version": ver,
            "available_versions": self.list_versions(),
            **filtered,
            "counts": {k: len(v) for k, v in filtered.items()},
            "hidden_items_for_caller": hidden,
            "source": "evo_gateway",
        }

    def manifest(self, policy: UserDataPolicy, *, hide_denied_columns: bool = True) -> dict[str, Any]:
        ver, raw = self.load_records()
        filtered, hidden = self._filter_records(raw, policy, hide_denied_columns=hide_denied_columns)
        return {
            "version": ver,
            "available_versions": self.list_versions(),
            "counts": {k: len(v) for k, v in filtered.items()},
            "hidden_items_for_caller": hidden,
            "tools": [
                "browse_semantics",
                "resolve_semantics",
                "reason_over_ontology",
                "check_consistency",
                "find_ontology_paths",
                "execute_sql",
                "get_my_permissions",
            ],
            "source": "evo_gateway",
        }

    def browse_semantics(
        self,
        query: str,
        policy: UserDataPolicy,
        *,
        kind: str = "all",
        limit: int = 12,
        version: str | None = None,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> dict[str, Any]:
        ver, raw = self.load_records(version)
        filtered, hidden = self._filter_records(
            raw,
            policy,
            hide_denied_columns=hide_denied_columns,
            disable_sensitive_samples=disable_sensitive_samples,
        )
        query_low = str(query or "").strip().lower()
        q_tokens = _tokenize(query)
        max_items = max(1, min(int(limit), 24))
        families = (
            [f"{kind}s"] if kind in ("term", "mapping", "relation", "constraint") else ["terms", "mappings", "relations", "constraints"]
        )

        scored: list[tuple[int, str, dict[str, Any]]] = []
        for fam in families:
            for item in filtered.get(fam, []):
                haystack = json.dumps(item, ensure_ascii=False).lower()
                i_tokens = _tokenize(haystack)
                if q_tokens:
                    score = len(q_tokens & i_tokens)
                    if query_low and query_low in haystack:
                        score += 2
                else:
                    score = 1
                if not q_tokens or score > 0 or (query_low and query_low in haystack):
                    scored.append((score, fam[:-1], item))

        scored.sort(key=lambda pair: (-pair[0], str(pair[2].get("id", ""))))
        top_pairs = scored[:max_items]
        results = [{"kind": k, **item} for _, k, item in top_pairs]

        # Graph closure: pull connected mappings, relations, and constraints
        seed_term_ids: set[str] = set()
        for _, kind_name, item in top_pairs:
            if kind_name == "term":
                tid = str(item.get("id") or "").strip()
                if tid:
                    seed_term_ids.add(tid)
            elif kind_name == "mapping":
                tid = str(item.get("term_id") or item.get("target_term") or "").strip()
                if tid:
                    seed_term_ids.add(tid)
            elif kind_name == "relation":
                src = str(item.get("source") or "").strip()
                dst = str(item.get("target") or "").strip()
                if src:
                    seed_term_ids.add(src)
                if dst:
                    seed_term_ids.add(dst)
            elif kind_name == "constraint":
                tgt = str(item.get("target") or "").strip()
                if tgt:
                    seed_term_ids.add(tgt)

        closure = {
            "terms": [t for t in filtered["terms"] if str(t.get("id") or "").strip() in seed_term_ids],
            "mappings": [
                m
                for m in filtered["mappings"]
                if str(m.get("term_id") or m.get("target_term") or "").strip() in seed_term_ids
            ],
            "relations": [
                r
                for r in filtered["relations"]
                if str(r.get("source") or "").strip() in seed_term_ids
                or str(r.get("target") or "").strip() in seed_term_ids
            ],
            "constraints": [
                c
                for c in filtered["constraints"]
                if (
                    (str(c.get("target") or "").strip() in seed_term_ids and bool(c.get("target")))
                    or (
                        not c.get("target")
                        and (
                            str(c.get("scope") or "").strip().lower() == "global"
                            or str(c.get("constraint_type") or "").strip().lower() == "security"
                        )
                    )
                    or (bool(query_low) and _matches_trigger_keywords(c, query_low, q_tokens))
                )
            ],
        }
        return {
            "version": ver,
            "query": query,
            "items": results,
            "closure": closure,
            "hidden_items_for_caller": hidden,
        }

    def resolve_semantics(
        self,
        mentions: list[str],
        policy: UserDataPolicy,
        *,
        context: str = "",
        version: str | None = None,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> dict[str, Any]:
        ver, raw = self.load_records(version)
        filtered, hidden = self._filter_records(
            raw,
            policy,
            hide_denied_columns=hide_denied_columns,
            disable_sensitive_samples=disable_sensitive_samples,
        )
        ctx_low = str(context or "").strip().lower()
        ctx_tokens = _tokenize(ctx_low)
        resolved: list[dict[str, Any]] = []
        for mention in mentions[:8]:
            m_low = str(mention).strip().lower()
            if not m_low:
                continue
            m_tokens = _tokenize(m_low)
            matched_terms = [
                t
                for t in filtered["terms"]
                if m_low in str(t.get("name", "")).lower()
                or m_low in str(t.get("id", "")).lower()
                or any(m_low in str(a).lower() for a in t.get("aliases") or [])
            ]
            match_mode = "exact_substring"
            if not matched_terms and m_tokens:
                match_mode = "bigram_overlap"
                ranked: list[tuple[int, dict[str, Any]]] = []
                for t in filtered["terms"]:
                    hay = " ".join(
                        [
                            str(t.get("name") or ""),
                            str(t.get("id") or ""),
                            str(t.get("definition") or ""),
                            *[str(a) for a in t.get("aliases") or []],
                        ]
                    ).lower()
                    overlap = len(m_tokens & _tokenize(hay))
                    if overlap > 0:
                        ranked.append((overlap, t))
                ranked.sort(key=lambda pair: -pair[0])
                matched_terms = [item for _, item in ranked[:5]]

            term_ids = {str(t.get("id")) for t in matched_terms}
            combined_low = f"{m_low} {ctx_low}".strip()
            combined_tokens = m_tokens | ctx_tokens
            mappings = [
                m
                for m in filtered["mappings"]
                if str(m.get("term_id") or m.get("target_term") or "") in term_ids
            ]
            relations = [
                r
                for r in filtered["relations"]
                if str(r.get("source")) in term_ids or str(r.get("target")) in term_ids
            ]
            constraints = [
                c
                for c in filtered["constraints"]
                if (
                    (bool(c.get("target")) and str(c.get("target")) in term_ids)
                    or (
                        not c.get("target")
                        and (
                            str(c.get("scope") or "").strip().lower() == "global"
                            or str(c.get("constraint_type") or "").strip().lower() == "security"
                        )
                    )
                    or _matches_trigger_keywords(c, combined_low, combined_tokens)
                )
            ]
            resolved.append(
                {
                    "mention": mention,
                    "match_mode": match_mode,
                    "terms": matched_terms,
                    "mappings": mappings,
                    "relations": relations,
                    "constraints": constraints,
                }
            )
        return {
            "version": ver,
            "context": context,
            "resolved": resolved,
            "hidden_items_for_caller": hidden,
        }

    # --- Permission-aware Reasoning Engine ---

    def consistency_check(
        self,
        policy: UserDataPolicy,
        *,
        version: str | None = None,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> dict[str, Any]:
        ver, raw = self.load_records(version)
        filtered, hidden = self._filter_records(
            raw,
            policy,
            hide_denied_columns=hide_denied_columns,
            disable_sensitive_samples=disable_sensitive_samples,
        )
        res = run_consistency_check(filtered)
        res["version"] = ver
        res["hidden_items_for_caller"] = hidden
        return res

    def find_paths(
        self,
        source: str,
        target: str,
        policy: UserDataPolicy,
        *,
        max_hops: int = 4,
        version: str | None = None,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> dict[str, Any]:
        ver, raw = self.load_records(version)
        filtered, hidden = self._filter_records(
            raw,
            policy,
            hide_denied_columns=hide_denied_columns,
            disable_sensitive_samples=disable_sensitive_samples,
        )
        res = run_find_paths(filtered, source, target, max_hops=max_hops)
        res["version"] = ver
        res["hidden_items_for_caller"] = hidden
        return res

    def reason_over_ontology(
        self,
        query: str,
        policy: UserDataPolicy,
        *,
        source: str = "",
        target: str = "",
        facts: list[str] | dict[str, Any] | None = None,
        include_consistency: bool = True,
        max_hops: int = 4,
        version: str | None = None,
        hide_denied_columns: bool = True,
        disable_sensitive_samples: bool = True,
    ) -> dict[str, Any]:
        ver, raw = self.load_records(version)
        filtered, hidden = self._filter_records(
            raw,
            policy,
            hide_denied_columns=hide_denied_columns,
            disable_sensitive_samples=disable_sensitive_samples,
        )
        res = run_reasoning(
            filtered,
            ontology_version=ver,
            query=query,
            source=source,
            target=target,
            facts=facts,
            include_consistency=include_consistency,
            max_hops=max_hops,
        )
        res["hidden_items_for_caller"] = hidden
        return res

    def switch_active_version(self, version: str, *, admin_uid: str) -> dict[str, Any]:
        """Admin-only gate: switch/rollback active.json to an existing version snapshot."""
        safe_ver = self._safe_version(version)
        if safe_ver not in self.list_versions():
            raise FileNotFoundError(f"Ontology version {safe_ver} does not exist")
        with self._lock:
            prev_ver = self.active_version()
            (self.workspace / "active.json").write_text(
                json.dumps(
                    {
                        "active_version": safe_ver,
                        "previous_version": prev_ver,
                        "switched_by": admin_uid,
                        "switched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            return {
                "previous_version": prev_ver,
                "active_version": safe_ver,
                "switched_by": admin_uid,
            }

    # --- Safe self-evolution isolation (never mutates active version automatically) ---

    def record_sanitized_trajectory(
        self,
        caller: CallerContext,
        tool_name: str,
        summary: str,
        *,
        question: str = "",
        sql: str = "",
        decision: str = "allow",
        failure_reason: str = "",
        missed_mentions: list[str] | None = None,
    ) -> None:
        """Record enriched sanitized tool-call metadata (no raw result rows or denied secrets)."""
        self.trajectories_dir.mkdir(parents=True, exist_ok=True)
        path = self.trajectories_dir / "trajectories.jsonl"
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "role": caller.role,
            "tool": tool_name,
            "decision": decision,
            "summary": summary[:240],
            "ontology_version": self.active_version(),
        }
        if question:
            entry["question"] = question[:300]
        if sql:
            entry["sql"] = sql[:800]
        if failure_reason:
            entry["failure_reason"] = failure_reason[:200]
        if missed_mentions:
            entry["missed_mentions"] = [str(m)[:60] for m in missed_mentions[:10]]
        with self._lock:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def list_sanitized_trajectories(self, limit: int = 200) -> list[dict[str, Any]]:
        path = self.trajectories_dir / "trajectories.jsonl"
        if not path.is_file():
            return []
        lines = path.read_text(encoding="utf-8").splitlines()
        out: list[dict[str, Any]] = []
        for line in reversed(lines[-max(1, min(limit, 1000)) :]):
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    def propose_evolution_from_trajectories(
        self,
        *,
        caller: CallerContext,
        min_occurrences: int = 2,
        stage: bool = True,
    ) -> dict[str, Any]:
        """Mine deterministic rule-based candidates from sanitized trajectories and optionally stage them."""
        trajectories = self.list_sanitized_trajectories(limit=500)
        _, raw = self.load_records()
        mined = propose_from_trajectories(trajectories, raw, min_occurrences=min_occurrences)
        staged_ids: list[str] = []
        if stage:
            for cand in mined["candidates"]:
                if not cand["gate"]["passed"]:
                    continue
                prop = self.stage_evolution_proposal(
                    caller=caller,
                    family=cand["family"],
                    operation=cand["operation"],
                    record=cand["record"],
                    reason=f"[规则挖掘 · 评分 {cand['gate']['score']}] {cand['reason']}",
                )
                staged_ids.append(prop["id"])
        mined["staged_proposal_ids"] = staged_ids
        return mined

    def build_from_schema(
        self,
        schema_bundle: dict[str, Any],
        *,
        caller: CallerContext,
        mode: str = "propose",
        min_confidence: float = 0.5,
        source_name: str = "schema_introspection",
    ) -> dict[str, Any]:
        """Construct an EvoOntology candidate bundle from schema metadata (propose by default; commit admin-only)."""
        _, raw = self.load_records()
        built = build_ontology_from_schema(
            schema_bundle,
            existing_records=raw,
            source_name=source_name,
            min_confidence=min_confidence,
        )
        committed = None
        staged_ids: list[str] = []
        if mode == "commit":
            if caller.role.lower() != "admin":
                raise PermissionError("Only admin can commit constructed ontology directly")
            if built["stats"]["terms"] > 0:
                committed = self.commit_bundle(built, admin_uid=caller.delegation_uid)
        elif mode == "propose":
            for fam in ("terms", "mappings", "relations", "constraints"):
                for rec in built[fam][:40]:
                    if not rec.get("id"):
                        continue
                    prop = self.stage_evolution_proposal(
                        caller=caller,
                        family=fam,
                        operation="upsert",
                        record=rec,
                        reason=f"[自动构建 · 置信度 {rec.get('confidence', 0.7)}] 来源 {source_name}",
                    )
                    staged_ids.append(prop["id"])
        self.record_sanitized_trajectory(
            caller,
            "build_from_schema",
            f"mode={mode} terms={built['stats']['terms']} relations={built['stats']['relations']}",
        )
        return {
            "bundle": built,
            "mode": mode,
            "committed": committed,
            "staged_proposal_ids": staged_ids,
        }

    def stage_evolution_proposal(
        self,
        *,
        caller: CallerContext,
        family: str,
        operation: str,
        record: dict[str, Any],
        reason: str = "",
    ) -> dict[str, Any]:
        if family not in ("terms", "mappings", "relations", "constraints"):
            raise ValueError(f"Unsupported ontology family: {family}")
        if operation not in ("upsert", "delete"):
            raise ValueError(f"Unsupported operation: {operation}")
        if not record.get("id"):
            raise ValueError("record.id is required")

        self.proposals_dir.mkdir(parents=True, exist_ok=True)
        pid = str(uuid.uuid4())
        proposal = {
            "id": pid,
            "status": "pending",
            "base_version": self.active_version(),
            "family": family,
            "operation": operation,
            "record": record,
            "reason": reason[:400],
            "proposed_by": caller.delegation_uid,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        (self.proposals_dir / f"{pid}.json").write_text(
            json.dumps(proposal, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return proposal

    def list_proposals(self) -> list[dict[str, Any]]:
        if not self.proposals_dir.is_dir():
            return []
        out = []
        for f in sorted(self.proposals_dir.glob("*.json"), reverse=True):
            try:
                out.append(json.loads(f.read_text(encoding="utf-8")))
            except Exception:
                continue
        return out

    def publish_proposal(self, proposal_id: str, *, admin_uid: str) -> dict[str, Any]:
        """Admin-only gate: applies a staged proposal and publishes ontology vN+1."""
        if not _SAFE_VERSION_RE.match(proposal_id):
            raise ValueError("Invalid proposal_id")
        pfile = (self.proposals_dir / f"{proposal_id}.json").resolve()
        if not str(pfile).startswith(str(self.proposals_dir.resolve()) + "/") or not pfile.is_file():
            raise FileNotFoundError(f"Proposal {proposal_id} not found")

        with self._lock:
            proposal = json.loads(pfile.read_text(encoding="utf-8"))
            if proposal.get("status") != "pending":
                raise ValueError(f"Proposal already {proposal.get('status')}")

            cur_ver, records = self.load_records()
            gate = validate_candidate_against_ontology(proposal, records)
            if not gate["gate"]["passed"]:
                raise ValueError(
                    f"Consistency validation gate failed: {'; '.join(gate['gate']['blockers'])}"
                )
            fam = proposal["family"]
            rec_id = str(proposal["record"]["id"])
            items = [item for item in records[fam] if str(item.get("id")) != rec_id]
            if proposal["operation"] == "upsert":
                items.append(proposal["record"])
            records[fam] = items

            next_ver = _bump_version(cur_ver)
            next_dir = self.workspace / "versions" / next_ver
            next_dir.mkdir(parents=True, exist_ok=True)
            for fname in VERSION_FILES:
                (next_dir / fname).write_text(
                    json.dumps(records[fname[:-5]], ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            (self.workspace / "active.json").write_text(
                json.dumps({"active_version": next_ver}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            proposal["status"] = "published"
            proposal["published_version"] = next_ver
            proposal["published_by"] = admin_uid
            proposal["published_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            pfile.write_text(json.dumps(proposal, ensure_ascii=False, indent=2), encoding="utf-8")
            return proposal

    def reject_proposal(self, proposal_id: str, *, admin_uid: str) -> dict[str, Any]:
        """Admin-only gate: marks a staged proposal as rejected without touching active version."""
        if not _SAFE_VERSION_RE.match(proposal_id):
            raise ValueError("Invalid proposal_id")
        pfile = (self.proposals_dir / f"{proposal_id}.json").resolve()
        if not str(pfile).startswith(str(self.proposals_dir.resolve()) + "/") or not pfile.is_file():
            raise FileNotFoundError(f"Proposal {proposal_id} not found")

        with self._lock:
            proposal = json.loads(pfile.read_text(encoding="utf-8"))
            if proposal.get("status") != "pending":
                raise ValueError(f"Proposal already {proposal.get('status')}")
            proposal["status"] = "rejected"
            proposal["rejected_by"] = admin_uid
            proposal["rejected_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            pfile.write_text(json.dumps(proposal, ensure_ascii=False, indent=2), encoding="utf-8")
            return proposal

    def diff_versions(self, base_version: str, target_version: str) -> dict[str, Any]:
        from .ontology_diff import diff_ontology_versions

        b_ver, b_rec = self.load_records(base_version)
        t_ver, t_rec = self.load_records(target_version)
        return diff_ontology_versions(b_ver, b_rec, t_ver, t_rec)

    def commit_bundle(
        self,
        bundle: dict[str, list[dict[str, Any]]],
        *,
        admin_uid: str,
        skip_validation: bool = False,
    ) -> dict[str, Any]:
        """Admin-only gate: atomically validate and merge an ontology bundle into vN+1."""
        with self._lock:
            cur_ver, records = self.load_records()
            before_errors = run_consistency_check(records)["summary"]["errors"]
            merged_counts: dict[str, int] = {}
            for fname in VERSION_FILES:
                fam = fname[:-5]
                by_id = {str(item.get("id")): item for item in records[fam] if item.get("id")}
                incoming = bundle.get(fam) or []
                count = 0
                for item in incoming:
                    rid = str(item.get("id") or "")
                    if not rid:
                        continue
                    by_id[rid] = item
                    count += 1
                records[fam] = list(by_id.values())
                merged_counts[fam] = count

            if not skip_validation:
                after_rep = run_consistency_check(records)
                new_errors = after_rep["summary"]["errors"] - before_errors
                if new_errors > 0:
                    msgs = "；".join(
                        i["message"] for i in after_rep["issues"] if i["severity"] == "error"
                    )[:300]
                    raise ValueError(f"统一写入门禁拦截：引入 {new_errors} 个新的一致性错误（{msgs}）")

            next_ver = _bump_version(cur_ver)
            next_dir = self.workspace / "versions" / next_ver
            next_dir.mkdir(parents=True, exist_ok=True)
            for fname in VERSION_FILES:
                (next_dir / fname).write_text(
                    json.dumps(records[fname[:-5]], ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            (self.workspace / "active.json").write_text(
                json.dumps({"active_version": next_ver}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            return {
                "base_version": cur_ver,
                "published_version": next_ver,
                "published_by": admin_uid,
                "merged_counts": merged_counts,
            }


def _bump_version(cur: str) -> str:
    match = re.match(r"^v(\d+)$", cur)
    if match:
        return f"v{int(match.group(1)) + 1}"
    return "v1"
