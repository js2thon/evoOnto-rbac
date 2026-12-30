# SPDX-License-Identifier: Apache-2.0
"""Rule-based trajectory mining & deterministic Validation Gate for Evolution Engine."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .reasoning_engine import check_consistency

_MAX_BOUNDED_CANDIDATES = 12


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "_", str(value or "").lower()).strip("_")[:40] or "item"


def _extract_tables(sql: str) -> list[str]:
    if not sql:
        return []
    found: list[str] = []
    for m in re.finditer(r"\b(?:from|join)\s+[`\"]?([A-Za-z_][A-Za-z0-9_$.]*)[`\"]?", sql, re.IGNORECASE):
        tbl = m.group(1).strip().lower()
        if tbl in ("select", "unnest") or tbl in found:
            continue
        found.append(tbl)
    return found


def propose_from_trajectories(
    trajectories: list[dict[str, Any]],
    records: dict[str, list[dict[str, Any]]],
    *,
    min_occurrences: int = 2,
) -> dict[str, Any]:
    """Mine deterministic candidate proposals from enriched sanitized query trajectories."""
    existing_term_names = {
        str(t.get("name") or "").strip().lower() for t in (records.get("terms") or [])
    }
    existing_term_ids = {str(t.get("id") or "").strip() for t in (records.get("terms") or [])}
    existing_rel_pairs = {
        tuple(sorted((str(r.get("source") or ""), str(r.get("target") or ""))))
        for r in (records.get("relations") or [])
    }
    table_to_term: dict[str, str] = {}
    for m in records.get("mappings") or []:
        tbl = str(m.get("table") or "").strip().lower()
        tid = str(m.get("term_id") or "").strip()
        if tbl and tid and tbl not in table_to_term:
            table_to_term[tbl] = tid

    mention_counts: Counter[str] = Counter()
    join_counts: Counter[tuple[str, str]] = Counter()
    where_counts: Counter[str] = Counter()

    for trj in trajectories:
        decision = str(trj.get("decision") or "").lower()
        q = str(trj.get("question") or trj.get("summary") or "").strip()
        sql = str(trj.get("sql") or "").strip()

        # Missed mentions / clarification / error phrases -> candidate terms
        if decision in ("error", "clarification") or "未命中" in q or "missed" in str(trj.get("failure_reason") or "").lower():
            for mention in trj.get("missed_mentions") or []:
                m_str = str(mention).strip()
                if len(m_str) >= 2 and m_str.lower() not in existing_term_names:
                    mention_counts[m_str] += 1
            if not trj.get("missed_mentions") and q:
                short = q[:24]
                if short.lower() not in existing_term_names:
                    mention_counts[short] += 1

        # Frequent multi-table JOIN pairs -> candidate relations
        tbls = _extract_tables(sql)
        if len(tbls) >= 2:
            for i in range(len(tbls) - 1):
                pair = tuple(sorted((tbls[i], tbls[i + 1])))
                join_counts[pair] += 1

        # Frequent WHERE predicates -> candidate constraints
        wm = re.search(r"\bwhere\b\s+(.+?)(?:\bgroup\s+by\b|\border\s+by\b|\blimit\b|;|$)", sql, re.IGNORECASE)
        if wm:
            for part in re.split(r"\band\b", wm.group(1), flags=re.IGNORECASE):
                cleaned = part.strip()[:80]
                if re.match(r"^[A-Za-z_][A-Za-z0-9_.]*\s*(=|!=|<>|>=|<=|>|<|is\s+not\s+null|is\s+null)", cleaned, re.IGNORECASE):
                    where_counts[cleaned] += 1

    candidates: list[dict[str, Any]] = []
    min_occ = max(1, int(min_occurrences))

    for mention, cnt in mention_counts.most_common(6):
        if cnt < min_occ:
            continue
        conf = min(0.9, 0.55 + cnt * 0.08)
        candidates.append({
            "family": "terms",
            "operation": "upsert",
            "record": {
                "id": f"term_evo_{_slug(mention)}",
                "name": mention,
                "type": "entity",
                "object_kind": "entity",
                "definition": f"由查询轨迹高频未命中（{cnt} 次）挖掘的候选业务术语，请管理员补充物理映射。",
                "scope": "global",
                "aliases": [mention],
                "confidence": round(conf, 2),
                "source": "trajectory_rule",
                "lifecycle": {"state": "candidate"},
            },
            "confidence": round(conf, 2),
            "reason": f"轨迹中高频未命中/澄清（{cnt} 次）：{mention}",
        })

    for (t1, t2), cnt in join_counts.most_common(6):
        if cnt < min_occ:
            continue
        src_tid = table_to_term.get(t1)
        dst_tid = table_to_term.get(t2)
        if not src_tid or not dst_tid:
            continue
        if tuple(sorted((src_tid, dst_tid))) in existing_rel_pairs:
            continue
        if src_tid not in existing_term_ids or dst_tid not in existing_term_ids:
            continue
        conf = min(0.92, 0.6 + cnt * 0.07)
        candidates.append({
            "family": "relations",
            "operation": "upsert",
            "record": {
                "id": f"rel_evo_{_slug(t1)}_{_slug(t2)}",
                "source": src_tid,
                "relation_type": "joined_with",
                "target": dst_tid,
                "description": f"由 SQL JOIN 轨迹高频共现（{cnt} 次）发现：{t1} ⋈ {t2}",
                "confidence": round(conf, 2),
                "source_kind": "trajectory_rule",
                "lifecycle": {"state": "candidate"},
            },
            "confidence": round(conf, 2),
            "reason": f"表 {t1} 与 {t2} 高频 JOIN（{cnt} 次）",
        })

    for pred, cnt in where_counts.most_common(4):
        if cnt < min_occ:
            continue
        conf = min(0.88, 0.55 + cnt * 0.07)
        candidates.append({
            "family": "constraints",
            "operation": "upsert",
            "record": {
                "id": f"cst_evo_{_slug(pred)}",
                "constraint_type": "business_filter",
                "severity": "info",
                "scope": "global",
                "trigger_keywords": [pred.split()[0]],
                "description": f"轨迹高频过滤条件（{cnt} 次）：{pred}",
                "confidence": round(conf, 2),
                "lifecycle": {"state": "candidate"},
            },
            "confidence": round(conf, 2),
            "reason": f"WHERE 条件高频出现（{cnt} 次）：{pred}",
        })

    bounded = candidates[:_MAX_BOUNDED_CANDIDATES]
    validated = [validate_candidate_against_ontology(c, records) for c in bounded]
    return {
        "trajectories_analyzed": len(trajectories),
        "candidates": validated,
        "recommended_count": sum(1 for v in validated if v["gate"]["passed"]),
    }


def validate_candidate_against_ontology(
    candidate: dict[str, Any],
    base_records: dict[str, list[dict[str, Any]]],
    *,
    protected_term_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Deterministic Validation Gate comparing candidate edit against current parent ontology."""
    fam = str(candidate.get("family") or "")
    op = str(candidate.get("operation") or "upsert")
    rec = candidate.get("record") or {}
    rid = str(rec.get("id") or "")
    blockers: list[str] = []
    warnings: list[str] = []

    if op == "delete" and protected_term_ids and rid in protected_term_ids:
        blockers.append(f"禁止删除受高权限策略依赖的对象: {rid}")

    sim_records = {k: list(v) for k, v in base_records.items()}
    if fam in sim_records:
        filtered = [x for x in sim_records[fam] if str(x.get("id")) != rid]
        if op == "upsert":
            filtered.append(rec)
        sim_records[fam] = filtered

    before = check_consistency(base_records)["summary"]
    after = check_consistency(sim_records)["summary"]
    new_errors = after["errors"] - before["errors"]
    new_warnings = after["warnings"] - before["warnings"]

    if new_errors > 0:
        blockers.append(f"引入 {new_errors} 个新的一致性错误")
    if new_warnings > 0:
        warnings.append(f"新增 {new_warnings} 个一致性告警")

    score = float(candidate.get("confidence", 0.7))
    if blockers:
        score = max(0.0, score - 0.5)
    elif new_warnings > 0:
        score = max(0.0, score - 0.1)

    return {
        **candidate,
        "gate": {
            "passed": len(blockers) == 0,
            "score": round(score, 2),
            "new_errors": new_errors,
            "new_warnings": new_warnings,
            "blockers": blockers,
            "warnings": warnings,
        },
    }
