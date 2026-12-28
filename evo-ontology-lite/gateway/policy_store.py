# SPDX-License-Identifier: Apache-2.0
"""Lightweight file-backed policy resolver reusing the console's governance-state.json."""

from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .ontology_guard import CallerContext, RlsPredicate, UserDataPolicy


class GovernancePolicyStore:
    """Loads RBAC table/column/RLS policies from ``governance-state.json`` with mtime reload.

    Eliminates PostgreSQL completely for lightweight single-container deployments while
    staying 100% synced with the React + Express Governance Console.
    """

    def __init__(self, state_path: str | Path, audit_path: str | Path | None = None) -> None:
        self.state_path = Path(state_path).resolve()
        self.audit_path = Path(audit_path).resolve() if audit_path else self.state_path.parent / "evo-audit.jsonl"
        self._lock = threading.Lock()
        self._last_mtime: float = -1.0
        self._state: dict[str, Any] = {}

    def _reload_if_needed(self) -> dict[str, Any]:
        with self._lock:
            if not self.state_path.is_file():
                return self._state
            mtime = self.state_path.stat().st_mtime
            if mtime != self._last_mtime:
                self._state = json.loads(self.state_path.read_text(encoding="utf-8"))
                self._last_mtime = mtime
            return self._state

    def get_options(self) -> dict[str, Any]:
        state = self._reload_if_needed()
        opts = state.get("simulatorOptions") or state.get("options") or {}
        return {
            "hide_denied_columns": bool(
                opts.get("enableMetadataPrefilter", opts.get("hideDeniedColumns", True))
            ),
            "block_select_star": bool(opts.get("blockSelectStar", True)),
            "disable_sensitive_samples": bool(opts.get("disableSensitiveSamples", True)),
            "enforce_rls_predicates": bool(
                opts.get("enableJdbcDelegation", opts.get("enforceRlsPredicates", True))
            ),
        }

    def resolve_policy(self, caller: CallerContext) -> UserDataPolicy:
        if caller.role.lower() == "admin":
            return UserDataPolicy(is_admin_bypass=True, default_table_policy="allow")

        state = self._reload_if_needed()
        users = state.get("users") or []
        matched = next(
            (
                u
                for u in users
                if str(u.get("id")) == caller.user_id
                or str(u.get("delegationUid") or "").lower() == caller.delegation_uid.lower()
                or str(u.get("email") or "").lower() == caller.delegation_uid.lower()
            ),
            None,
        )
        if matched is None:
            # Fail-closed: unknown user sees zero tables
            return UserDataPolicy(default_table_policy="deny")

        allowed_tables: set[str] = set()
        denied_tables: set[str] = set()
        column_access: dict[str, str] = {}
        mask_strategies: dict[str, str] = {}
        rls_preds: list[RlsPredicate] = []

        policies_map = matched.get("policies") or {}
        for table_name, tpol in policies_map.items():
            tbl = str(table_name).strip().lower()
            if not isinstance(tpol, dict):
                continue
            # Support current console schema (`visible`) and legacy gateway key (`allowTable`)
            is_visible = bool(tpol["visible"]) if "visible" in tpol else bool(tpol.get("allowTable", False))
            if not is_visible:
                denied_tables.add(tbl)
                continue
            allowed_tables.add(tbl)

            for col_name, mode_raw in (tpol.get("columns") or {}).items():
                mode = str(mode_raw or "allow").strip().lower()
                col = str(col_name).strip().lower()
                column_access[f"{tbl}.{col}"] = mode if mode in ("allow", "mask", "deny") else "deny"
                if mode == "mask":
                    mask_strategies[f"{tbl}.{col}"] = "partial"

            # Support current console schema (`rowRule`: {column, operator, values}) and legacy (`rowFilter`)
            row_rule = tpol.get("rowRule")
            if isinstance(row_rule, dict):
                rls_col = str(row_rule.get("column") or "").strip().lower()
                op_raw = str(row_rule.get("operator") or "=").strip().upper()
                values_raw = row_rule.get("values")
                vals = (
                    [str(v).strip() for v in values_raw if str(v).strip()]
                    if isinstance(values_raw, list)
                    else []
                )
                rls_op = {"=": "eq", "EQ": "eq", "!=": "neq", "NEQ": "neq", "IN": "in"}.get(
                    op_raw, ""
                )
                if rls_col and vals and rls_op:
                    rls_val = ",".join(vals) if rls_op == "in" else vals[0]
                    rls_preds.append(
                        RlsPredicate(table_name=tbl, column=rls_col, operator=rls_op, value=rls_val)
                    )
            else:
                row_filter = tpol.get("rowFilter")
                if isinstance(row_filter, dict):
                    rls_col = str(row_filter.get("column") or "").strip().lower()
                    rls_val = str(row_filter.get("value") or "").strip()
                    rls_op = str(row_filter.get("operator") or "eq").strip().lower()
                    if rls_col and rls_val and rls_op in ("eq", "neq", "in"):
                        rls_preds.append(
                            RlsPredicate(table_name=tbl, column=rls_col, operator=rls_op, value=rls_val)
                        )
                elif isinstance(row_filter, str) and row_filter.strip():
                    # Parse simple console format: "region = 'east'" safely into AST predicate
                    parsed = _parse_simple_row_filter(tbl, row_filter.strip())
                    if parsed is not None:
                        rls_preds.append(parsed)

        sem_raw = matched.get("semanticPolicies") or {}
        dom_cfg = state.get("domainConfig") if isinstance(state, dict) else None

        def _norm_sem_map(src: Any) -> dict[str, str]:
            if not isinstance(src, dict):
                return {}
            out: dict[str, str] = {}
            for k, v in src.items():
                key = str(k or "").strip()
                val = str(v or "").strip().lower()
                if key and val in ("allow", "deny"):
                    out[key] = val
            return out

        def _norm_str_map(src: Any, lower_key: bool = False) -> dict[str, str]:
            if not isinstance(src, dict):
                return {}
            out: dict[str, str] = {}
            for k, v in src.items():
                key = str(k or "").strip()
                val = str(v or "").strip()
                if lower_key:
                    key = key.lower()
                if key and val:
                    out[key] = val
            return out

        return UserDataPolicy(
            allowed_tables=allowed_tables,
            denied_tables=denied_tables,
            column_access=column_access,
            mask_strategies=mask_strategies,
            rls_predicates=tuple(rls_preds),
            domain_policies=_norm_sem_map(sem_raw.get("domains") if isinstance(sem_raw, dict) else None),
            entity_policies=_norm_sem_map(sem_raw.get("entities") if isinstance(sem_raw, dict) else None),
            relation_policies=_norm_sem_map(sem_raw.get("relations") if isinstance(sem_raw, dict) else None),
            table_domains=_norm_str_map(dom_cfg.get("tableBindings") if isinstance(dom_cfg, dict) else None, lower_key=True),
            entity_domains=_norm_str_map(dom_cfg.get("entityBindings") if isinstance(dom_cfg, dict) else None, lower_key=False),
            default_table_policy="deny",
            is_admin_bypass=False,
        )

    def record_audit(
        self,
        *,
        caller: CallerContext,
        action: str,
        decision: str,
        reason_code: str,
        question: str = "",
        detail: str = "",
        tables: list[str] | None = None,
        masked_columns: list[str] | None = None,
        hidden_items: int = 0,
        row_count: int | None = None,
    ) -> None:
        entry = {
            "id": str(uuid.uuid4()),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": caller.user_id,
            "delegation_uid": caller.delegation_uid,
            "role": caller.role,
            "action": action,
            "decision": decision,
            "reason_code": reason_code,
            "question": question.strip()[:500],
            "detail": detail[:500],
            "tables": tables or [],
            "masked_columns": masked_columns or [],
            "hidden_items": hidden_items,
            "row_count": row_count,
        }
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                with self.audit_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.audit_path.is_file():
            return []
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        out: list[dict[str, Any]] = []
        for raw in reversed(lines[-max(1, min(limit, 500)) :]):
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out


def _parse_simple_row_filter(table_name: str, expr: str) -> RlsPredicate | None:
    """Safely convert simple equality like ``region = '华东'`` into a structured RlsPredicate."""
    import re

    match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(=|!=)\s*'([^']*)'$", expr)
    if not match:
        return None
    col, op, val = match.groups()
    return RlsPredicate(
        table_name=table_name,
        column=col.lower(),
        operator="eq" if op == "=" else "neq",
        value=val,
    )
