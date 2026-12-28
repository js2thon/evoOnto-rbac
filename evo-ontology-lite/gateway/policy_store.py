# SPDX-License-Identifier: Apache-2.0
"""Lightweight file-backed policy resolver reusing the console's governance-state.json."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .ontology_guard import CallerContext, RlsPredicate, UserDataPolicy

logger = logging.getLogger(__name__)

_SECRET_REDACT_RE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9._\-]+|auto_ontology_[A-Za-z0-9._\-]+|ao_sess_[A-Za-z0-9._\-]+|sk-[A-Za-z0-9._\-]{8,}|password\s*[:=]\s*['\"]?[^\s'\"]+)"
)
_PHONE_REDACT_RE = re.compile(r"\b(1[3-9]\d)\d{4}(\d{4})\b")
_IDCARD_REDACT_RE = re.compile(r"\b(\d{4})\d{10}(\d{3}[\dXx])\b")


def redact_audit_text(text: str, max_len: int = 500) -> str:
    clean = str(text or "").strip()
    if not clean:
        return ""
    clean = _SECRET_REDACT_RE.sub("[REDACTED_SECRET]", clean)
    clean = _PHONE_REDACT_RE.sub(r"\1****\2", clean)
    clean = _IDCARD_REDACT_RE.sub(r"\1**********\2", clean)
    return clean[:max_len]


class GovernancePolicyStore:
    """Loads RBAC table/column/RLS policies from ``governance-state.json`` with mtime reload.

    Eliminates PostgreSQL completely for lightweight single-container deployments while
    staying synced with the React + Express Governance Console.
    """

    def __init__(self, state_path: str | Path, audit_path: str | Path | None = None) -> None:
        self.state_path = Path(state_path).resolve()
        self.audit_path = Path(audit_path).resolve() if audit_path else self.state_path.parent / "evo-audit.jsonl"
        self._lock = threading.Lock()
        self._last_mtime: float = -1.0
        self._state: dict[str, Any] = {}
        self.audit_write_failures: int = 0
        self.last_audit_error: str = ""
        self.max_audit_bytes: int = int(os.environ.get("EVO_AUDIT_MAX_BYTES", str(10 * 1024 * 1024)))
        self.max_audit_archives: int = max(1, int(os.environ.get("EVO_AUDIT_MAX_ARCHIVES", "5")))

    def _reload_if_needed(self) -> dict[str, Any]:
        with self._lock:
            if not self.state_path.is_file():
                return self._state
            mtime = self.state_path.stat().st_mtime
            if mtime != self._last_mtime:
                self._state = json.loads(self.state_path.read_text(encoding="utf-8"))
                self._last_mtime = mtime
            return self._state

    def get_policy_version(self) -> str:
        state = self._reload_if_needed()
        return str(state.get("policyVersion") or "p0")

    def get_options(self) -> dict[str, Any]:
        state = self._reload_if_needed()
        opts = state.get("simulatorOptions") or state.get("options") or {}
        default_col = str(opts.get("defaultUnconfiguredColumnPolicy") or "deny").strip().lower()
        if default_col not in ("allow", "mask", "deny"):
            default_col = "deny"
        return {
            "hide_denied_columns": bool(
                opts.get("enableMetadataPrefilter", opts.get("hideDeniedColumns", True))
            ),
            "block_select_star": bool(opts.get("blockSelectStar", True)),
            "disable_sensitive_samples": bool(opts.get("disableSensitiveSamples", True)),
            # Decoupled from enableJdbcDelegation: RLS stays enforced unless explicitly disabled
            "enforce_rls_predicates": bool(opts.get("enforceRlsPredicates", True)),
            "default_column_policy": default_col,
            "policy_version": str(state.get("policyVersion") or "p0"),
        }

    def resolve_policy(self, caller: CallerContext) -> UserDataPolicy:
        policy_version = self.get_policy_version()
        if caller.role.lower() == "admin":
            return UserDataPolicy(
                is_admin_bypass=True,
                default_table_policy="allow",
                default_column_policy="allow",
                policy_version=policy_version,
            )

        state = self._reload_if_needed()
        opts = self.get_options()
        users = state.get("users") or []

        # Strict identity matching: match uniquely by user_id, never ambiguous OR across email/delegation_uid
        caller_uid = (caller.user_id or "").strip()
        caller_del = (caller.delegation_uid or "").strip().lower()
        if not caller_uid:
            logger.warning("policy_reject_empty_user_id delegation_uid=%s", caller.delegation_uid)
            return UserDataPolicy(default_table_policy="deny", default_column_policy="deny", policy_version=policy_version)

        matches = [u for u in users if str(u.get("id") or "").strip() == caller_uid]
        if len(matches) != 1:
            logger.warning("policy_identity_not_unique user_id=%s count=%d", caller_uid, len(matches))
            return UserDataPolicy(default_table_policy="deny", default_column_policy="deny", policy_version=policy_version)

        matched = matches[0]
        if bool(matched.get("banned")):
            logger.warning("policy_user_banned user_id=%s", caller_uid)
            return UserDataPolicy(default_table_policy="deny", default_column_policy="deny", policy_version=policy_version)

        stored_del = str(matched.get("delegationUid") or "").strip().lower()
        if stored_del and caller_del and stored_del != caller_del:
            logger.warning(
                "policy_delegation_conflict user_id=%s stored=%s caller=%s",
                caller_uid,
                stored_del,
                caller_del,
            )
            return UserDataPolicy(default_table_policy="deny", default_column_policy="deny", policy_version=policy_version)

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
            is_visible = bool(tpol["visible"]) if "visible" in tpol else bool(tpol.get("allowTable", False))
            if not is_visible:
                denied_tables.add(tbl)
                continue
            allowed_tables.add(tbl)

            for col_name, mode_raw in (tpol.get("columns") or {}).items():
                mode = str(mode_raw or "deny").strip().lower()
                col = str(col_name).strip().lower()
                column_access[f"{tbl}.{col}"] = mode if mode in ("allow", "mask", "deny") else "deny"
                if mode == "mask":
                    mask_strategies[f"{tbl}.{col}"] = "partial"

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
                    parsed = _parse_simple_row_filter(tbl, row_filter.strip())
                    if parsed is not None:
                        rls_preds.append(parsed)

        sem_raw = matched.get("semanticPolicies") or {}
        dom_cfg = state.get("domainConfig") if isinstance(state, dict) else None

        def _norm_sem_map(src: Any, allowed: tuple[str, ...] = ("allow", "deny")) -> dict[str, str]:
            if not isinstance(src, dict):
                return {}
            out: dict[str, str] = {}
            for k, v in src.items():
                key = str(k or "").strip()
                val = str(v or "").strip().lower()
                if key and val in allowed:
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
            property_policies=_norm_sem_map(
                sem_raw.get("properties") if isinstance(sem_raw, dict) else None,
                allowed=("allow", "mask", "deny"),
            ),
            table_domains=_norm_str_map(
                dom_cfg.get("tableBindings") if isinstance(dom_cfg, dict) else None,
                lower_key=True,
            ),
            entity_domains=_norm_str_map(
                dom_cfg.get("entityBindings") if isinstance(dom_cfg, dict) else None,
                lower_key=False,
            ),
            default_table_policy="deny",
            default_column_policy=opts["default_column_policy"],
            is_admin_bypass=False,
            policy_version=policy_version,
        )

    def _rotate_audit_if_needed(self) -> None:
        if not self.audit_path.is_file():
            return
        if self.audit_path.stat().st_size < self.max_audit_bytes:
            return
        for idx in range(self.max_audit_archives, 0, -1):
            src = self.audit_path if idx == 1 else self.audit_path.with_suffix(f".jsonl.{idx - 1}")
            dst = self.audit_path.with_suffix(f".jsonl.{idx}")
            if src.exists():
                src.replace(dst)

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
        policy_version: str = "",
        decision_trace: dict[str, Any] | None = None,
    ) -> bool:
        entry: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": caller.user_id,
            "delegation_uid": caller.delegation_uid,
            "role": caller.role,
            "action": action,
            "decision": decision,
            "reason_code": reason_code,
            "policy_version": policy_version or self.get_policy_version(),
            "question": redact_audit_text(question, 500),
            "detail": redact_audit_text(detail, 500),
            "tables": tables or [],
            "masked_columns": masked_columns or [],
            "hidden_items": hidden_items,
            "row_count": row_count,
        }
        if decision_trace is not None:
            entry["decision_trace"] = decision_trace
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                self._rotate_audit_if_needed()
                with self.audit_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return True
        except Exception as exc:
            self.audit_write_failures += 1
            self.last_audit_error = f"{type(exc).__name__}: {exc}"
            logger.error(
                "audit_write_failed failures=%d err=%s action=%s user=%s",
                self.audit_write_failures,
                self.last_audit_error,
                action,
                caller.user_id,
            )
            return False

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
