# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL DAL for persistent data-permission settings, policies, and audit logs."""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any, Sequence

from sqlalchemy import text

from auto_ontology.dal.session import store, write_transaction
from auto_ontology.security.ontology_guard import (
    ALLOWED_ACCESS_MODES,
    ALLOWED_ACCOUNT_TYPES,
    ALLOWED_MASK_STRATEGIES,
    ALLOWED_RLS_OPERATORS,
    RlsPredicate,
    UserDataPolicy,
)

_DEFAULT_SETTINGS: dict[str, Any] = {
    "id": "default",
    "enable_delegation_headers": True,
    "account_type": "SOURCE_USER_ID",
    "delegation_claim": "employee_id",
    "hide_denied_columns": True,
    "block_select_star": True,
    "disable_sensitive_samples": True,
    "enforce_rls_predicates": True,
    "default_table_policy": "deny",
    "updated_by": None,
}

# Short TTL in-process cache to avoid hammering Postgres on every tool call;
# invalidated immediately on any local mutation.
_CACHE_TTL_SEC = 15.0
_cache_lock = threading.Lock()
_settings_cache: tuple[float, dict[str, Any]] | None = None
_policy_cache: dict[tuple[str, str, str, tuple[str, ...]], tuple[float, UserDataPolicy]] = {}


def invalidate_cache() -> None:
    global _settings_cache
    with _cache_lock:
        _settings_cache = None
        _policy_cache.clear()


def get_settings(*, use_cache: bool = True) -> dict[str, Any]:
    global _settings_cache
    now = time.monotonic()
    if use_cache:
        with _cache_lock:
            if _settings_cache and _settings_cache[0] > now:
                return dict(_settings_cache[1])

    row = (
        store()
        .execute(
            text(
                """
                SELECT id, enable_delegation_headers, account_type, delegation_claim,
                       hide_denied_columns, block_select_star, disable_sensitive_samples,
                       enforce_rls_predicates, default_table_policy, updated_by, updated_at
                FROM data_permission_settings
                WHERE id = 'default'
                """
            )
        )
        .mappings()
        .first()
    )
    data = dict(_DEFAULT_SETTINGS) if row is None else dict(row)
    if data.get("updated_at") is not None:
        data["updated_at"] = data["updated_at"].isoformat()

    with _cache_lock:
        _settings_cache = (now + _CACHE_TTL_SEC, dict(data))
    return data


def update_settings(payload: dict[str, Any], *, updated_by: str) -> dict[str, Any]:
    account_type = str(payload.get("account_type", "SOURCE_USER_ID")).upper()
    if account_type not in ALLOWED_ACCOUNT_TYPES:
        raise ValueError(f"Unsupported account_type: {account_type}")
    default_table_policy = str(payload.get("default_table_policy", "deny")).lower()
    if default_table_policy not in ("allow", "deny"):
        raise ValueError(f"Unsupported default_table_policy: {default_table_policy}")
    delegation_claim = str(payload.get("delegation_claim", "employee_id")).strip()
    if not delegation_claim or len(delegation_claim) > 64:
        raise ValueError("delegation_claim must be a non-empty claim name (<= 64 chars)")

    with write_transaction():
        store().execute(
            text(
                """
                INSERT INTO data_permission_settings (
                    id, enable_delegation_headers, account_type, delegation_claim,
                    hide_denied_columns, block_select_star, disable_sensitive_samples,
                    enforce_rls_predicates, default_table_policy, updated_by, updated_at
                )
                VALUES (
                    'default', :enable_delegation_headers, :account_type, :delegation_claim,
                    :hide_denied_columns, :block_select_star, :disable_sensitive_samples,
                    :enforce_rls_predicates, :default_table_policy, :updated_by, now()
                )
                ON CONFLICT (id) DO UPDATE SET
                    enable_delegation_headers = EXCLUDED.enable_delegation_headers,
                    account_type = EXCLUDED.account_type,
                    delegation_claim = EXCLUDED.delegation_claim,
                    hide_denied_columns = EXCLUDED.hide_denied_columns,
                    block_select_star = EXCLUDED.block_select_star,
                    disable_sensitive_samples = EXCLUDED.disable_sensitive_samples,
                    enforce_rls_predicates = EXCLUDED.enforce_rls_predicates,
                    default_table_policy = EXCLUDED.default_table_policy,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = now()
                """
            ),
            {
                "enable_delegation_headers": bool(payload.get("enable_delegation_headers", True)),
                "account_type": account_type,
                "delegation_claim": delegation_claim,
                "hide_denied_columns": bool(payload.get("hide_denied_columns", True)),
                "block_select_star": bool(payload.get("block_select_star", True)),
                "disable_sensitive_samples": bool(payload.get("disable_sensitive_samples", True)),
                "enforce_rls_predicates": bool(payload.get("enforce_rls_predicates", True)),
                "default_table_policy": default_table_policy,
                "updated_by": updated_by,
            },
        )
    invalidate_cache()
    return get_settings(use_cache=False)


def _normalize_policy_row(raw: dict[str, Any]) -> dict[str, Any]:
    subject_type = str(raw.get("subject_type") or "delegation_uid").strip().lower()
    if subject_type not in ("user", "group", "delegation_uid"):
        raise ValueError(f"Unsupported subject_type: {subject_type}")
    subject_id = str(raw.get("subject_id") or "").strip()
    table_name = str(raw.get("table_name") or "").strip().lower()
    column_name = str(raw.get("column_name") or "").strip().lower()
    if not subject_id or not table_name:
        raise ValueError("subject_id and table_name are required")

    access = str(raw.get("access") or "allow").strip().lower()
    if access not in ALLOWED_ACCESS_MODES:
        raise ValueError(f"Unsupported access mode: {access}")

    mask_strategy = str(raw.get("mask_strategy") or "partial").strip().lower()
    if mask_strategy not in ALLOWED_MASK_STRATEGIES:
        raise ValueError(f"Unsupported mask_strategy: {mask_strategy}")

    rls_column = (str(raw["rls_column"]).strip().lower() if raw.get("rls_column") else None)
    rls_operator = (str(raw["rls_operator"]).strip().lower() if raw.get("rls_operator") else None)
    rls_value = (str(raw["rls_value"]).strip() if raw.get("rls_value") is not None and str(raw.get("rls_value")).strip() else None)
    if rls_operator is not None and rls_operator not in ALLOWED_RLS_OPERATORS:
        raise ValueError(f"Unsupported rls_operator: {rls_operator}")
    if rls_column and (not rls_operator or rls_value is None):
        raise ValueError("rls_operator and rls_value are required when rls_column is set")

    return {
        "id": str(raw.get("id") or uuid.uuid4()),
        "subject_type": subject_type,
        "subject_id": subject_id,
        "table_name": table_name,
        "column_name": column_name,
        "access": access,
        "mask_strategy": mask_strategy,
        "rls_column": rls_column,
        "rls_operator": rls_operator,
        "rls_value": rls_value,
        "sensitive": bool(raw.get("sensitive", False)),
    }


def list_policies(
    *,
    subject_id: str | None = None,
    table_name: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: dict[str, Any] = {"limit": max(1, min(limit, 2000))}
    if subject_id:
        clauses.append("subject_id = :subject_id")
        params["subject_id"] = subject_id.strip()
    if table_name:
        clauses.append("table_name = :table_name")
        params["table_name"] = table_name.strip().lower()

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = (
        store()
        .execute(
            text(
                f"""
                SELECT id, subject_type, subject_id, table_name, column_name,
                       access, mask_strategy, rls_column, rls_operator, rls_value,
                       sensitive, updated_by, updated_at
                FROM data_permission_policy
                {where_sql}
                ORDER BY subject_type, subject_id, table_name, column_name
                LIMIT :limit
                """
            ),
            params,
        )
        .mappings()
        .all()
    )
    out: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        if item.get("updated_at") is not None:
            item["updated_at"] = item["updated_at"].isoformat()
        out.append(item)
    return out


def upsert_policies(
    items: Sequence[dict[str, Any]],
    *,
    updated_by: str,
    replace_all: bool = False,
) -> list[dict[str, Any]]:
    normalized = [_normalize_policy_row(item) for item in items]
    with write_transaction():
        conn = store()
        if replace_all:
            conn.execute(text("DELETE FROM data_permission_policy"))
        for row in normalized:
            conn.execute(
                text(
                    """
                    INSERT INTO data_permission_policy (
                        id, subject_type, subject_id, table_name, column_name,
                        access, mask_strategy, rls_column, rls_operator, rls_value,
                        sensitive, updated_by, updated_at
                    )
                    VALUES (
                        :id, :subject_type, :subject_id, :table_name, :column_name,
                        :access, :mask_strategy, :rls_column, :rls_operator, :rls_value,
                        :sensitive, :updated_by, now()
                    )
                    ON CONFLICT (subject_type, subject_id, table_name, column_name)
                    DO UPDATE SET
                        access = EXCLUDED.access,
                        mask_strategy = EXCLUDED.mask_strategy,
                        rls_column = EXCLUDED.rls_column,
                        rls_operator = EXCLUDED.rls_operator,
                        rls_value = EXCLUDED.rls_value,
                        sensitive = EXCLUDED.sensitive,
                        updated_by = EXCLUDED.updated_by,
                        updated_at = now()
                    """
                ),
                {**row, "updated_by": updated_by},
            )
    invalidate_cache()
    return list_policies()


def delete_policy(policy_id: str) -> bool:
    with write_transaction():
        result = store().execute(
            text("DELETE FROM data_permission_policy WHERE id = :id"),
            {"id": policy_id},
        )
    invalidate_cache()
    return (result.rowcount or 0) > 0


def _lookup_group_ids(user_id: str) -> tuple[str, ...]:
    try:
        rows = (
            store()
            .execute(
                text("SELECT group_id FROM user_group__member WHERE user_id = :uid"),
                {"uid": user_id},
            )
            .all()
        )
        return tuple(sorted(str(r[0]) for r in rows))
    except Exception:
        return ()


def resolve_user_data_policy(
    *,
    user_id: str,
    delegation_uid: str,
    role: str,
    use_cache: bool = True,
) -> UserDataPolicy:
    """Resolve effective ``UserDataPolicy`` combining group + user + delegation_uid rules.

    Precedence: explicit ``deny`` always wins over ``mask`` and ``allow`` (fail-closed).
    """
    settings = get_settings(use_cache=use_cache)
    group_ids = _lookup_group_ids(user_id)
    cache_key = (user_id, delegation_uid, role.lower(), group_ids)
    now = time.monotonic()

    if use_cache:
        with _cache_lock:
            cached = _policy_cache.get(cache_key)
            if cached and cached[0] > now:
                return cached[1]

    if role.lower() == "admin":
        policy = UserDataPolicy(is_admin_bypass=True, default_table_policy="allow")
        with _cache_lock:
            _policy_cache[cache_key] = (now + _CACHE_TTL_SEC, policy)
        return policy

    subject_filters = [
        "(subject_type = 'user' AND subject_id = :user_id)",
        "(subject_type = 'delegation_uid' AND subject_id = :delegation_uid)",
    ]
    params: dict[str, Any] = {"user_id": user_id, "delegation_uid": delegation_uid}
    if group_ids:
        placeholders = []
        for idx, gid in enumerate(group_ids):
            key = f"gid_{idx}"
            placeholders.append(f":{key}")
            params[key] = gid
        subject_filters.append(
            f"(subject_type = 'group' AND subject_id IN ({', '.join(placeholders)}))"
        )

    rows = (
        store()
        .execute(
            text(
                f"""
                SELECT table_name, column_name, access, mask_strategy,
                       rls_column, rls_operator, rls_value, sensitive
                FROM data_permission_policy
                WHERE {' OR '.join(subject_filters)}
                """
            ),
            params,
        )
        .mappings()
        .all()
    )

    allowed_tables: set[str] = set()
    denied_tables: set[str] = set()
    col_access: dict[str, str] = {}
    mask_strategies: dict[str, str] = {}
    sensitive_cols: set[str] = set()
    rls_preds: list[RlsPredicate] = []

    precedence = {"allow": 1, "mask": 2, "deny": 3}

    for row in rows:
        tbl = str(row["table_name"]).strip().lower()
        col = str(row["column_name"] or "").strip().lower()
        access = str(row["access"]).strip().lower()

        if not col:
            if access == "deny":
                denied_tables.add(tbl)
            else:
                allowed_tables.add(tbl)
            if row.get("rls_column") and row.get("rls_operator") and row.get("rls_value") is not None:
                rls_preds.append(
                    RlsPredicate(
                        table_name=tbl,
                        column=str(row["rls_column"]).strip().lower(),
                        operator=str(row["rls_operator"]).strip().lower(),
                        value=str(row["rls_value"]).strip(),
                    )
                )
        else:
            key = f"{tbl}.{col}"
            current = col_access.get(key)
            if current is None or precedence[access] > precedence[current]:
                col_access[key] = access
            if access == "mask":
                mask_strategies[key] = str(row.get("mask_strategy") or "partial").lower()
            if row.get("sensitive"):
                sensitive_cols.add(key)
            # A column-level grant implies read awareness of table only when not denied
            if access in ("allow", "mask") and tbl not in denied_tables:
                allowed_tables.add(tbl)

    allowed_tables -= denied_tables
    policy = UserDataPolicy(
        allowed_tables=allowed_tables,
        denied_tables=denied_tables,
        column_access=col_access,
        mask_strategies=mask_strategies,
        sensitive_columns=sensitive_cols,
        rls_predicates=tuple(rls_preds),
        default_table_policy=str(settings.get("default_table_policy") or "deny"),
        is_admin_bypass=False,
    )

    with _cache_lock:
        _policy_cache[cache_key] = (now + _CACHE_TTL_SEC, policy)
    return policy


def record_audit(
    *,
    user_id: str,
    delegation_uid: str,
    account_type: str,
    role: str,
    decision: str,
    reason_code: str,
    sql_preview: str | None = None,
    tables_referenced: Sequence[str] = (),
    hidden_columns: Sequence[str] = (),
    masked_columns: Sequence[str] = (),
    row_count: int | None = None,
) -> None:
    try:
        store().execute(
            text(
                """
                INSERT INTO data_permission_audit (
                    id, user_id, delegation_uid, account_type, role,
                    decision, reason_code, sql_preview,
                    tables_referenced, hidden_columns, masked_columns, row_count
                )
                VALUES (
                    :id, :user_id, :delegation_uid, :account_type, :role,
                    :decision, :reason_code, :sql_preview,
                    :tables_referenced, :hidden_columns, :masked_columns, :row_count
                )
                """
            ),
            {
                "id": str(uuid.uuid4()),
                "user_id": user_id,
                "delegation_uid": delegation_uid,
                "account_type": account_type,
                "role": role,
                "decision": decision if decision in ("allow", "deny") else "deny",
                "reason_code": reason_code,
                "sql_preview": (sql_preview or "")[:1000] if sql_preview else None,
                "tables_referenced": json.dumps(list(tables_referenced)),
                "hidden_columns": json.dumps(list(hidden_columns)),
                "masked_columns": json.dumps(list(masked_columns)),
                "row_count": row_count,
            },
        )
    except Exception:
        # Audit write failures must never crash user requests, though callers still enforce denial
        pass


def list_audit_logs(limit: int = 100) -> list[dict[str, Any]]:
    rows = (
        store()
        .execute(
            text(
                """
                SELECT id, user_id, delegation_uid, account_type, role,
                       decision, reason_code, sql_preview,
                       tables_referenced, hidden_columns, masked_columns,
                       row_count, created_at
                FROM data_permission_audit
                ORDER BY created_at DESC
                LIMIT :limit
                """
            ),
            {"limit": max(1, min(limit, 500))},
        )
        .mappings()
        .all()
    )
    out: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        for json_col in ("tables_referenced", "hidden_columns", "masked_columns"):
            try:
                item[json_col] = json.loads(item.get(json_col) or "[]")
            except Exception:
                item[json_col] = []
        if item.get("created_at") is not None:
            item["created_at"] = item["created_at"].isoformat()
        out.append(item)
    return out
