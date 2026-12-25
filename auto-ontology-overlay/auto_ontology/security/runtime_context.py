# SPDX-License-Identifier: Apache-2.0
"""Per-request ContextVar carrying the active caller's data-permission policy.

Bound inside ``auto_ontology.server.chat.worker`` before the Text-to-SQL agent
runs, and read by ``auto_ontology.retrieval.text_to_sql.react.catalog`` so
denied tables, hidden columns, and sensitive sample values never reach the LLM.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

from auto_ontology.security.ontology_guard import (
    CallerContext,
    UserDataPolicy,
    is_sensitive_column_name,
)

_ACTIVE_CALLER: ContextVar[CallerContext | None] = ContextVar("ao_active_caller", default=None)
_ACTIVE_POLICY: ContextVar[UserDataPolicy | None] = ContextVar("ao_active_policy", default=None)
_ACTIVE_FLAGS: ContextVar[dict[str, bool] | None] = ContextVar("ao_active_flags", default=None)


def get_active_caller() -> CallerContext | None:
    return _ACTIVE_CALLER.get()


def get_active_policy() -> UserDataPolicy | None:
    return _ACTIVE_POLICY.get()


def get_active_flags() -> dict[str, bool]:
    return _ACTIVE_FLAGS.get() or {
        "hide_denied_columns": True,
        "block_select_star": True,
        "disable_sensitive_samples": True,
        "enforce_rls_predicates": True,
    }


@contextmanager
def bind_permission_context(
    caller: CallerContext,
    policy: UserDataPolicy,
    flags: dict[str, bool] | None = None,
) -> Iterator[None]:
    t_caller = _ACTIVE_CALLER.set(caller)
    t_policy = _ACTIVE_POLICY.set(policy)
    t_flags = _ACTIVE_FLAGS.set(flags)
    try:
        yield
    finally:
        _ACTIVE_FLAGS.reset(t_flags)
        _ACTIVE_POLICY.reset(t_policy)
        _ACTIVE_CALLER.reset(t_caller)


def apply_active_policy_to_tables(
    fetched: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Filter upstream ``fetch_tables_by_ids`` dict using the bound ContextVar policy.

    No-op when no permission context is bound (preserving legacy non-delegated
    behavior when ``DATAPHIN_ENABLE_DELEGATION_HEADERS`` is off).
    """
    policy = _ACTIVE_POLICY.get()
    if policy is None or policy.is_admin_bypass:
        return fetched

    flags = get_active_flags()
    hide_denied = flags.get("hide_denied_columns", True)
    strip_samples = flags.get("disable_sensitive_samples", True)
    sensitive_lower = {c.lower() for c in policy.sensitive_columns}

    filtered: dict[str, dict[str, Any]] = {}
    for tid, table in fetched.items():
        schema_name = str(table.get("schema_name") or "").strip()
        table_name = str(table.get("name") or "").strip()
        full_name = f"{schema_name}.{table_name}" if schema_name else table_name
        if not policy.is_table_allowed(full_name):
            continue

        cloned = dict(table)
        hidden_cols = policy.hidden_columns_for_table(full_name) if hide_denied else set()
        visible_cols: list[dict[str, Any]] = []
        for col in table.get("columns") or []:
            col_name = str(col.get("name") or "").strip()
            col_lower = col_name.lower()
            if col_lower in hidden_cols:
                continue
            col_copy = dict(col)
            col_key = f"{full_name.lower()}.{col_lower}"
            mode = policy.column_mode(full_name, col_name)
            if strip_samples and (
                col.get("sensitive")
                or col_key in sensitive_lower
                or is_sensitive_column_name(col_name)
            ):
                col_copy["sample_values"] = None
            if mode == "mask":
                col_copy["sample_values"] = None
                col_copy["masked_for_user"] = True
            visible_cols.append(col_copy)

        cloned["columns"] = visible_cols
        filtered[tid] = cloned

    return filtered
