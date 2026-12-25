# SPDX-License-Identifier: Apache-2.0
"""Hardened ontology visibility guard, SQL AST validator, RLS injector, and row masker."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence, Set

ALLOWED_ACCOUNT_TYPES = frozenset({"SOURCE_USER_ID", "ACCOUNT_NAME", "USER_ID"})
ALLOWED_ACCESS_MODES = frozenset({"allow", "mask", "deny"})
ALLOWED_MASK_STRATEGIES = frozenset({"partial", "hash", "null"})
ALLOWED_RLS_OPERATORS = frozenset({"eq", "neq", "in"})

_SENSITIVE_COL_PATTERNS = (
    "mobile",
    "phone",
    "tel",
    "id_card",
    "idcard",
    "ssn",
    "passport",
    "email",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "access_key",
    "bank_card",
    "credit_card",
    "salary",
    "payroll",
    "net_margin",
    "cost_price",
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.\-:@/]+$")


def is_sensitive_column_name(column_name: str) -> bool:
    """Return True when a column name strongly indicates PII or sensitive business data."""
    lowered = (column_name or "").strip().lower()
    return any(pattern in lowered for pattern in _SENSITIVE_COL_PATTERNS)


def strip_sensitive_samples(
    column_name: str,
    sample_values: Sequence[Any] | None,
    *,
    force_disable: bool | None = None,
) -> list[Any]:
    """Strip sample values for sensitive columns before indexing into pgvector / embeddings."""
    if not sample_values:
        return []
    disabled = (
        force_disable
        if force_disable is not None
        else os.environ.get("DISABLE_SENSITIVE_SAMPLES", "true").lower() == "true"
    )
    if disabled and is_sensitive_column_name(column_name):
        return []
    return list(sample_values)


@dataclass(frozen=True)
class CallerContext:
    user_id: str
    role: str
    account_type: str
    delegation_uid: str


@dataclass(frozen=True)
class RlsPredicate:
    table_name: str
    column: str
    operator: str  # "eq" | "neq" | "in"
    value: str  # comma-separated for "in"


@dataclass(frozen=True)
class UserDataPolicy:
    allowed_tables: Set[str] = field(default_factory=set)
    denied_tables: Set[str] = field(default_factory=set)
    column_access: Mapping[str, str] = field(default_factory=dict)  # "db.table.col" -> allow|mask|deny
    mask_strategies: Mapping[str, str] = field(default_factory=dict)  # "db.table.col" -> partial|hash|null
    sensitive_columns: Set[str] = field(default_factory=set)
    rls_predicates: tuple[RlsPredicate, ...] = ()
    default_table_policy: str = "deny"  # fail-closed default
    is_admin_bypass: bool = False

    def is_table_allowed(self, full_table_name: str) -> bool:
        target = full_table_name.strip().lower()
        if not target:
            return False
        if self.is_admin_bypass:
            return True
        allowed_lower = {t.lower() for t in self.allowed_tables}
        denied_lower = {t.lower() for t in self.denied_tables}
        # Support matching either "schema.table" or bare "table"
        short = target.rsplit(".", 1)[-1]
        if target in denied_lower or short in denied_lower:
            return False
        if target in allowed_lower or short in allowed_lower:
            return True
        return self.default_table_policy == "allow"

    def _lookup_column_map(
        self,
        mapping: Mapping[str, str],
        full_table_name: str,
        column_name: str,
    ) -> str | None:
        tbl = full_table_name.strip().lower()
        short_tbl = tbl.rsplit(".", 1)[-1]
        col = column_name.strip().lower()
        for candidate in (f"{tbl}.{col}", f"{short_tbl}.{col}"):
            if candidate in mapping:
                return mapping[candidate]
        return None

    def column_mode(self, full_table_name: str, column_name: str) -> str:
        if self.is_admin_bypass:
            return "allow"
        return self._lookup_column_map(self.column_access, full_table_name, column_name) or "allow"

    def mask_strategy_for(self, full_table_name: str, column_name: str) -> str:
        return (
            self._lookup_column_map(self.mask_strategies, full_table_name, column_name)
            or "partial"
        )

    def hidden_columns_for_table(self, full_table_name: str) -> Set[str]:
        if self.is_admin_bypass:
            return set()
        tbl = full_table_name.strip().lower()
        short_tbl = tbl.rsplit(".", 1)[-1]
        hidden: Set[str] = set()
        for col_key, mode in self.column_access.items():
            if mode != "deny":
                continue
            key_lower = col_key.lower()
            for prefix in (f"{tbl}.", f"{short_tbl}."):
                if key_lower.startswith(prefix):
                    hidden.add(key_lower[len(prefix) :])
        return hidden

    def rls_for_table(self, full_table_name: str) -> list[RlsPredicate]:
        if self.is_admin_bypass:
            return []
        tbl = full_table_name.strip().lower()
        short_tbl = tbl.rsplit(".", 1)[-1]
        return [
            pred
            for pred in self.rls_predicates
            if pred.table_name.lower() in (tbl, short_tbl)
        ]


class SecurityGuardError(PermissionError):
    def __init__(self, message: str, code: str = "ACCESS_DENIED"):
        super().__init__(message)
        self.code = code


def validate_delegation_identity(account_type: str, delegation_uid: str) -> tuple[str, str]:
    acct = (account_type or "").strip().upper()
    uid = (delegation_uid or "").strip()
    if acct not in ALLOWED_ACCOUNT_TYPES:
        raise SecurityGuardError(f"Invalid account_type: {acct!r}", code="INVALID_ACCOUNT_TYPE")
    if not uid or len(uid) > 128 or not _IDENTIFIER_RE.match(uid):
        raise SecurityGuardError("Invalid or empty delegation_uid", code="INVALID_DELEGATION_UID")
    return acct, uid


def verify_proxy_headers(
    headers: Mapping[str, str],
    max_skew_sec: int = 60,
) -> CallerContext:
    """Strictly verify HMAC-SHA256 signed gateway identity headers (fail-closed)."""
    secret_raw = os.environ.get("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", "").strip()
    if not secret_raw:
        raise SecurityGuardError(
            "Gateway signing secret is not configured on backend",
            code="SIGNING_SECRET_MISSING",
        )
    secret = secret_raw.encode("utf-8")

    lower_headers = {k.lower(): v for k, v in headers.items()}
    user_id = (lower_headers.get("x-auth-user-id") or "").strip()
    role = (lower_headers.get("x-auth-role") or "").strip()
    account_type = (lower_headers.get("x-dataphin-account-type") or "").strip()
    delegation_uid = (lower_headers.get("x-dataphin-delegation-uid") or "").strip()
    ts_raw = (lower_headers.get("x-proxy-timestamp") or "").strip()
    sig = (lower_headers.get("x-proxy-signature") or "").strip()

    if not all([user_id, role, account_type, delegation_uid, ts_raw, sig]):
        raise SecurityGuardError("Missing signed gateway headers", code="UNAUTHENTICATED")

    account_type, delegation_uid = validate_delegation_identity(account_type, delegation_uid)

    try:
        ts_int = int(ts_raw)
    except ValueError as exc:
        raise SecurityGuardError("Malformed proxy timestamp header", code="INVALID_TIMESTAMP") from exc

    if abs(int(time.time()) - ts_int) > max_skew_sec:
        raise SecurityGuardError("Proxy identity signature expired", code="SIGNATURE_EXPIRED")

    payload = f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts_raw}".encode("utf-8")
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig.lower()):
        raise SecurityGuardError("Invalid proxy identity signature", code="INVALID_SIGNATURE")

    return CallerContext(
        user_id=user_id,
        role=role,
        account_type=account_type,
        delegation_uid=delegation_uid,
    )


def filter_ontology_candidates(
    candidates: list[dict[str, Any]],
    policy: UserDataPolicy,
    *,
    hide_denied_columns: bool = True,
    disable_sensitive_samples: bool = True,
) -> list[dict[str, Any]]:
    """Filter ontology table/column candidates before passing metadata to an LLM."""
    safe_items: list[dict[str, Any]] = []
    sensitive_lower = {c.lower() for c in policy.sensitive_columns}

    for item in candidates:
        full_name = str(item.get("full_name") or "").strip()
        if not full_name:
            schema_name = str(item.get("schema_name") or "").strip()
            name = str(item.get("name") or "").strip()
            full_name = f"{schema_name}.{name}" if schema_name else name

        if not policy.is_table_allowed(full_name):
            continue

        cloned = dict(item)
        hidden_cols = policy.hidden_columns_for_table(full_name) if hide_denied_columns else set()
        visible_cols: list[dict[str, Any]] = []

        for col in item.get("columns", []) or []:
            col_name = str(col.get("name") or "").strip()
            col_lower = col_name.lower()
            if col_lower in hidden_cols:
                continue

            col_copy = dict(col)
            col_key = f"{full_name.lower()}.{col_lower}"
            mode = policy.column_mode(full_name, col_name)
            if disable_sensitive_samples and (
                col.get("sensitive")
                or col_key in sensitive_lower
                or is_sensitive_column_name(col_name)
            ):
                col_copy.pop("sample_values", None)
            if mode == "mask":
                col_copy.pop("sample_values", None)
                col_copy["masked_for_user"] = True
            visible_cols.append(col_copy)

        cloned["columns"] = visible_cols
        safe_items.append(cloned)

    return safe_items


def _table_full_name(tbl_node: Any) -> str:
    parts = [part for part in (tbl_node.db, tbl_node.name) if part]
    return ".".join(parts).lower()


def _build_rls_expression(pred: RlsPredicate, alias: str | None) -> Any:
    import sqlglot
    from sqlglot import exp

    col_expr = exp.column(pred.column, table=alias) if alias else exp.column(pred.column)
    if pred.operator == "in":
        values = [v.strip() for v in pred.value.split(",") if v.strip()]
        if not values:
            # Fail-closed empty allowlist
            return sqlglot.parse_one("1 = 0")
        return exp.In(
            this=col_expr,
            expressions=[exp.Literal.string(v) for v in values],
        )
    if pred.operator == "neq":
        return exp.NEQ(this=col_expr, expression=exp.Literal.string(pred.value))
    if pred.operator == "eq":
        return exp.EQ(this=col_expr, expression=exp.Literal.string(pred.value))
    raise SecurityGuardError(f"Unsupported RLS operator: {pred.operator!r}", code="INVALID_RLS")


def validate_readonly_sql(
    sql: str,
    policy: UserDataPolicy,
    *,
    block_select_star: bool = True,
    enforce_rls: bool = True,
    dialect: str = "spark",
) -> tuple[str, list[str], list[str]]:
    """Validate SQL AST (fail-closed) and optionally inject structured RLS predicates.

    Returns ``(safe_sql, referenced_tables, masked_columns_selected)``.
    """
    import sqlglot
    from sqlglot import exp
    from sqlglot.errors import SqlglotError

    raw = (sql or "").strip()
    if not raw:
        raise SecurityGuardError("Empty SQL statement is not allowed", code="EMPTY_SQL")

    try:
        expressions = sqlglot.parse(raw, read=dialect)
    except (SqlglotError, ValueError) as exc:
        raise SecurityGuardError(
            f"SQL failed safety parsing: {exc}",
            code="SQL_PARSE_ERROR",
        ) from exc

    non_empty = [expr for expr in expressions if expr is not None]
    if len(non_empty) != 1:
        raise SecurityGuardError(
            "Only single read-only SQL statements are allowed",
            code="MULTI_STATEMENT",
        )

    ast = non_empty[0]
    allowed_roots = (exp.Select, exp.Union, exp.Subquery, exp.Intersect, exp.Except)
    if not isinstance(ast, allowed_roots):
        raise SecurityGuardError(
            "Only SELECT read-only queries are allowed",
            code="NON_READONLY_SQL",
        )

    if block_select_star:
        for star in ast.find_all(exp.Star):
            # Allow COUNT(*) aggregations only
            if not isinstance(star.parent, exp.Count):
                raise SecurityGuardError(
                    "SELECT * or table.* is forbidden; specify explicit visible columns",
                    code="SELECT_STAR_FORBIDDEN",
                )

    cte_names: set[str] = {
        cte.alias_or_name.lower()
        for cte in ast.find_all(exp.CTE)
        if cte.alias_or_name
    }

    alias_to_table: dict[str, str] = {}
    referenced_tables: set[str] = set()
    real_table_nodes: list[tuple[Any, str]] = []

    for tbl in ast.find_all(exp.Table):
        full = _table_full_name(tbl)
        if not full:
            continue
        # CTE references are derived tables checked via their underlying definitions
        if not tbl.db and full in cte_names:
            continue
        if not policy.is_table_allowed(full):
            raise SecurityGuardError(f"Table access denied: {full}", code="TABLE_DENIED")
        alias = (tbl.alias or tbl.name).lower()
        alias_to_table[alias] = full
        referenced_tables.add(full)
        real_table_nodes.append((tbl, full))

    if not referenced_tables:
        # Fail-closed when non-trivial query resolves no verifiable base table unless admin
        if not policy.is_admin_bypass and list(ast.find_all(exp.Column)):
            raise SecurityGuardError(
                "Query references columns without a verifiable authorized table",
                code="UNVERIFIABLE_SOURCE",
            )

    masked_columns: set[str] = set()
    for col in ast.find_all(exp.Column):
        col_name = (col.name or "").strip().lower()
        if not col_name or col_name == "*":
            continue
        tbl_qualifier = (col.table or "").strip().lower()

        if tbl_qualifier and tbl_qualifier in alias_to_table:
            target_tables = [alias_to_table[tbl_qualifier]]
        elif tbl_qualifier and tbl_qualifier in cte_names:
            # Check CTE output column against all underlying referenced tables conservatively
            target_tables = list(referenced_tables)
        else:
            target_tables = list(referenced_tables)

        for target_tbl in target_tables:
            mode = policy.column_mode(target_tbl, col_name)
            if mode == "deny":
                raise SecurityGuardError(
                    f"Column access denied: {target_tbl}.{col_name}",
                    code="COLUMN_DENIED",
                )
            if mode == "mask":
                masked_columns.add(f"{target_tbl}.{col_name}")

    # Inject structured RLS predicates onto every SELECT referencing a guarded table
    if enforce_rls and not policy.is_admin_bypass:
        for select_node in ast.find_all(exp.Select):
            rls_clauses: list[Any] = []
            for tbl in select_node.find_all(exp.Table):
                # Only apply to tables directly inside this SELECT's FROM / JOIN (not nested subqueries)
                parent_select = tbl.find_ancestor(exp.Select)
                if parent_select is not select_node:
                    continue
                full = _table_full_name(tbl)
                if not full or (not tbl.db and full in cte_names):
                    continue
                preds = policy.rls_for_table(full)
                if not preds:
                    continue
                alias = tbl.alias if tbl.alias else None
                for pred in preds:
                    rls_clauses.append(_build_rls_expression(pred, alias))

            for clause in rls_clauses:
                select_node.where(clause, copy=False)

    return ast.sql(dialect=dialect), sorted(referenced_tables), sorted(masked_columns)


def mask_value(value: Any, strategy: str = "partial") -> Any:
    """Apply deterministic redaction to a single masked cell value."""
    if value is None:
        return None
    if strategy == "null":
        return None
    text = str(value)
    if strategy == "hash":
        return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"
    # Default: partial mask preserving shape without leaking PII
    if len(text) <= 2:
        return "**"
    if len(text) <= 4:
        return f"{text[0]}**{text[-1]}"
    if "@" in text:
        local, _, domain = text.partition("@")
        return f"{local[:1]}***@{domain}"
    return f"{text[:3]}****{text[-2:]}"


def mask_result_rows(
    rows: list[dict[str, Any]],
    policy: UserDataPolicy,
    referenced_tables: Sequence[str],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Redact any column marked ``mask`` in query result rows (defense-in-depth)."""
    if policy.is_admin_bypass or not rows:
        return rows, []

    col_strategies: dict[str, str] = {}
    sample_cols = rows[0].keys()
    for col in sample_cols:
        col_str = str(col)
        bare_col = col_str.rsplit(".", 1)[-1]
        for tbl in referenced_tables:
            if policy.column_mode(tbl, bare_col) == "mask":
                col_strategies[col_str] = policy.mask_strategy_for(tbl, bare_col)
                break

    if not col_strategies:
        return rows, []

    masked_rows: list[dict[str, Any]] = []
    for row in rows:
        copy = dict(row)
        for col_name, strategy in col_strategies.items():
            if col_name in copy:
                copy[col_name] = mask_value(copy[col_name], strategy)
        masked_rows.append(copy)
    return masked_rows, sorted(col_strategies.keys())
