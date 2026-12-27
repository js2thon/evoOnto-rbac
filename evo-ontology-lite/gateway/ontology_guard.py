# SPDX-License-Identifier: Apache-2.0
"""Standalone fail-closed permission guard, sqlglot AST validator, RLS injector, and masker."""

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
    "base_salary",
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.\-:@/]+$")


def is_sensitive_column_name(column_name: str) -> bool:
    lowered = (column_name or "").strip().lower()
    return any(pattern in lowered for pattern in _SENSITIVE_COL_PATTERNS)


def strip_sensitive_samples(column_name: str, sample_values: Sequence[Any] | None) -> list[Any]:
    if not sample_values:
        return []
    disabled = os.environ.get("DISABLE_SENSITIVE_SAMPLES", "true").lower() == "true"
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
    value: str


def _to_table_id(schema_name: str, table_name: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", f"{schema_name}_{table_name}".lower())


def _table_key_matches(target: str, key: str) -> bool:
    """Match ``schema.table``, console dynamic ID ``schema_table``, and bare ``table`` safely."""
    tgt = (target or "").strip().lower().strip('"`')
    k = (key or "").strip().lower().strip('"`')
    if not tgt or not k:
        return False
    if tgt == k:
        return True
    if "." in tgt:
        parts = tgt.split(".")
        schema, short = parts[-2], parts[-1]
        if k == _to_table_id(schema, short) or k == short:
            return True
        return False
    if k == _to_table_id("public", tgt) or k.endswith(f".{tgt}"):
        return True
    return False


@dataclass(frozen=True)
class UserDataPolicy:
    allowed_tables: Set[str] = field(default_factory=set)
    denied_tables: Set[str] = field(default_factory=set)
    column_access: Mapping[str, str] = field(default_factory=dict)
    mask_strategies: Mapping[str, str] = field(default_factory=dict)
    sensitive_columns: Set[str] = field(default_factory=set)
    rls_predicates: tuple[RlsPredicate, ...] = ()
    domain_policies: Mapping[str, str] = field(default_factory=dict)
    entity_policies: Mapping[str, str] = field(default_factory=dict)
    relation_policies: Mapping[str, str] = field(default_factory=dict)
    table_domains: Mapping[str, str] = field(default_factory=dict)
    entity_domains: Mapping[str, str] = field(default_factory=dict)
    default_table_policy: str = "deny"
    is_admin_bypass: bool = False

    def _lookup_ci(self, mapping: Mapping[str, str], key: str) -> str | None:
        clean = key.strip().lower()
        if not clean or not mapping:
            return None
        for k, v in mapping.items():
            if k.strip().lower() == clean:
                return v
        return None

    def resolve_table_domain(self, full_table_name: str) -> str:
        target = (full_table_name or "").strip().lower()
        if not target:
            return ""
        if self.table_domains:
            for k, v in self.table_domains.items():
                if v and _table_key_matches(target, k):
                    return str(v).strip()
        if "." in target:
            return target.rsplit(".", 1)[0]
        return ""

    def resolve_entity_domain(self, term_id: str, fallback: str = "") -> str:
        if term_id and self.entity_domains:
            bound = self._lookup_ci(self.entity_domains, term_id)
            if bound:
                return bound.strip()
        return fallback

    def is_domain_denied(self, *candidates: str) -> bool:
        if self.is_admin_bypass:
            return False
        for cand in candidates:
            if not cand:
                continue
            if self._lookup_ci(self.domain_policies, cand) == "deny":
                return True
        return False

    def is_entity_denied(self, term_id: str) -> bool:
        if self.is_admin_bypass or not term_id:
            return False
        return self._lookup_ci(self.entity_policies, term_id) == "deny"

    def is_relation_denied(self, relation_id: str) -> bool:
        if self.is_admin_bypass or not relation_id:
            return False
        return self._lookup_ci(self.relation_policies, relation_id) == "deny"

    def is_table_allowed(self, full_table_name: str) -> bool:
        target = full_table_name.strip().lower()
        if not target:
            return False
        if self.is_admin_bypass:
            return True
        eff_domain = self.resolve_table_domain(target)
        if eff_domain and self.is_domain_denied(eff_domain):
            return False
        if any(_table_key_matches(target, d) for d in self.denied_tables):
            return False
        if any(_table_key_matches(target, a) for a in self.allowed_tables):
            return True
        return self.default_table_policy == "allow"

    def _lookup_col(self, mapping: Mapping[str, str], table: str, column: str) -> str | None:
        tbl = table.strip().lower()
        col = column.strip().lower()
        exact_key = f"{tbl}.{col}"
        if exact_key in mapping:
            return mapping[exact_key]
        for key, value in mapping.items():
            low = key.lower()
            if "." not in low:
                continue
            k_tbl, k_col = low.rsplit(".", 1)
            if k_col == col and _table_key_matches(tbl, k_tbl):
                return value
        return None

    def column_mode(self, table: str, column: str) -> str:
        if self.is_admin_bypass:
            return "allow"
        return self._lookup_col(self.column_access, table, column) or "allow"

    def mask_strategy_for(self, table: str, column: str) -> str:
        return self._lookup_col(self.mask_strategies, table, column) or "partial"

    def hidden_columns_for_table(self, table: str) -> Set[str]:
        if self.is_admin_bypass:
            return set()
        tbl = table.strip().lower()
        hidden: Set[str] = set()
        for col_key, mode in self.column_access.items():
            if mode != "deny":
                continue
            low = col_key.lower()
            if "." not in low:
                continue
            k_tbl, k_col = low.rsplit(".", 1)
            if _table_key_matches(tbl, k_tbl):
                hidden.add(k_col)
        return hidden

    def rls_for_table(self, table: str) -> list[RlsPredicate]:
        if self.is_admin_bypass:
            return []
        tbl = table.strip().lower()
        return [p for p in self.rls_predicates if _table_key_matches(tbl, p.table_name)]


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


def verify_proxy_headers(headers: Mapping[str, str], max_skew_sec: int = 60) -> CallerContext:
    secret_raw = os.environ.get("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", "").strip()
    if not secret_raw:
        raise SecurityGuardError(
            "AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET is not configured",
            code="SIGNING_SECRET_MISSING",
        )
    lower = {k.lower(): v for k, v in headers.items()}
    user_id = (lower.get("x-auth-user-id") or "").strip()
    role = (lower.get("x-auth-role") or "").strip().lower()
    account_type = (lower.get("x-dataphin-account-type") or "").strip()
    delegation_uid = (lower.get("x-dataphin-delegation-uid") or "").strip()
    ts_raw = (lower.get("x-proxy-timestamp") or "").strip()
    sig = (lower.get("x-proxy-signature") or "").strip()

    if not all([user_id, role, account_type, delegation_uid, ts_raw, sig]):
        raise SecurityGuardError("Missing signed gateway headers", code="UNAUTHENTICATED")

    account_type, delegation_uid = validate_delegation_identity(account_type, delegation_uid)

    try:
        ts_int = int(ts_raw)
    except ValueError as exc:
        raise SecurityGuardError("Malformed proxy timestamp", code="INVALID_TIMESTAMP") from exc

    if abs(int(time.time()) - ts_int) > max_skew_sec:
        raise SecurityGuardError("Proxy identity signature expired", code="SIGNATURE_EXPIRED")

    payload = f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts_raw}".encode("utf-8")
    expected = hmac.new(secret_raw.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig.lower()):
        raise SecurityGuardError("Invalid proxy identity signature", code="INVALID_SIGNATURE")

    return CallerContext(
        user_id=user_id,
        role=role,
        account_type=account_type,
        delegation_uid=delegation_uid,
    )


def _table_full_name(tbl_node: Any) -> str:
    return ".".join(part for part in (tbl_node.db, tbl_node.name) if part).lower()


def _build_rls_expression(pred: RlsPredicate, alias: str | None) -> Any:
    import sqlglot
    from sqlglot import exp

    col_expr = exp.column(pred.column, table=alias) if alias else exp.column(pred.column)
    if pred.operator == "in":
        values = [v.strip() for v in pred.value.split(",") if v.strip()]
        if not values:
            return sqlglot.parse_one("1 = 0")
        return exp.In(this=col_expr, expressions=[exp.Literal.string(v) for v in values])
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
    import sqlglot
    from sqlglot import exp
    from sqlglot.errors import SqlglotError

    raw = (sql or "").strip()
    if not raw:
        raise SecurityGuardError("Empty SQL statement", code="EMPTY_SQL")

    try:
        expressions = sqlglot.parse(raw, read=dialect)
    except (SqlglotError, ValueError) as exc:
        raise SecurityGuardError(f"SQL failed safety parsing: {exc}", code="SQL_PARSE_ERROR") from exc

    non_empty = [expr for expr in expressions if expr is not None]
    if len(non_empty) != 1:
        raise SecurityGuardError("Only single read-only SQL statements are allowed", code="MULTI_STATEMENT")

    ast = non_empty[0]
    if not isinstance(ast, (exp.Select, exp.Union, exp.Subquery, exp.Intersect, exp.Except)):
        raise SecurityGuardError("Only SELECT read-only queries are allowed", code="NON_READONLY_SQL")

    if block_select_star:
        for star in ast.find_all(exp.Star):
            if not isinstance(star.parent, exp.Count):
                raise SecurityGuardError(
                    "SELECT * or table.* is forbidden; specify explicit visible columns",
                    code="SELECT_STAR_FORBIDDEN",
                )

    cte_names = {cte.alias_or_name.lower() for cte in ast.find_all(exp.CTE) if cte.alias_or_name}
    alias_to_table: dict[str, str] = {}
    referenced_tables: set[str] = set()

    for tbl in ast.find_all(exp.Table):
        full = _table_full_name(tbl)
        if not full or (not tbl.db and full in cte_names):
            continue
        if not policy.is_table_allowed(full):
            raise SecurityGuardError(f"Table access denied: {full}", code="TABLE_DENIED")
        alias_to_table[(tbl.alias or tbl.name).lower()] = full
        referenced_tables.add(full)

    if not referenced_tables and not policy.is_admin_bypass and list(ast.find_all(exp.Column)):
        raise SecurityGuardError(
            "Query references columns without a verifiable authorized table",
            code="UNVERIFIABLE_SOURCE",
        )

    masked_columns: set[str] = set()
    for col in ast.find_all(exp.Column):
        col_name = (col.name or "").strip().lower()
        if not col_name or col_name == "*":
            continue
        qualifier = (col.table or "").strip().lower()
        targets = (
            [alias_to_table[qualifier]]
            if qualifier and qualifier in alias_to_table
            else list(referenced_tables)
        )
        for tbl in targets:
            mode = policy.column_mode(tbl, col_name)
            if mode == "deny":
                raise SecurityGuardError(f"Column access denied: {tbl}.{col_name}", code="COLUMN_DENIED")
            if mode == "mask":
                masked_columns.add(f"{tbl}.{col_name}")

    if enforce_rls and not policy.is_admin_bypass:
        for select_node in ast.find_all(exp.Select):
            clauses: list[Any] = []
            for tbl in select_node.find_all(exp.Table):
                if tbl.find_ancestor(exp.Select) is not select_node:
                    continue
                full = _table_full_name(tbl)
                if not full or (not tbl.db and full in cte_names):
                    continue
                preds = policy.rls_for_table(full)
                alias = tbl.alias if tbl.alias else None
                for pred in preds:
                    clauses.append(_build_rls_expression(pred, alias))
            for clause in clauses:
                select_node.where(clause, copy=False)

    return ast.sql(dialect=dialect), sorted(referenced_tables), sorted(masked_columns)


def mask_value(value: Any, strategy: str = "partial") -> Any:
    if value is None or strategy == "null":
        return None
    text = str(value)
    if strategy == "hash":
        return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"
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
    if policy.is_admin_bypass or not rows:
        return rows, []

    col_strategies: dict[str, str] = {}
    for col in rows[0].keys():
        col_str = str(col)
        bare = col_str.rsplit(".", 1)[-1]
        for tbl in referenced_tables:
            if policy.column_mode(tbl, bare) == "mask":
                col_strategies[col_str] = policy.mask_strategy_for(tbl, bare)
                break

    if not col_strategies:
        return rows, []

    out: list[dict[str, Any]] = []
    for row in rows:
        copy = dict(row)
        for col_name, strategy in col_strategies.items():
            if col_name in copy:
                copy[col_name] = mask_value(copy[col_name], strategy)
        out.append(copy)
    return out, sorted(col_strategies.keys())
