# SPDX-License-Identifier: Apache-2.0
"""Standalone fail-closed permission guard, sqlglot AST validator, RLS injector, and masker."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence, Set

ALLOWED_ACCOUNT_TYPES = frozenset({"SOURCE_USER_ID", "ACCOUNT_NAME", "USER_ID"})
ALLOWED_ACCESS_MODES = frozenset({"allow", "mask", "deny"})
ALLOWED_MASK_STRATEGIES = frozenset({"partial", "phone", "email", "id_card", "currency", "hash", "null", "redact_derived"})
ALLOWED_RLS_OPERATORS = frozenset({"eq", "neq", "in"})
MAX_SQL_LENGTH = 16_384
MAX_JOIN_COUNT = 6
MAX_SUBQUERY_DEPTH = 4
_MAX_NONCE_CACHE_SIZE = 20_000

_NONCE_LOCK = threading.Lock()
_SEEN_NONCES: OrderedDict[str, float] = OrderedDict()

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

_SQL_KEYWORDS = frozenset(
    {
        "select", "distinct", "all", "from", "where", "group", "by", "having", "order",
        "asc", "desc", "limit", "offset", "join", "inner", "left", "right", "full",
        "outer", "cross", "natural", "on", "using", "union", "intersect", "except",
        "with", "recursive", "as", "and", "or", "not", "is", "null", "true", "false",
        "in", "exists", "between", "like", "ilike", "case", "when", "then", "else",
        "end", "cast", "count", "sum", "avg", "min", "max", "coalesce", "nullif",
        "concat", "concat_ws", "lower", "upper", "substr", "substring", "replace",
        "trim", "length", "round", "floor", "ceil", "abs", "text", "varchar", "int",
        "integer", "bigint", "numeric", "decimal", "float", "double", "date", "timestamp",
    }
)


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
    property_policies: Mapping[str, str] = field(default_factory=dict)
    table_domains: Mapping[str, str] = field(default_factory=dict)
    entity_domains: Mapping[str, str] = field(default_factory=dict)
    default_table_policy: str = "deny"
    default_column_policy: str = "deny"
    is_admin_bypass: bool = False
    policy_version: str = "p0"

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

    def property_mode(self, property_key: str) -> str:
        if self.is_admin_bypass or not property_key:
            return "allow"
        val = self._lookup_ci(self.property_policies, property_key)
        if val in ALLOWED_ACCESS_MODES:
            return val
        return "allow"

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
        explicit = self._lookup_col(self.column_access, table, column)
        if explicit in ALLOWED_ACCESS_MODES:
            return explicit
        fallback = (self.default_column_policy or "deny").strip().lower()
        return fallback if fallback in ALLOWED_ACCESS_MODES else "deny"

    def mask_strategy_for(self, table: str, column: str) -> str:
        strat = self._lookup_col(self.mask_strategies, table, column)
        if strat in ALLOWED_MASK_STRATEGIES and strat != "partial":
            return strat
        inferred = infer_mask_strategy(column)
        return inferred if inferred != "partial" else (strat if strat in ALLOWED_MASK_STRATEGIES else "partial")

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


def _load_signing_keys() -> dict[str, str]:
    """Load rotating HMAC secrets from AUTO_ONTOLOGY_INTERNAL_SIGNING_KEYS or single legacy secret."""
    keys: dict[str, str] = {}
    multi_raw = os.environ.get("AUTO_ONTOLOGY_INTERNAL_SIGNING_KEYS", "").strip()
    if multi_raw:
        if multi_raw.startswith("{"):
            try:
                parsed = json.loads(multi_raw)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        ks, vs = str(k).strip(), str(v).strip()
                        if ks and vs:
                            keys[ks] = vs
            except json.JSONDecodeError:
                pass
        else:
            for item in multi_raw.split(","):
                if ":" in item:
                    kid, secret = item.split(":", 1)
                    if kid.strip() and secret.strip():
                        keys[kid.strip()] = secret.strip()
    single = os.environ.get("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", "").strip()
    if single and "v1" not in keys:
        keys["v1"] = single
    if single and "__default__" not in keys:
        keys["__default__"] = single
    return keys


def _check_and_remember_nonce(nonce: str, max_age_sec: int) -> None:
    now = time.time()
    cutoff = now - max(max_age_sec * 2, 120)
    with _NONCE_LOCK:
        while _SEEN_NONCES:
            oldest_key, oldest_ts = next(iter(_SEEN_NONCES.items()))
            if oldest_ts < cutoff or len(_SEEN_NONCES) >= _MAX_NONCE_CACHE_SIZE:
                _SEEN_NONCES.popitem(last=False)
            else:
                break
        if nonce in _SEEN_NONCES:
            raise SecurityGuardError("Replayed proxy request nonce detected", code="REPLAY_DETECTED")
        _SEEN_NONCES[nonce] = now


def clear_nonce_cache_for_tests() -> None:
    with _NONCE_LOCK:
        _SEEN_NONCES.clear()


def verify_proxy_headers(
    headers: Mapping[str, str],
    *,
    method: str = "",
    path: str = "",
    body_bytes: bytes = b"",
    max_skew_sec: int = 60,
    allow_legacy_v1: bool | None = None,
) -> CallerContext:
    keys = _load_signing_keys()
    if not keys:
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
    nonce = (lower.get("x-proxy-nonce") or "").strip()
    body_hash_hdr = (lower.get("x-proxy-body-sha256") or "").strip().lower()
    key_id = (lower.get("x-proxy-key-id") or "").strip()

    if not all([user_id, role, account_type, delegation_uid, ts_raw, sig]):
        raise SecurityGuardError("Missing signed gateway headers", code="UNAUTHENTICATED")

    account_type, delegation_uid = validate_delegation_identity(account_type, delegation_uid)

    try:
        ts_int = int(ts_raw)
    except ValueError as exc:
        raise SecurityGuardError("Malformed proxy timestamp", code="INVALID_TIMESTAMP") from exc

    if abs(int(time.time()) - ts_int) > max_skew_sec:
        raise SecurityGuardError("Proxy identity signature expired", code="SIGNATURE_EXPIRED")

    # Select candidate secret by key_id (key rotation support)
    if key_id:
        secret_raw = keys.get(key_id)
        if not secret_raw:
            raise SecurityGuardError(f"Unknown signing key id: {key_id}", code="INVALID_SIGNATURE")
        candidates = [secret_raw]
    else:
        candidates = list(dict.fromkeys(keys.values()))

    is_v2 = bool(nonce)
    if is_v2:
        actual_body_sha = hashlib.sha256(body_bytes or b"").hexdigest()
        if body_hash_hdr and not hmac.compare_digest(body_hash_hdr, actual_body_sha):
            raise SecurityGuardError("Proxy request body digest mismatch", code="BODY_DIGEST_MISMATCH")
        body_digest = body_hash_hdr or actual_body_sha
        payload = (
            f"{(method or '').upper()}|{path}|{body_digest}|"
            f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts_raw}|{nonce}"
        ).encode("utf-8")
        matched = any(
            hmac.compare_digest(hmac.new(s.encode("utf-8"), payload, hashlib.sha256).hexdigest(), sig.lower())
            for s in candidates
        )
        if not matched:
            raise SecurityGuardError("Invalid proxy identity signature (v2)", code="INVALID_SIGNATURE")
        _check_and_remember_nonce(nonce, max_skew_sec)
    else:
        if allow_legacy_v1 is None:
            allow_legacy_v1 = os.environ.get("REQUIRE_V2_PROXY_SIGNATURE", "false").lower() != "true"
        if not allow_legacy_v1:
            raise SecurityGuardError("Missing X-Proxy-Nonce (v2 signature required)", code="NONCE_REQUIRED")
        payload = f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts_raw}".encode("utf-8")
        matched = any(
            hmac.compare_digest(hmac.new(s.encode("utf-8"), payload, hashlib.sha256).hexdigest(), sig.lower())
            for s in candidates
        )
        if not matched:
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


def _split_top_level_csv(clause: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_sq = False
    in_dq = False
    start = 0
    for i, ch in enumerate(clause):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                parts.append(clause[start:i].strip())
                start = i + 1
    parts.append(clause[start:].strip())
    return [p for p in parts if p]


def infer_mask_strategy(column_name: str) -> str:
    low = (column_name or "").strip().lower()
    if any(k in low for k in ("phone", "mobile", "tel")):
        return "phone"
    if "email" in low or "mail" in low:
        return "email"
    if any(k in low for k in ("id_card", "idcard", "ssn", "passport")):
        return "id_card"
    if any(k in low for k in ("salary", "payroll", "wage")):
        return "currency"
    return "partial"


def decide_masking_action(
    policy: UserDataPolicy,
    table: str,
    column: str,
    *,
    is_derived: bool = False,
    explicit_strategy: str | None = None,
    dialect: str = "postgres",
) -> dict[str, Any]:
    """Single unified masking decision function shared by SQL pushdown, lineage, and result fallback."""
    mode = policy.column_mode(table, column)
    if mode != "mask":
        return {
            "mode": mode,
            "strategy": "none",
            "execution": "none",
            "sql_pushable": False,
            "reason": "column_allowed" if mode == "allow" else "column_denied",
        }
    if is_derived:
        return {
            "mode": "mask",
            "strategy": "redact_derived",
            "execution": "post_query",
            "sql_pushable": False,
            "reason": "derived_expression_redacted",
        }
    raw_strat = (explicit_strategy or "").strip().lower()
    strategy = raw_strat if raw_strat in ALLOWED_MASK_STRATEGIES else policy.mask_strategy_for(table, column)
    dialect_low = (dialect or "postgres").strip().lower()
    # hash pushdown is avoided on sqlite where built-in sha256 may be unavailable
    sql_pushable = strategy in ("phone", "email", "id_card", "currency", "partial", "null", "hash") and not (
        strategy == "hash" and dialect_low == "sqlite"
    )
    return {
        "mode": "mask",
        "strategy": strategy,
        "execution": "sql_pushdown" if sql_pushable else "post_query",
        "sql_pushable": sql_pushable,
        "reason": f"strategy={strategy}",
    }


def is_already_masked_value(value: Any, strategy: str) -> bool:
    """Prevent double-masking when a column was already masked by SQL pushdown."""
    if value is None:
        return True
    s = str(value)
    if s in ("***", "[MASKED_EXPR]"):
        return True
    if strategy == "hash" and re.match(r"^sha256:[0-9a-f]{12}$", s):
        return True
    if strategy == "phone" and re.match(r"^.{1,3}\*{4}.{0,4}$", s):
        return True
    if strategy == "email" and re.match(r"^.{1,2}\*{3}@.+$", s):
        return True
    if strategy == "id_card" and re.match(r"^.{1,4}\*{8}.{0,4}$", s):
        return True
    if strategy == "partial" and re.match(r"^.{1,2}\*{3}.{0,2}$", s):
        return True
    return False


def build_sql_mask_expr(col_sql: str, strategy: str, dialect: str = "postgres") -> str | None:
    """Build a safe dialect-aware SQL expression for simple column masking."""
    d = (dialect or "postgres").strip().lower()
    if strategy == "null":
        return "NULL"
    if strategy == "currency":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE '***' END"
    if strategy == "hash":
        if d == "sqlite":
            return None
        if d in ("postgres", "postgresql"):
            return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE CONCAT('sha256:', LEFT(ENCODE(SHA256(CAST({col_sql} AS BYTEA)), 'hex'), 12)) END"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE CONCAT('sha256:', SUBSTR(SHA2(CAST({col_sql} AS STRING), 256), 1, 12)) END"

    txt = f"CAST({col_sql} AS TEXT)" if d in ("postgres", "postgresql", "sqlite") else f"CAST({col_sql} AS STRING)"
    if strategy == "phone":
        if d == "sqlite":
            return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) >= 7 THEN SUBSTR({txt}, 1, 3) || '****' || SUBSTR({txt}, -4) ELSE '***' END"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) >= 7 THEN CONCAT(SUBSTR({txt}, 1, 3), '****', SUBSTR({txt}, LENGTH({txt}) - 3, 4)) ELSE '***' END"
    if strategy == "id_card":
        if d == "sqlite":
            return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) >= 8 THEN SUBSTR({txt}, 1, 4) || '********' || SUBSTR({txt}, -4) ELSE '***' END"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) >= 8 THEN CONCAT(SUBSTR({txt}, 1, 4), '********', SUBSTR({txt}, LENGTH({txt}) - 3, 4)) ELSE '***' END"
    if strategy == "email":
        if d in ("postgres", "postgresql"):
            return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN STRPOS({txt}, '@') > 2 THEN CONCAT(LEFT({txt}, 2), '***', SUBSTR({txt}, STRPOS({txt}, '@'))) ELSE '***' END"
        if d == "sqlite":
            return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN INSTR({txt}, '@') > 2 THEN SUBSTR({txt}, 1, 2) || '***' || SUBSTR({txt}, INSTR({txt}, '@')) ELSE '***' END"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN INSTR({txt}, '@') > 2 THEN CONCAT(SUBSTR({txt}, 1, 2), '***', SUBSTR({txt}, INSTR({txt}, '@'))) ELSE '***' END"
    if strategy == "partial":
        if d == "sqlite":
            return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) >= 5 THEN SUBSTR({txt}, 1, 2) || '***' || SUBSTR({txt}, -2) ELSE '***' END"
        return f"CASE WHEN {col_sql} IS NULL THEN NULL WHEN LENGTH({txt}) >= 5 THEN CONCAT(SUBSTR({txt}, 1, 2), '***', SUBSTR({txt}, LENGTH({txt}) - 1, 2)) ELSE '***' END"
    return None


def extract_projection_lineage_fallback(
    sql: str,
    policy: UserDataPolicy,
    referenced_tables: Sequence[str],
    *,
    dialect: str = "postgres",
) -> dict[str, dict[str, Any]]:
    """Dependency-free projection lineage masker fallback routed through decide_masking_action."""
    cleaned = re.sub(r"--[^\n]*", " ", sql or "")
    cleaned = re.sub(r"/\*[\s\S]*?\*/", " ", cleaned)
    cleaned = re.sub(r"'(?:''|[^'])*'", "''", cleaned)
    m = re.search(r"\bselect\s+(?:distinct\s+)?([\s\S]+?)\s+\bfrom\b", cleaned, re.IGNORECASE)
    if not m:
        return {}
    out_map: dict[str, dict[str, Any]] = {}
    for item in _split_top_level_csv(m.group(1)):
        as_match = re.search(r"\s+as\s+\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s*$", item, re.IGNORECASE)
        if as_match:
            alias = as_match.group(1).lower()
            expr_str = item[: as_match.start()].strip()
        else:
            alias = ""
            expr_str = item.strip()

        is_simple = bool(re.match(r"^(?:\"?[A-Za-z_][A-Za-z0-9_]*\"?\.)*\"?[A-Za-z_][A-Za-z0-9_]*\"?$", expr_str))
        col_tokens = re.findall(r"(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)(?!\s*\()", expr_str)
        output_name = alias or (col_tokens[-1][1].lower() if is_simple and col_tokens else expr_str.lower())
        for _qual, col in col_tokens:
            col_low = col.lower()
            if col_low in _SQL_KEYWORDS:
                continue
            for tbl in referenced_tables:
                decision = decide_masking_action(
                    policy,
                    tbl,
                    col_low,
                    is_derived=not is_simple,
                    dialect=dialect,
                )
                if decision["mode"] == "mask":
                    out_map[output_name] = {
                        "output_column": output_name,
                        "source_column": col_low,
                        "table": tbl,
                        "derived": not is_simple,
                        "strategy": decision["strategy"],
                        "execution": "post_query",
                        "sql_pushable": decision["sql_pushable"],
                        "pushed_to_sql": False,
                        "reason": decision["reason"],
                    }
                    break
            if output_name in out_map and out_map[output_name]["derived"]:
                break
    return out_map


def validate_readonly_sql(
    sql: str,
    policy: UserDataPolicy,
    *,
    block_select_star: bool = True,
    enforce_rls: bool = True,
    pushdown_masking: bool = True,
    dialect: str = "spark",
) -> tuple[str, list[str], list[str], dict[str, dict[str, Any]]]:
    import sqlglot
    from sqlglot import exp
    from sqlglot.errors import SqlglotError

    raw = (sql or "").strip()
    if not raw:
        raise SecurityGuardError("Empty SQL statement", code="EMPTY_SQL")
    if len(raw) > MAX_SQL_LENGTH:
        raise SecurityGuardError(f"SQL exceeds maximum length ({MAX_SQL_LENGTH})", code="SQL_TOO_LONG")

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

    # Complexity limits (JOIN count & subquery nesting depth)
    join_count = len(list(ast.find_all(exp.Join)))
    if join_count > MAX_JOIN_COUNT:
        raise SecurityGuardError(f"Query exceeds max JOIN count ({MAX_JOIN_COUNT})", code="TOO_MANY_JOINS")
    max_depth = 0
    for sel in ast.find_all(exp.Select):
        depth = 0
        parent = sel.parent
        while parent is not None:
            if isinstance(parent, exp.Select):
                depth += 1
            parent = parent.parent
        if depth > max_depth:
            max_depth = depth
    if max_depth > MAX_SUBQUERY_DEPTH:
        raise SecurityGuardError(
            f"Query exceeds max subquery depth ({MAX_SUBQUERY_DEPTH})",
            code="SUBQUERY_TOO_DEEP",
        )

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

    # Check SELECT * fail-closed even when block_select_star is off if default_column_policy is deny
    if not block_select_star and not policy.is_admin_bypass:
        for star in ast.find_all(exp.Star):
            if not isinstance(star.parent, exp.Count) and policy.default_column_policy == "deny":
                raise SecurityGuardError(
                    "SELECT * is blocked under default-deny column policy",
                    code="SELECT_STAR_FORBIDDEN",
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
        explicit_modes: list[tuple[str, str]] = []
        for tbl in targets:
            explicit = policy._lookup_col(policy.column_access, tbl, col_name)
            if explicit in ALLOWED_ACCESS_MODES:
                explicit_modes.append((tbl, explicit))
        if explicit_modes:
            for tbl, mode in explicit_modes:
                if mode == "deny":
                    raise SecurityGuardError(f"Column access denied: {tbl}.{col_name}", code="COLUMN_DENIED")
                if mode == "mask":
                    masked_columns.add(f"{tbl}.{col_name}")
        else:
            fallback_mode = policy.default_column_policy
            if not policy.is_admin_bypass and fallback_mode == "deny":
                raise SecurityGuardError(
                    f"Unconfigured column denied by default policy: {col_name}",
                    code="COLUMN_DENIED",
                )
            if not policy.is_admin_bypass and fallback_mode == "mask":
                for tbl in targets:
                    masked_columns.add(f"{tbl}.{col_name}")

    # Build AST projection lineage map via unified decide_masking_action and push down simple masks
    projection_mask_map: dict[str, dict[str, Any]] = {}
    root_select = ast if isinstance(ast, exp.Select) else ast.find(exp.Select)
    is_set_op = isinstance(ast, (exp.Union, exp.Intersect, exp.Except))
    if root_select is not None and not policy.is_admin_bypass:
        clause_refs: set[str] = set()
        for clause_key in ("group", "having", "order"):
            clause_node = root_select.args.get(clause_key)
            if clause_node is not None:
                for col_ref in clause_node.find_all(exp.Column):
                    if col_ref.name:
                        clause_refs.add(col_ref.name.strip().lower())

        new_projections: list[Any] = []
        for proj in root_select.expressions:
            out_name = (proj.alias_or_name or "").strip().lower()
            if not out_name:
                new_projections.append(proj)
                continue
            unwrapped = proj.this if isinstance(proj, exp.Alias) else proj
            is_derived = not isinstance(unwrapped, exp.Column)
            chosen_info: dict[str, Any] | None = None
            for col in proj.find_all(exp.Column):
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
                    decision = decide_masking_action(
                        policy,
                        tbl,
                        col_name,
                        is_derived=is_derived,
                        dialect=dialect,
                    )
                    if decision["mode"] == "mask":
                        chosen_info = {
                            "output_column": out_name,
                            "source_column": col_name,
                            "table": tbl,
                            "derived": is_derived,
                            "strategy": decision["strategy"],
                            "execution": "post_query",
                            "sql_pushable": decision["sql_pushable"],
                            "pushed_to_sql": False,
                            "reason": decision["reason"],
                        }
                        break
                if chosen_info and chosen_info["derived"]:
                    break

            if chosen_info:
                if (
                    pushdown_masking
                    and not is_set_op
                    and chosen_info["sql_pushable"]
                    and not chosen_info["derived"]
                    and out_name not in clause_refs
                ):
                    col_sql = unwrapped.sql(dialect=dialect)
                    mask_sql = build_sql_mask_expr(col_sql, chosen_info["strategy"], dialect=dialect)
                    if mask_sql:
                        try:
                            masked_node = sqlglot.parse_one(mask_sql, read=dialect)
                            proj = exp.alias_(masked_node, proj.alias_or_name, quoted=True)
                            chosen_info["execution"] = "sql_pushdown"
                            chosen_info["pushed_to_sql"] = True
                        except (SqlglotError, ValueError):
                            pass
                projection_mask_map[out_name] = chosen_info
            new_projections.append(proj)
        if pushdown_masking and not is_set_op:
            root_select.set("expressions", new_projections)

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

    return ast.sql(dialect=dialect), sorted(referenced_tables), sorted(masked_columns), projection_mask_map


def mask_value(value: Any, strategy: str = "partial") -> Any:
    if value is None or strategy == "null":
        return None
    if strategy == "redact_derived":
        return "[MASKED_EXPR]"
    if is_already_masked_value(value, strategy):
        return value
    text = str(value)
    if strategy == "hash":
        return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"
    if strategy == "currency":
        return "***"
    if strategy == "phone":
        return f"{text[:3]}****{text[-4:]}" if len(text) >= 7 else "***"
    if strategy == "id_card":
        return f"{text[:4]}********{text[-4:]}" if len(text) >= 8 else "***"
    if strategy == "email":
        local, sep, domain = text.partition("@")
        if sep and len(local) > 1:
            return f"{local[:2]}***@{domain}"
        return "***"
    return f"{text[:2]}***{text[-2:]}" if len(text) >= 5 else "***"


def mask_result_rows(
    rows: list[dict[str, Any]],
    policy: UserDataPolicy,
    referenced_tables: Sequence[str],
    projection_mask_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    if policy.is_admin_bypass or not rows:
        return rows, []

    col_strategies: dict[str, str] = {}
    for col in rows[0].keys():
        col_str = str(col)
        low_col = col_str.lower()
        bare = low_col.rsplit(".", 1)[-1]
        if projection_mask_map and (low_col in projection_mask_map or bare in projection_mask_map):
            info = projection_mask_map.get(low_col) or projection_mask_map.get(bare)
            col_strategies[col_str] = str(info.get("strategy") or "partial") if info else "partial"
            continue
        for tbl in referenced_tables:
            decision = decide_masking_action(policy, tbl, bare)
            if decision["mode"] == "mask":
                col_strategies[col_str] = decision["strategy"]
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
