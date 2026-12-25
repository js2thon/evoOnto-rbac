from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass
from typing import Iterable, Mapping, Set

import sqlglot
from sqlglot import exp


@dataclass(frozen=True)
class CallerContext:
    user_id: str
    role: str
    account_type: str
    delegation_uid: str


@dataclass(frozen=True)
class UserDataPolicy:
    """按 SSO 用户解析出的本体表级与字段级权限策略。"""

    allowed_tables: Set[str]
    # key: "db.table.column" (小写), value: "allow" | "mask" | "deny"
    column_access: Mapping[str, str]
    sensitive_columns: Set[str]

    def hidden_columns_for_table(self, full_table_name: str) -> Set[str]:
        prefix = f"{full_table_name.lower()}."
        return {
            col_key[len(prefix) :]
            for col_key, mode in self.column_access.items()
            if col_key.startswith(prefix) and mode == "deny"
        }

    def all_denied_column_keys(self) -> Set[str]:
        return {k.lower() for k, mode in self.column_access.items() if mode == "deny"}


class SecurityGuardError(PermissionError):
    def __init__(self, message: str, code: str = "ACCESS_DENIED"):
        super().__init__(message)
        self.code = code


def verify_proxy_headers(headers: Mapping[str, str], max_skew_sec: int = 60) -> CallerContext:
    """校验前端网关写入的 HMAC 签名，防止绕过网关直连 FastAPI。"""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    secret = os.environ["AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET"].encode("utf-8")

    user_id = lower_headers.get("x-auth-user-id", "")
    role = lower_headers.get("x-auth-role", "")
    account_type = lower_headers.get("x-dataphin-account-type", "")
    delegation_uid = lower_headers.get("x-dataphin-delegation-uid", "")
    ts = lower_headers.get("x-proxy-timestamp", "")
    sig = lower_headers.get("x-proxy-signature", "")

    if not all([user_id, role, account_type, delegation_uid, ts, sig]):
        raise SecurityGuardError("缺少网关签名身份头", code="UNAUTHENTICATED")

    if abs(int(time.time()) - int(ts)) > max_skew_sec:
        raise SecurityGuardError("身份签名已过期", code="SIGNATURE_EXPIRED")

    payload = f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts}".encode("utf-8")
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise SecurityGuardError("网关签名校验失败", code="INVALID_SIGNATURE")

    return CallerContext(
        user_id=user_id,
        role=role,
        account_type=account_type,
        delegation_uid=delegation_uid,
    )


def filter_ontology_candidates(
    candidates: list[dict],
    policy: UserDataPolicy,
    disable_sensitive_samples: bool = True,
) -> list[dict]:
    """在本体召回结果交给 LLM 前执行：
    1) 表级可见/不可见过滤
    2) 字段级可见/不可见过滤（直接剔除 deny 字段，使 LLM 不可感知）
    3) 敏感字段样本值剥离
    """
    safe_items: list[dict] = []
    allowed_lower = {t.lower() for t in policy.allowed_tables}
    sensitive_lower = {c.lower() for c in policy.sensitive_columns}

    for item in candidates:
        full_name = str(item.get("full_name", "")).lower()
        if full_name not in allowed_lower:
            continue

        cloned = dict(item)
        hidden_cols = policy.hidden_columns_for_table(full_name)
        visible_cols: list[dict] = []

        for col in item.get("columns", []):
            col_name = str(col.get("name", "")).lower()
            if col_name in hidden_cols:
                # 不可见字段直接从本体上下文移除
                continue

            col_copy = dict(col)
            col_key = f"{full_name}.{col_name}"
            if disable_sensitive_samples and (
                col.get("sensitive") or col_key in sensitive_lower
            ):
                col_copy.pop("sample_values", None)
            if policy.column_access.get(col_key) == "mask":
                col_copy.pop("sample_values", None)
                col_copy["masked_for_user"] = True

            visible_cols.append(col_copy)

        cloned["columns"] = visible_cols
        safe_items.append(cloned)

    return safe_items


def validate_readonly_sql(
    sql: str,
    policy: UserDataPolicy,
    block_select_star: bool = True,
    dialect: str = "spark",
) -> str:
    """使用 sqlglot 校验只读查询、禁 SELECT *，并拦截无权表及不可见字段引用。"""
    expressions = sqlglot.parse(sql, read=dialect)
    if len(expressions) != 1 or expressions[0] is None:
        raise SecurityGuardError("仅允许执行单条只读 SQL 语句", code="MULTI_STATEMENT")

    ast = expressions[0]
    if not isinstance(ast, (exp.Select, exp.Union, exp.Subquery)):
        raise SecurityGuardError("仅允许执行 SELECT 只读查询", code="NON_READONLY_SQL")

    if block_select_star:
        for star in ast.find_all(exp.Star):
            if not isinstance(star.parent, exp.Count):
                raise SecurityGuardError(
                    "禁止使用 SELECT *，请显式指定可见字段以适配 Dataphin 列级权限校验",
                    code="SELECT_STAR_FORBIDDEN",
                )

    allowed_tbl_set = {t.lower() for t in policy.allowed_tables}
    alias_to_table: dict[str, str] = {}

    for tbl in ast.find_all(exp.Table):
        full = ".".join(part for part in [tbl.db, tbl.name] if part).lower()
        if not full:
            continue
        if full not in allowed_tbl_set:
            raise SecurityGuardError(f"无权访问目标表: {full}", code="TABLE_DENIED")
        alias_to_table[(tbl.alias or tbl.name).lower()] = full

    referenced_tables = set(alias_to_table.values())
    for col in ast.find_all(exp.Column):
        col_name = col.name.lower()
        tbl_qualifier = col.table.lower() if col.table else ""

        if tbl_qualifier and tbl_qualifier in alias_to_table:
            target_tbl = alias_to_table[tbl_qualifier]
            if policy.column_access.get(f"{target_tbl}.{col_name}") == "deny":
                raise SecurityGuardError(
                    f"字段不可见（无权查询）: {target_tbl}.{col_name}",
                    code="COLUMN_DENIED",
                )
        else:
            for target_tbl in referenced_tables:
                if policy.column_access.get(f"{target_tbl}.{col_name}") == "deny":
                    raise SecurityGuardError(
                        f"字段不可见（无权查询）: {target_tbl}.{col_name}",
                        code="COLUMN_DENIED",
                    )

    return ast.sql(dialect=dialect)
