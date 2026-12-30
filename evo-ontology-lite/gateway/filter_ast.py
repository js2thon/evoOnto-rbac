# SPDX-License-Identifier: Apache-2.0
"""Strict whitelist AST parser, validator, and parameterized compiler for TBox SQL constraints."""

from __future__ import annotations

import re
from typing import Any, Mapping

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_COMPARE_OPS = frozenset({"=", "!=", "<>", ">", ">=", "<", "<="})
_RESERVED_IDENTS = frozenset(
    {"select", "from", "where", "union", "exists", "and", "or", "not", "true", "false", "null"}
)
_MAX_AST_DEPTH = 6
_MAX_AST_NODES = 32
_MAX_IN_VALUES = 100
_MAX_FILTER_LEN = 512

_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"('(?:''|[^'])*')"            # string literal
    r"|(\"(?:\"\"|[^\"])*\"|`[^`]*`)"  # quoted ident
    r"|([0-9]+(?:\.[0-9]+)?)"      # number
    r"|(<>|!=|<=|>=|[=<>(),.;\-])" # operator / punctuation
    r"|([A-Za-z_][A-Za-z0-9_]*)"   # identifier / keyword
    r")"
)


def _quote_ident(name: str) -> str:
    if not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"非法过滤约束标识符: {name}")
    return f'"{name}"'


def _is_scalar(val: Any) -> bool:
    if isinstance(val, bool):
        return True
    if isinstance(val, (int, float)):
        return val == val and abs(val) != float("inf")
    if isinstance(val, str):
        return len(val) <= 256
    return False


def _norm_ident(raw: Any, label: str) -> str:
    s = str(raw or "").strip()
    if not _SAFE_IDENT_RE.match(s):
        raise ValueError(f"非法过滤约束{label}: {s or '<empty>'}")
    return s


def validate_filter_ast(raw: Any, depth: int = 0, counter: dict[str, int] | None = None) -> dict[str, Any]:
    if counter is None:
        counter = {"nodes": 0}
    if depth > _MAX_AST_DEPTH:
        raise ValueError(f"过滤约束 AST 嵌套深度超出上限 ({_MAX_AST_DEPTH})")
    counter["nodes"] += 1
    if counter["nodes"] > _MAX_AST_NODES:
        raise ValueError(f"过滤约束 AST 节点数超出上限 ({_MAX_AST_NODES})")
    if not isinstance(raw, Mapping):
        raise ValueError("过滤约束 AST 节点必须是对象")

    kind = str(raw.get("kind") or "").strip().lower()
    if kind in ("and", "or"):
        items = raw.get("items")
        if not isinstance(items, list) or not items or len(items) > _MAX_AST_NODES:
            raise ValueError(f"逻辑约束 {kind} 必须包含非空 items 数组")
        return {
            "kind": kind,
            "items": [validate_filter_ast(it, depth + 1, counter) for it in items],
        }
    if kind == "not":
        return {"kind": "not", "item": validate_filter_ast(raw.get("item"), depth + 1, counter)}
    if kind == "compare":
        col = _norm_ident(raw.get("column"), "列名")
        tbl = _norm_ident(raw.get("table"), "表名") if raw.get("table") else None
        op = str(raw.get("operator") or "").strip()
        if op not in _ALLOWED_COMPARE_OPS:
            raise ValueError(f"不支持的过滤约束操作符: {op}")
        val = raw.get("value")
        if not _is_scalar(val):
            raise ValueError(f"过滤约束字段 {col} 的比较值必须是标量字面量")
        out: dict[str, Any] = {"kind": "compare", "column": col, "operator": op, "value": val}
        if tbl:
            out["table"] = tbl
        return out
    if kind == "in":
        col = _norm_ident(raw.get("column"), "列名")
        tbl = _norm_ident(raw.get("table"), "表名") if raw.get("table") else None
        values = raw.get("values")
        if not isinstance(values, list) or not values or len(values) > _MAX_IN_VALUES:
            raise ValueError(f"过滤约束字段 {col} 的 IN 列表必须是 1..{_MAX_IN_VALUES} 项数组")
        if not all(_is_scalar(v) for v in values):
            raise ValueError(f"过滤约束字段 {col} 的 IN 列表只能包含标量字面量")
        out = {"kind": "in", "column": col, "values": list(values)}
        if tbl:
            out["table"] = tbl
        if raw.get("negate"):
            out["negate"] = True
        return out
    if kind == "null_check":
        col = _norm_ident(raw.get("column"), "列名")
        tbl = _norm_ident(raw.get("table"), "表名") if raw.get("table") else None
        is_null = raw.get("isNull") if "isNull" in raw else raw.get("is_null")
        if not isinstance(is_null, bool):
            raise ValueError(f"过滤约束字段 {col} 的 isNull 必须是布尔值")
        out = {"kind": "null_check", "column": col, "isNull": is_null}
        if tbl:
            out["table"] = tbl
        return out
    raise ValueError(f"不支持的过滤约束 AST 节点类型: {kind or '<empty>'}")


def _tokenize(src: str) -> list[tuple[str, str, bool]]:
    tokens: list[tuple[str, str, bool]] = []
    pos = 0
    n = len(src)
    while pos < n:
        if src[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(src, pos)
        if not m:
            raise ValueError(f"过滤约束包含非法字符: {src[pos:pos+12]!r}")
        s_lit, q_id, num, op, ident = m.groups()
        if s_lit is not None:
            tokens.append(("string", s_lit, False))
        elif q_id is not None:
            inner = q_id[1:-1].replace(q_id[0] * 2, q_id[0])
            tokens.append(("ident", inner, True))
        elif num is not None:
            tokens.append(("number", num, False))
        elif op is not None:
            ttype = {"(": "lparen", ")": "rparen", ",": "comma", ".": "dot", ";": "semi"}.get(op, "op")
            tokens.append((ttype, op, False))
        elif ident is not None:
            tokens.append(("ident", ident, False))
        pos = m.end()
    return tokens


def parse_simple_constraint_sql_to_ast(raw_sql: str) -> dict[str, Any]:
    """Fail-closed whitelist parser for legacy sql_filter strings (matches TS filterAst.ts)."""
    src = str(raw_sql or "").strip()
    if not src:
        raise ValueError("过滤约束 SQL 不能为空")
    if len(src) > _MAX_FILTER_LEN:
        raise ValueError(f"过滤约束 SQL 长度超出上限 ({_MAX_FILTER_LEN})")
    if ";" in src or "--" in src or "/*" in src:
        raise ValueError("拒绝包含分号或注释的过滤约束 SQL")

    tokens = _tokenize(src)
    if not tokens:
        raise ValueError("过滤约束 SQL 无法解析")

    pos = 0
    nodes = 0

    def bump() -> None:
        nonlocal nodes
        nodes += 1
        if nodes > _MAX_AST_NODES:
            raise ValueError(f"过滤约束表达式复杂度超出上限 ({_MAX_AST_NODES})")

    def peek(offset: int = 0) -> tuple[str, str, bool] | None:
        idx = pos + offset
        return tokens[idx] if 0 <= idx < len(tokens) else None

    def consume() -> tuple[str, str, bool]:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def is_kw(tok: tuple[str, str, bool] | None, kw: str) -> bool:
        return bool(tok and tok[0] == "ident" and not tok[2] and tok[1].lower() == kw)

    def parse_literal() -> Any:
        tk = peek()
        if not tk:
            raise ValueError("过滤约束缺少字面量值")
        if tk[0] == "string":
            consume()
            return tk[1][1:-1].replace("''", "'")
        if tk[0] == "op" and tk[1] == "-" and peek(1) and peek(1)[0] == "number":  # type: ignore[index]
            consume()
            nt = consume()
            return -float(nt[1]) if "." in nt[1] else -int(nt[1])
        if tk[0] == "number":
            consume()
            return float(tk[1]) if "." in tk[1] else int(tk[1])
        if is_kw(tk, "true"):
            consume()
            return True
        if is_kw(tk, "false"):
            consume()
            return False
        raise ValueError(f"过滤约束仅允许字面量右值，拒绝 token: {tk[1]}")

    def parse_col() -> dict[str, str]:
        tk = peek()
        if not tk or tk[0] != "ident" or not _SAFE_IDENT_RE.match(tk[1]):
            raise ValueError(f"过滤约束仅允许合法列名，拒绝 token: {tk[1] if tk else '<eof>'}")
        if not tk[2] and tk[1].lower() in _RESERVED_IDENTS:
            raise ValueError(f"过滤约束拒绝关键字作为列名: {tk[1]}")
        consume()
        if peek() and peek()[0] == "lparen":  # type: ignore[index]
            raise ValueError(f"过滤约束禁止函数调用: {tk[1]}()")
        if peek() and peek()[0] == "dot":  # type: ignore[index]
            consume()
            ct = peek()
            if not ct or ct[0] != "ident" or not _SAFE_IDENT_RE.match(ct[1]):
                raise ValueError(f"过滤约束限定列名非法: {ct[1] if ct else '<eof>'}")
            consume()
            if peek() and peek()[0] == "lparen":  # type: ignore[index]
                raise ValueError(f"过滤约束禁止函数调用: {tk[1]}.{ct[1]}()")
            if peek() and peek()[0] == "dot":  # type: ignore[index]
                raise ValueError("过滤约束仅支持 column 或 table.column")
            return {"table": tk[1], "column": ct[1]}
        return {"column": tk[1]}

    def parse_atom(depth: int) -> dict[str, Any]:
        if depth > _MAX_AST_DEPTH:
            raise ValueError(f"过滤约束括号/逻辑嵌套深度超出上限 ({_MAX_AST_DEPTH})")
        tk = peek()
        if not tk:
            raise ValueError("过滤约束表达式意外结束")
        if tk[0] == "lparen":
            consume()
            if is_kw(peek(), "select") or is_kw(peek(), "with"):
                raise ValueError("过滤约束禁止子查询")
            inner = parse_or(depth + 1)
            if not peek() or peek()[0] != "rparen":  # type: ignore[index]
                raise ValueError("过滤约束缺少右括号")
            consume()
            return inner

        col = parse_col()
        nxt = peek()
        if not nxt:
            raise ValueError(f"过滤约束列 {col['column']} 缺少操作符")

        if is_kw(nxt, "is"):
            consume()
            is_null = True
            if is_kw(peek(), "not"):
                consume()
                is_null = False
            if not is_kw(peek(), "null"):
                raise ValueError("过滤约束 IS 后仅支持 [NOT] NULL")
            consume()
            bump()
            return {"kind": "null_check", **col, "isNull": is_null}

        negate_in = False
        if is_kw(nxt, "not") and is_kw(peek(1), "in"):
            consume()
            negate_in = True
        if is_kw(peek(), "in"):
            consume()
            if not peek() or peek()[0] != "lparen":  # type: ignore[index]
                raise ValueError("过滤约束 IN 后必须跟左括号")
            consume()
            if is_kw(peek(), "select") or is_kw(peek(), "with"):
                raise ValueError("过滤约束 IN 禁止子查询")
            values = [parse_literal()]
            while peek() and peek()[0] == "comma":  # type: ignore[index]
                consume()
                if len(values) >= _MAX_IN_VALUES:
                    raise ValueError(f"过滤约束 IN 列表超出上限 ({_MAX_IN_VALUES})")
                values.append(parse_literal())
            if not peek() or peek()[0] != "rparen":  # type: ignore[index]
                raise ValueError("过滤约束 IN 缺少右括号")
            consume()
            bump()
            node: dict[str, Any] = {"kind": "in", **col, "values": values}
            if negate_in:
                node["negate"] = True
            return node

        if nxt[0] == "op" and nxt[1] in _ALLOWED_COMPARE_OPS:
            consume()
            val = parse_literal()
            bump()
            return {"kind": "compare", **col, "operator": nxt[1], "value": val}

        raise ValueError(f"过滤约束不支持的操作符或表达式: {nxt[1]}")

    def parse_not(depth: int) -> dict[str, Any]:
        if is_kw(peek(), "not"):
            consume()
            bump()
            return {"kind": "not", "item": parse_not(depth + 1)}
        return parse_atom(depth)

    def parse_and(depth: int) -> dict[str, Any]:
        items = [parse_not(depth)]
        while is_kw(peek(), "and"):
            consume()
            items.append(parse_not(depth))
        if len(items) == 1:
            return items[0]
        bump()
        return {"kind": "and", "items": items}

    def parse_or(depth: int) -> dict[str, Any]:
        items = [parse_and(depth)]
        while is_kw(peek(), "or"):
            consume()
            items.append(parse_and(depth))
        if len(items) == 1:
            return items[0]
        bump()
        return {"kind": "or", "items": items}

    ast = parse_or(0)
    if pos != len(tokens):
        raise ValueError(f"过滤约束存在未识别的多余片段: {tokens[pos][1]}")
    return ast


def resolve_constraint_filter_ast(constraint: Mapping[str, Any]) -> dict[str, Any] | None:
    if constraint.get("filter_ast") is not None:
        return validate_filter_ast(constraint["filter_ast"])
    raw_sql = str(constraint.get("sql_filter") or constraint.get("default_where") or "").strip()
    if not raw_sql:
        return None
    return parse_simple_constraint_sql_to_ast(raw_sql)


def compile_filter_ast(
    node: Mapping[str, Any],
    *,
    dialect: str = "postgres",
    param_offset: int = 0,
    table_alias: str | None = None,
    strip_table_qualifier: bool = False,
) -> tuple[str, list[Any], list[str]]:
    params: list[Any] = []
    columns: list[str] = []
    seen_cols: set[str] = set()

    def _ph() -> str:
        if dialect == "postgres":
            return f"${param_offset + len(params)}"
        if dialect == "pyformat":
            return "%s"
        return "?"

    def _qual_col(n: Mapping[str, Any]) -> str:
        col = str(n["column"])
        clow = col.lower()
        if clow not in seen_cols:
            seen_cols.add(clow)
            columns.append(clow)
        col_sql = _quote_ident(col)
        if strip_table_qualifier:
            return col_sql
        if table_alias:
            return f"{_quote_ident(table_alias)}.{col_sql}"
        if n.get("table"):
            return f"{_quote_ident(str(n['table']))}.{col_sql}"
        return col_sql

    def _render(cur: Mapping[str, Any]) -> str:
        kind = str(cur["kind"])
        if kind in ("and", "or"):
            items = cur["items"]
            if len(items) == 1:
                return _render(items[0])
            joiner = " AND " if kind == "and" else " OR "
            return joiner.join(f"({_render(it)})" for it in items)
        if kind == "not":
            return f"NOT ({_render(cur['item'])})"
        if kind == "null_check":
            return f"{_qual_col(cur)} {'IS NULL' if cur['isNull'] else 'IS NOT NULL'}"
        if kind == "in":
            col_sql = _qual_col(cur)
            phs: list[str] = []
            for v in cur["values"]:
                params.append(v)
                phs.append(_ph())
            neg = "NOT IN" if cur.get("negate") else "IN"
            return f"{col_sql} {neg} ({', '.join(phs)})"
        col_sql = _qual_col(cur)
        params.append(cur["value"])
        return f"{col_sql} {cur['operator']} {_ph()}"

    return _render(node), params, columns
