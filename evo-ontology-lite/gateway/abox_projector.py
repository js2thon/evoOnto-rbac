# SPDX-License-Identifier: Apache-2.0
"""Mapping-driven ABox on-demand projection compiler + policy-version-bound LRU/TTL cache.

Implements the lightweight OBDA principle:
- TBox (ObjectTypes, Properties, Relations, Constraints, Mappings) stays centralized & versioned
- ABox (business instance rows) stays in source databases and is projected on demand
- Supports multi-hop traversals, cross-object filters, metric aggregates, dialect-aware placeholders,
  and tightly scoped mandatory TBox sql_filter constraints separated into sql vs guard_sql
- Cache keys strictly bind (user_id, role, policy_version, ontology_version, request_hash)
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_OPS = frozenset({"=", "!=", ">", ">=", "<", "<=", "IN", "LIKE"})
_ALLOWED_AGG_FNS = frozenset({"COUNT", "SUM", "AVG", "MIN", "MAX"})
_UNSAFE_CONSTRAINT_RE = re.compile(
    r"[;]|--|/\*|\b(union|drop|delete|insert|update|alter|create|grant|revoke|exec|pg_sleep|pg_read_file)\b",
    re.IGNORECASE,
)


def _quote_ident(part: str) -> str:
    if not _SAFE_IDENT_RE.match(part):
        raise ValueError(f"非法 SQL 标识符: {part}")
    return f'"{part}"'


def _quote_table(full_table: str) -> str:
    parts = [p for p in str(full_table or "").strip().split(".") if p]
    if not parts or len(parts) > 2:
        raise ValueError(f"非法物理表名: {full_table}")
    return ".".join(_quote_ident(p) for p in parts)


def _safe_slug(val: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(val or "").lower()).strip("_") or "col"


def clamp_query_budget(budget: dict[str, Any] | None = None) -> dict[str, int]:
    b = budget or {}
    return {
        "max_rows": max(1, min(int(b.get("max_rows", b.get("maxRows", 100))), 200)),
        "max_joins": max(0, min(int(b.get("max_joins", b.get("maxJoins", 4))), 6)),
        "max_execution_ms": max(500, min(int(b.get("max_execution_ms", b.get("maxExecutionMs", 8000))), 8000)),
        "ttl_ms": max(1000, min(int(b.get("ttl_ms", b.get("ttlMs", 30000))), 300000)),
    }


def _find_object_term(terms: list[dict[str, Any]], query: str) -> dict[str, Any] | None:
    ql = str(query or "").strip().lower()
    for t in terms:
        if str(t.get("id") or "").lower() == ql:
            return t
    for t in terms:
        if str(t.get("type") or "").lower() == "entity" and str(t.get("name") or "").lower() == ql:
            return t
    for t in terms:
        if str(t.get("type") or "").lower() == "entity":
            if any(str(a).lower() == ql for a in (t.get("aliases") or [])):
                return t
    return None


def _resolve_object_properties(obj_term: dict[str, Any], records: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    obj_id = str(obj_term.get("id") or "")
    prop_tids = {
        str(r.get("target") or "")
        for r in records.get("relations") or []
        if str(r.get("relation_type") or "").lower() == "has_property" and str(r.get("source") or "") == obj_id
    }
    term_by_id = {str(t.get("id") or ""): t for t in records.get("terms") or []}
    canonical = str(obj_term.get("canonical_table") or "").strip().lower()

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in records.get("mappings") or []:
        tid = str(m.get("term_id") or m.get("target_term") or "")
        tbl = str(m.get("table") or "").strip()
        col = str(m.get("column") or "").strip()
        if not (tbl and col):
            continue
        if tid in prop_tids or (canonical and tbl.lower() == canonical):
            key = f"{tid}|{col.lower()}"
            if key in seen:
                continue
            seen.add(key)
            t = term_by_id.get(tid) or {}
            out.append({
                "term_id": tid,
                "name": str(t.get("name") or col),
                "table": tbl,
                "column": col,
            })
    return out


def _match_property(props: list[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    ql = str(ref or "").strip().lower()
    for p in props:
        if p["column"].lower() == ql:
            return p
    for p in props:
        if p["term_id"].lower() == ql:
            return p
    for p in props:
        if p["name"].lower() == ql:
            return p
    return None


def compile_object_projection(
    records: dict[str, list[dict[str, Any]]],
    request: dict[str, Any],
    *,
    raw_constraints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compile an object-level ABox projection request into parameterized read-only SQL."""
    raw_dialect = str(request.get("dialect") or "pyformat").lower()
    dialect = raw_dialect if raw_dialect in ("postgres", "pyformat", "sqlite") else "pyformat"
    budget = clamp_query_budget(request.get("budget"))
    limit = max(1, min(int(request.get("limit", 50)), budget["max_rows"]))
    object_ref = str(request.get("objectId") or request.get("object_id") or "").strip()

    terms = records.get("terms") or []
    root_obj = _find_object_term(terms, object_ref)
    if not root_obj:
        raise KeyError(f"未找到或无权访问业务对象: {object_ref}")
    root_id = str(root_obj.get("id") or "")
    root_props = _resolve_object_properties(root_obj, records)
    root_table = str(root_obj.get("canonical_table") or (root_props[0]["table"] if root_props else "")).strip()
    if not root_table:
        raise ValueError(f"业务对象 {root_id} 缺少物理表映射")

    aggregates = request.get("aggregates") or []
    has_aggregates = bool(aggregates)
    req_props = request.get("properties")
    if not req_props:
        req_props = [] if has_aggregates else [p["column"] for p in root_props[:20]]
    if not has_aggregates and not req_props:
        raise PermissionError(f"业务对象 {root_id} 没有可投影的授权字段")

    root_alias = "t0"
    alias_seq = 1
    params: list[Any] = []
    select_parts: list[str] = []
    selected: list[dict[str, Any]] = []
    joins: list[dict[str, Any]] = []
    join_sqls: list[str] = []
    used_aliases: set[str] = set()
    alias_by_obj: dict[str, str] = {root_id: root_alias}
    props_by_obj: dict[str, list[dict[str, Any]]] = {root_id: root_props}
    table_by_obj: dict[str, str] = {root_id: root_table.lower()}
    active_tables: set[str] = {root_table.lower()}

    def _next_alias(raw: str) -> str:
        nonlocal alias_seq
        out_alias = _safe_slug(raw)
        if out_alias in used_aliases:
            out_alias = f"{out_alias}_{alias_seq}"
            alias_seq += 1
        used_aliases.add(out_alias)
        return out_alias

    def _add_proj(alias: str, oid: str, tid: str, tbl: str, col: str, talias: str) -> None:
        out_alias = _next_alias(alias)
        select_parts.append(f"{talias}.{_quote_ident(col)} AS {_quote_ident(out_alias)}")
        selected.append({"alias": out_alias, "object_id": oid, "term_id": tid, "table": tbl, "column": col})

    for ref in req_props:
        hit = _match_property(root_props, str(ref))
        if not hit:
            raise PermissionError(f"业务对象 {root_id} 不存在或无权访问属性: {ref}")
        _add_proj(hit["column"], root_id, hit["term_id"], hit["table"], hit["column"], root_alias)

    estimated_joins = 0
    for hop in request.get("traverse") or []:
        from_ref = str(hop.get("fromObjectId") or hop.get("from_object_id") or "").strip()
        from_obj = _find_object_term(terms, from_ref) if from_ref else root_obj
        from_id = str(from_obj.get("id") or "") if from_obj else ""
        from_alias = alias_by_obj.get(from_id)
        if not from_obj or not from_alias:
            raise ValueError(f"遍历起点对象未挂载或不可访问: {from_ref or root_id}")

        rel_id = str(hop.get("relationId") or hop.get("relation_id") or "").strip()
        tgt_req = str(hop.get("targetObjectId") or hop.get("target_object_id") or "").strip()
        tgt_match = _find_object_term(terms, tgt_req) if tgt_req else None
        tgt_id_norm = str(tgt_match.get("id") or "") if tgt_match else tgt_req
        rel = None
        for r in records.get("relations") or []:
            if rel_id and str(r.get("id") or "") == rel_id:
                if str(r.get("source") or "") == from_id or str(r.get("target") or "") == from_id:
                    rel = r
                    break
            if not rel_id and tgt_id_norm:
                rt = str(r.get("relation_type") or "").lower()
                if rt != "has_property" and (
                    (str(r.get("source") or "") == from_id and str(r.get("target") or "") == tgt_id_norm)
                    or (str(r.get("target") or "") == from_id and str(r.get("source") or "") == tgt_id_norm)
                ):
                    rel = r
                    break
        if not rel:
            raise PermissionError(f"未找到或无权遍历关系: {rel_id or tgt_req}")
        rel_src = str(rel.get("source") or "")
        rel_dst = str(rel.get("target") or "")
        target_id = rel_dst if rel_src == from_id else rel_src
        target_obj = _find_object_term(terms, target_id)
        if not target_obj:
            raise PermissionError(f"目标业务对象不可访问: {target_id}")
        target_props = _resolve_object_properties(target_obj, records)
        target_table = str(target_obj.get("canonical_table") or (target_props[0]["table"] if target_props else "")).strip()
        if not target_table:
            raise ValueError(f"目标业务对象 {target_id} 缺少物理表映射")

        join_keys = rel.get("join_keys") or []
        via_table = str(rel.get("via_table") or "").strip()
        jtype = "INNER" if str(hop.get("joinType") or hop.get("join_type") or "").upper() == "INNER" else "LEFT"
        hop_cost = 2 if (via_table and len(join_keys) >= 2) else 1
        if estimated_joins + hop_cost > budget["max_joins"]:
            raise ValueError(f"查询预算超限：关联跳转总数超出上限 ({budget['max_joins']})")

        t_alias = f"t{alias_seq}"
        alias_seq += 1
        if via_table and len(join_keys) >= 2:
            b_alias = f"b{alias_seq}"
            alias_seq += 1
            jk_a, jk_b = join_keys[0], join_keys[1]
            if rel_src == from_id:
                on_a = f"{from_alias}.{_quote_ident(jk_a['target_column'])} = {b_alias}.{_quote_ident(jk_a['source_column'])}"
                on_b = f"{b_alias}.{_quote_ident(jk_b['source_column'])} = {t_alias}.{_quote_ident(jk_b['target_column'])}"
            else:
                on_a = f"{from_alias}.{_quote_ident(jk_b['target_column'])} = {b_alias}.{_quote_ident(jk_b['source_column'])}"
                on_b = f"{b_alias}.{_quote_ident(jk_a['source_column'])} = {t_alias}.{_quote_ident(jk_a['target_column'])}"
            join_sqls.append(f"{jtype} JOIN {_quote_table(via_table)} {b_alias} ON {on_a} {jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on_b}")
            joins.append({
                "relation_id": str(rel.get("id") or ""),
                "relation_type": str(rel.get("relation_type") or "associated_with"),
                "cardinality": rel.get("cardinality") or "N:M",
                "source_object_id": from_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "via_table": via_table,
                "join_type": jtype,
                "on": f"{on_a} | {on_b}",
            })
            active_tables.add(via_table.lower())
            estimated_joins += 2
        elif len(join_keys) >= 1:
            jk = join_keys[0]
            if rel_src == from_id:
                on_c = f"{from_alias}.{_quote_ident(jk['source_column'])} = {t_alias}.{_quote_ident(jk['target_column'])}"
            else:
                on_c = f"{from_alias}.{_quote_ident(jk['target_column'])} = {t_alias}.{_quote_ident(jk['source_column'])}"
            join_sqls.append(f"{jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on_c}")
            joins.append({
                "relation_id": str(rel.get("id") or ""),
                "relation_type": str(rel.get("relation_type") or "belongs_to"),
                "cardinality": rel.get("cardinality"),
                "source_object_id": from_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "join_type": jtype,
                "on": on_c,
            })
            estimated_joins += 1
        else:
            raise ValueError(f"关系 {rel.get('id')} 缺少结构化 join_keys")

        alias_by_obj[target_id] = t_alias
        props_by_obj[target_id] = target_props
        table_by_obj[target_id] = target_table.lower()
        active_tables.add(target_table.lower())

        hop_props = hop.get("properties")
        if hop_props is None:
            hop_props = [] if has_aggregates else [p["column"] for p in target_props[:6]]
        tgt_prefix = _safe_slug(str(target_obj.get("name") or target_id))[:16]
        for ref in hop_props:
            hit = _match_property(target_props, str(ref))
            if not hit:
                raise PermissionError(f"目标对象 {target_id} 不存在或无权访问属性: {ref}")
            _add_proj(f"{tgt_prefix}_{hit['column']}", target_id, hit["term_id"], hit["table"], hit["column"], t_alias)

    def _resolve_ref(prop_ref: str, obj_ref: str = "") -> tuple[str, str, dict[str, Any]]:
        obj = _find_object_term(terms, obj_ref) if obj_ref else root_obj
        oid = str(obj.get("id") or "") if obj else ""
        alias = alias_by_obj.get(oid)
        props = props_by_obj.get(oid)
        if not alias or props is None:
            raise PermissionError(f"引用的业务对象未挂载或无权访问: {obj_ref or root_id}")
        prop = _match_property(props, prop_ref)
        if not prop:
            raise PermissionError(f"业务对象 {oid} 不存在或无权访问属性: {prop_ref}")
        return oid, alias, prop

    group_by_parts: list[str] = []
    for gb in request.get("groupBy") or request.get("group_by") or []:
        oid, talias, prop = _resolve_ref(str(gb.get("property") or ""), str(gb.get("objectId") or gb.get("object_id") or ""))
        group_by_parts.append(f"{talias}.{_quote_ident(prop['column'])}")
        if not any(p["object_id"] == oid and p["column"].lower() == prop["column"].lower() for p in selected):
            _add_proj(prop["column"], oid, prop["term_id"], prop["table"], prop["column"], talias)

    for agg in aggregates:
        fn = str(agg.get("function") or "").upper()
        if fn not in _ALLOWED_AGG_FNS:
            raise ValueError(f"不支持的聚合函数: {fn}")
        prop_name = str(agg.get("property") or "").strip()
        if fn == "COUNT" and (not prop_name or prop_name == "*"):
            out_alias = _next_alias(str(agg.get("alias") or "row_count"))
            select_parts.append(f"COUNT(*) AS {_quote_ident(out_alias)}")
            selected.append({"alias": out_alias, "object_id": root_id, "term_id": "", "table": root_table, "column": "*", "aggregate": fn})
        else:
            oid, talias, prop = _resolve_ref(prop_name, str(agg.get("objectId") or agg.get("object_id") or ""))
            out_alias = _next_alias(str(agg.get("alias") or f"{fn.lower()}_{prop['column']}"))
            select_parts.append(f"{fn}({talias}.{_quote_ident(prop['column'])}) AS {_quote_ident(out_alias)}")
            selected.append({"alias": out_alias, "object_id": oid, "term_id": prop["term_id"], "table": prop["table"], "column": prop["column"], "aggregate": fn})

    user_where_clauses: list[str] = []
    for flt in request.get("filters") or []:
        op = str(flt.get("operator") or "=").upper()
        if op not in _ALLOWED_OPS:
            raise ValueError(f"不支持的过滤操作符: {op}")
        _oid, talias, hit = _resolve_ref(str(flt.get("property") or ""), str(flt.get("objectId") or flt.get("object_id") or ""))
        val = flt.get("value")
        if op == "IN":
            if not isinstance(val, list) or not (1 <= len(val) <= 100):
                raise ValueError("IN 过滤值必须是 1..100 项数组")
            if dialect == "postgres":
                params.append([str(v) for v in val])
                user_where_clauses.append(f"{talias}.{_quote_ident(hit['column'])}::text = ANY(${len(params)}::text[])")
            else:
                ph = "%s" if dialect == "pyformat" else "?"
                placeholders = ", ".join([ph] * len(val))
                params.extend([str(v) for v in val])
                user_where_clauses.append(f"{talias}.{_quote_ident(hit['column'])} IN ({placeholders})")
        else:
            params.append(val)
            ph = f"${len(params)}" if dialect == "postgres" else ("%s" if dialect == "pyformat" else "?")
            user_where_clauses.append(f"{talias}.{_quote_ident(hit['column'])} {op} {ph}")

    active_obj_ids = set(alias_by_obj.keys())
    active_term_ids = {p["term_id"] for p in selected if p.get("term_id")}
    applied_constraints: list[dict[str, Any]] = []
    constraint_where_clauses: list[str] = []
    for c in (raw_constraints if raw_constraints is not None else (records.get("constraints") or [])):
        raw_filter = str(c.get("sql_filter") or c.get("default_where") or "").strip()
        if not raw_filter:
            continue
        target = str(c.get("target") or "").strip()
        tbl_raw = str(c.get("table") or "").strip().lower()
        # Tight scope: MUST match an active object/term OR an active table (never broadcast globally)
        matches_target = bool(target) and (target in active_obj_ids or target in active_term_ids)
        matches_table = bool(tbl_raw) and (tbl_raw in active_tables)
        if not (matches_target or matches_table):
            continue
        if _UNSAFE_CONSTRAINT_RE.search(raw_filter):
            raise ValueError(f"拒绝不安全的强制过滤约束 ({c.get('id') or 'unknown'}): {raw_filter}")
        inferred_table = tbl_raw or table_by_obj.get(target) or next(
            (p["table"].lower() for p in selected if p.get("term_id") == target), root_table.lower()
        )
        applied_constraints.append({
            "id": str(c.get("id") or ""),
            "table": inferred_table,
            "sql_filter": raw_filter,
            "scope": c.get("scope"),
        })
        constraint_where_clauses.append(f"({raw_filter})")

    order_parts: list[str] = []
    for ob in request.get("orderBy") or request.get("order_by") or []:
        direction = "DESC" if str(ob.get("direction") or "ASC").upper() == "DESC" else "ASC"
        ref_name = str(ob.get("property") or "").strip()
        agg_match = next((p for p in selected if p.get("aggregate") and p["alias"].lower() == ref_name.lower()), None)
        if agg_match:
            order_parts.append(f"{_quote_ident(agg_match['alias'])} {direction}")
            continue
        try:
            _oid, talias, hit = _resolve_ref(ref_name, str(ob.get("objectId") or ob.get("object_id") or ""))
            order_parts.append(f"{talias}.{_quote_ident(hit['column'])} {direction}")
        except PermissionError:
            continue

    def _build_sql(where_list: list[str]) -> str:
        parts = [
            f"SELECT {', '.join(select_parts)}",
            f"FROM {_quote_table(root_table)} {root_alias}",
            *join_sqls,
        ]
        if where_list:
            parts.append(f"WHERE {' AND '.join(where_list)}")
        if group_by_parts:
            parts.append(f"GROUP BY {', '.join(group_by_parts)}")
        if order_parts:
            parts.append(f"ORDER BY {', '.join(order_parts)}")
        parts.append(f"LIMIT {limit}")
        return " ".join(parts)

    sql = _build_sql([*user_where_clauses, *constraint_where_clauses])
    guard_sql = _build_sql(user_where_clauses)
    display_sql = (
        f"{sql}\n/* TBox 强制约束已注入: {', '.join(c['id'] for c in applied_constraints)} */"
        if applied_constraints
        else sql
    )

    return {
        "object_id": root_id,
        "object_name": str(root_obj.get("name") or root_id),
        "canonical_table": root_table,
        "dialect": dialect,
        "sql": sql,
        "guard_sql": guard_sql,
        "display_sql": display_sql,
        "params": params,
        "selected_projections": selected,
        "joins": joins,
        "applied_constraints": applied_constraints,
        "estimated_joins": estimated_joins,
        "limit": limit,
        "budget": budget,
    }


class PolicyBoundAboxCache:
    """Thread-safe bounded LRU+TTL cache strictly bound to (user_id, role, policy_version, ontology_version)."""

    def __init__(self, max_entries: int = 256, default_ttl_ms: int = 30000) -> None:
        self.max_entries = max(16, min(max_entries, 2048))
        self.default_ttl_ms = max(1000, min(default_ttl_ms, 300000))
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, str, str, Any]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def build_key(
        user_id: str,
        role: str,
        policy_version: str,
        ontology_version: str,
        request_payload: Any,
    ) -> tuple[str, str]:
        canonical = json.dumps(request_payload, sort_keys=True, ensure_ascii=False, default=str)
        req_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        scope = f"u={user_id}|r={role}|p={policy_version}|o={ontology_version}"
        return f"{scope}|q={req_hash}", scope

    def get(self, key: str, now_ms: float | None = None) -> Any | None:
        now = now_ms if now_ms is not None else time.time() * 1000.0
        with self._lock:
            item = self._store.get(key)
            if item is None:
                self.misses += 1
                return None
            exp, _pver, _over, val = item
            if exp <= now:
                del self._store[key]
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
            return val

    def set(
        self,
        key: str,
        value: Any,
        *,
        policy_version: str,
        ontology_version: str,
        ttl_ms: int | None = None,
        now_ms: float | None = None,
    ) -> None:
        now = now_ms if now_ms is not None else time.time() * 1000.0
        ttl = max(1000, min(ttl_ms if ttl_ms is not None else self.default_ttl_ms, 300000))
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (now + ttl, policy_version, ontology_version, value)
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def invalidate_ontology_version(self, ontology_version: str | None = None) -> int:
        with self._lock:
            if not ontology_version:
                n = len(self._store)
                self._store.clear()
                return n
            keys = [k for k, (_, _, over, _) in self._store.items() if over == ontology_version]
            for k in keys:
                del self._store[k]
            return len(keys)

    def invalidate_policy_version(self, policy_version: str | None = None) -> int:
        with self._lock:
            if not policy_version:
                n = len(self._store)
                self._store.clear()
                return n
            keys = [k for k, (_, pver, _, _) in self._store.items() if pver == policy_version]
            for k in keys:
                del self._store[k]
            return len(keys)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._store),
                "max_entries": self.max_entries,
                "hits": self.hits,
                "misses": self.misses,
                "default_ttl_ms": self.default_ttl_ms,
            }
