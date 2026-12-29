# SPDX-License-Identifier: Apache-2.0
"""Mapping-driven ABox on-demand projection compiler + policy-version-bound LRU/TTL cache.

Implements the lightweight OBDA principle:
- TBox (ObjectTypes, Properties, Relations, Constraints, Mappings) stays centralized & versioned
- ABox (business instance rows) stays in source databases and is projected on demand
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
                "aliases": [str(a) for a in (t.get("aliases") or [])],
                "table": tbl,
                "column": col,
            })
    return out


def _match_property(props: list[dict[str, Any]], ref: str) -> dict[str, Any] | None:
    rl = str(ref or "").strip().lower()
    for field in ("term_id", "column", "name"):
        for p in props:
            if str(p.get(field) or "").lower() == rl:
                return p
    for p in props:
        if any(a.lower() == rl for a in p.get("aliases") or []):
            return p
    return None


def compile_object_projection(
    records: dict[str, list[dict[str, Any]]],
    request: dict[str, Any],
    *,
    raw_constraints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compile an object-level ABox projection request into parameterized read-only SQL."""
    budget = clamp_query_budget(request.get("budget"))
    limit = max(1, min(int(request.get("limit", 50)), budget["max_rows"]))
    object_ref = str(request.get("objectId") or request.get("object_id") or "").strip()

    root_obj = _find_object_term(records.get("terms") or [], object_ref)
    if not root_obj:
        raise KeyError(f"未找到或无权访问业务对象: {object_ref}")
    root_id = str(root_obj.get("id") or "")
    root_props = _resolve_object_properties(root_obj, records)
    root_table = str(root_obj.get("canonical_table") or (root_props[0]["table"] if root_props else "")).strip()
    if not root_table:
        raise ValueError(f"业务对象 {root_id} 缺少物理表映射")

    req_props = request.get("properties")
    if not req_props:
        req_props = [p["column"] for p in root_props[:20]]
    if not req_props:
        raise PermissionError(f"业务对象 {root_id} 没有可投影的授权字段")

    root_alias = "t0"
    alias_seq = 1
    params: list[Any] = []
    select_parts: list[str] = []
    selected: list[dict[str, Any]] = []
    joins: list[dict[str, Any]] = []
    join_sqls: list[str] = []
    used_aliases: set[str] = set()
    active_obj_ids: set[str] = {root_id}

    def _add_proj(alias: str, oid: str, tid: str, tbl: str, col: str, talias: str) -> None:
        nonlocal alias_seq
        out_alias = _safe_slug(alias)
        if out_alias in used_aliases:
            out_alias = f"{out_alias}_{alias_seq}"
        used_aliases.add(out_alias)
        select_parts.append(f"{talias}.{_quote_ident(col)} AS {_quote_ident(out_alias)}")
        selected.append({"alias": out_alias, "object_id": oid, "term_id": tid, "table": tbl, "column": col})

    for ref in req_props:
        hit = _match_property(root_props, str(ref))
        if not hit:
            raise PermissionError(f"业务对象 {root_id} 不存在或无权访问属性: {ref}")
        _add_proj(hit["column"], root_id, hit["term_id"], hit["table"], hit["column"], root_alias)

    estimated_joins = 0
    for hop in request.get("traverse") or []:
        rel_id = str(hop.get("relationId") or hop.get("relation_id") or "").strip()
        tgt_req = str(hop.get("targetObjectId") or hop.get("target_object_id") or "").strip()
        rel = None
        for r in records.get("relations") or []:
            if rel_id and str(r.get("id") or "") == rel_id:
                rel = r
                break
            if not rel_id and tgt_req:
                rt = str(r.get("relation_type") or "").lower()
                if rt != "has_property" and (
                    (str(r.get("source") or "") == root_id and str(r.get("target") or "") == tgt_req)
                    or (str(r.get("target") or "") == root_id and str(r.get("source") or "") == tgt_req)
                ):
                    rel = r
                    break
        if not rel:
            raise PermissionError(f"未找到或无权遍历关系: {rel_id or tgt_req}")
        rel_src = str(rel.get("source") or "")
        rel_dst = str(rel.get("target") or "")
        target_id = rel_dst if rel_src == root_id else rel_src
        target_obj = _find_object_term(records.get("terms") or [], target_id)
        if not target_obj:
            raise PermissionError(f"目标业务对象不可访问: {target_id}")
        target_props = _resolve_object_properties(target_obj, records)
        target_table = str(target_obj.get("canonical_table") or (target_props[0]["table"] if target_props else "")).strip()
        if not target_table:
            raise ValueError(f"目标业务对象 {target_id} 缺少物理表映射")

        join_keys = rel.get("join_keys") or []
        via_table = str(rel.get("via_table") or "").strip()
        jtype = "INNER" if str(hop.get("joinType") or hop.get("join_type") or "LEFT").upper() == "INNER" else "LEFT"
        hop_cost = 2 if (via_table and len(join_keys) >= 2) else 1
        if estimated_joins + hop_cost > budget["max_joins"]:
            raise ValueError(f"查询预算超限：关联跳转总数超出上限 ({budget['max_joins']})")

        t_alias = f"t{alias_seq}"
        alias_seq += 1
        if via_table and len(join_keys) >= 2:
            b_alias = f"b{alias_seq}"
            alias_seq += 1
            jka, jkb = join_keys[0], join_keys[1]
            if rel_src == root_id:
                on_a = f"{root_alias}.{_quote_ident(jka['target_column'])} = {b_alias}.{_quote_ident(jka['source_column'])}"
                on_b = f"{b_alias}.{_quote_ident(jkb['source_column'])} = {t_alias}.{_quote_ident(jkb['target_column'])}"
            else:
                on_a = f"{root_alias}.{_quote_ident(jkb['target_column'])} = {b_alias}.{_quote_ident(jkb['source_column'])}"
                on_b = f"{b_alias}.{_quote_ident(jka['source_column'])} = {t_alias}.{_quote_ident(jka['target_column'])}"
            join_sqls.append(f"{jtype} JOIN {_quote_table(via_table)} {b_alias} ON {on_a} {jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on_b}")
            joins.append({
                "relation_id": str(rel.get("id") or ""),
                "relation_type": str(rel.get("relation_type") or "associated_with"),
                "cardinality": str(rel.get("cardinality") or "N:M"),
                "source_object_id": root_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "via_table": via_table,
                "join_type": jtype,
                "on": f"{on_a} | {on_b}",
            })
            estimated_joins += 2
        elif len(join_keys) >= 1:
            jk = join_keys[0]
            if rel_src == root_id:
                on_c = f"{root_alias}.{_quote_ident(jk['source_column'])} = {t_alias}.{_quote_ident(jk['target_column'])}"
            else:
                on_c = f"{root_alias}.{_quote_ident(jk['target_column'])} = {t_alias}.{_quote_ident(jk['source_column'])}"
            join_sqls.append(f"{jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on_c}")
            joins.append({
                "relation_id": str(rel.get("id") or ""),
                "relation_type": str(rel.get("relation_type") or "belongs_to"),
                "cardinality": rel.get("cardinality"),
                "source_object_id": root_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "join_type": jtype,
                "on": on_c,
            })
            estimated_joins += 1
        else:
            raise ValueError(f"关系 {rel.get('id')} 缺少结构化 join_keys")

        active_obj_ids.add(target_id)
        hop_props = hop.get("properties") or [p["column"] for p in target_props[:6]]
        tgt_prefix = _safe_slug(str(target_obj.get("name") or target_id))[:16]
        for ref in hop_props:
            hit = _match_property(target_props, str(ref))
            if not hit:
                raise PermissionError(f"目标对象 {target_id} 不存在或无权访问属性: {ref}")
            _add_proj(f"{tgt_prefix}_{hit['column']}", target_id, hit["term_id"], hit["table"], hit["column"], t_alias)

    where_clauses: list[str] = []
    for flt in request.get("filters") or []:
        op = str(flt.get("operator") or "=").upper()
        if op not in _ALLOWED_OPS:
            raise ValueError(f"不支持的过滤操作符: {op}")
        hit = _match_property(root_props, str(flt.get("property") or ""))
        if not hit:
            raise PermissionError(f"过滤字段不可访问: {flt.get('property')}")
        val = flt.get("value")
        if op == "IN":
            if not isinstance(val, list) or not (1 <= len(val) <= 100):
                raise ValueError("IN 过滤值必须是 1..100 项数组")
            placeholders = ", ".join(["%s"] * len(val))
            params.extend([str(v) for v in val])
            where_clauses.append(f"{root_alias}.{_quote_ident(hit['column'])} IN ({placeholders})")
        else:
            params.append(val)
            where_clauses.append(f"{root_alias}.{_quote_ident(hit['column'])} {op} %s")

    active_term_ids = {p["term_id"] for p in selected}
    applied_constraints: list[dict[str, Any]] = []
    for c in (raw_constraints if raw_constraints is not None else (records.get("constraints") or [])):
        raw_filter = str(c.get("sql_filter") or c.get("default_where") or "").strip()
        if not raw_filter:
            continue
        target = str(c.get("target") or "").strip()
        if (not target or target in active_obj_ids or target in active_term_ids) and not re.search(r";|--|/\*", raw_filter):
            applied_constraints.append({"id": str(c.get("id") or ""), "sql_filter": raw_filter, "scope": c.get("scope")})
            where_clauses.append(f"({raw_filter})")

    order_parts: list[str] = []
    for ob in request.get("orderBy") or request.get("order_by") or []:
        hit = _match_property(root_props, str(ob.get("property") or ""))
        if not hit:
            continue
        direction = "DESC" if str(ob.get("direction") or "ASC").upper() == "DESC" else "ASC"
        order_parts.append(f"{root_alias}.{_quote_ident(hit['column'])} {direction}")

    sql_parts = [
        f"SELECT {', '.join(select_parts)}",
        f"FROM {_quote_table(root_table)} {root_alias}",
        *join_sqls,
    ]
    if where_clauses:
        sql_parts.append(f"WHERE {' AND '.join(where_clauses)}")
    if order_parts:
        sql_parts.append(f"ORDER BY {', '.join(order_parts)}")
    sql_parts.append(f"LIMIT {limit}")
    sql = " ".join(sql_parts)
    display_sql = (
        f"{sql}\n/* TBox 强制约束已注入: {', '.join(c['id'] for c in applied_constraints)} */"
        if applied_constraints
        else sql
    )

    return {
        "object_id": root_id,
        "object_name": str(root_obj.get("name") or root_id),
        "canonical_table": root_table,
        "sql": sql,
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
            exp, pver, over, val = item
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

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self._store),
                "max_entries": self.max_entries,
                "hits": self.hits,
                "misses": self.misses,
                "default_ttl_ms": self.default_ttl_ms,
            }
