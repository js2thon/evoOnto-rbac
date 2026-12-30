# SPDX-License-Identifier: Apache-2.0
"""Mapping-driven ABox on-demand projection compiler + policy-version-bound LRU/TTL cache.

Connected to the unified typed ontology kernel (`ontology_kernel.py`):
- Canonical object types & inherited properties from `subclass_of` / `equivalent_class`
- Multi-shard `source_tables` UNION ALL with all shards registered in active_tables
- Executable explicit & inferred traversals (inverse_of, symmetric, equivalent_class, 2-hop property_chain)
- 1:N / N:M aggregate fan-out warnings with identity distinct hints
- Optional parameterized `business_lifecycle` filtering
- Tightly scoped mandatory TBox sql_filter constraints separated into sql vs guard_sql
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any

from .filter_ast import compile_filter_ast, resolve_constraint_filter_ast
from .ontology_kernel import compile_ontology_graph, flip_cardinality

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_OPS = frozenset({"=", "!=", ">", ">=", "<", "<=", "IN", "LIKE"})
_ALLOWED_AGG_FNS = frozenset({"COUNT", "SUM", "AVG", "MIN", "MAX"})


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


def _find_kernel_object(graph: dict[str, Any], query: str) -> dict[str, Any] | None:
    ql = str(query or "").strip().lower()
    if not ql:
        return None
    objs = graph["object_types"].values()
    for o in objs:
        if o["id"].lower() == ql:
            return o
    for o in objs:
        if o["name"].lower() == ql:
            return o
    for o in objs:
        if any(str(a).lower() == ql for a in (o.get("aliases") or [])):
            return o
    return None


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


def _is_executable_edge(edge: dict[str, Any]) -> bool:
    return bool(edge.get("join_keys")) or bool(edge.get("chain_steps") and len(edge["chain_steps"]) >= 2)


def _find_traversable_edge(graph: dict[str, Any], from_id: str, hop: dict[str, Any]) -> dict[str, Any] | None:
    rel_id = str(hop.get("relationId") or hop.get("relation_id") or "").strip()
    rel_type = str(hop.get("relationType") or hop.get("relation_type") or "").strip().lower()
    tgt_req = str(hop.get("targetObjectId") or hop.get("target_object_id") or "").strip()
    tgt_match = _find_kernel_object(graph, tgt_req) if tgt_req else None
    tgt_id = tgt_match["id"] if tgt_match else tgt_req

    def _matches(e: dict[str, Any], allow_reverse: bool) -> bool:
        dir_ok = (e["source"] == from_id or e["target"] == from_id) if allow_reverse else (e["source"] == from_id)
        if not dir_ok:
            return False
        if rel_id:
            if e["id"] == rel_id:
                return True
            if e["relation_type"] == rel_id.lower() and (
                not tgt_id or ((e["source"] == tgt_id or e["target"] == tgt_id) if allow_reverse else (e["target"] == tgt_id))
            ):
                return True
            return False
        if rel_type and e["relation_type"] != rel_type:
            return False
        if tgt_id:
            if allow_reverse:
                return (e["source"] == from_id and e["target"] == tgt_id) or (e["target"] == from_id and e["source"] == tgt_id)
            return e["source"] == from_id and e["target"] == tgt_id
        return bool(rel_type)

    for e in graph["explicit_object_relations"]:
        if _matches(e, True):
            return e
    for e in graph["inferred_object_relations"]:
        if _is_executable_edge(e) and e["id"] == rel_id and e["source"] == from_id:
            return e
    for e in graph["inferred_object_relations"]:
        if _is_executable_edge(e) and _matches(e, False):
            return e
    return None


def _eff_cardinality(edge: dict[str, Any], from_id: str) -> str | None:
    card = edge.get("cardinality")
    if not card:
        return None
    return card.upper() if edge["source"] == from_id else flip_cardinality(card)


def _is_fan_out(card: str | None) -> bool:
    return bool(card) and card.strip().upper() in {"1:N", "N:M", "M:N"}


def _single_on(jk: dict[str, str], from_alias: str, t_alias: str, forward: bool) -> str:
    if forward:
        return f"{from_alias}.{_quote_ident(jk['source_column'])} = {t_alias}.{_quote_ident(jk['target_column'])}"
    return f"{from_alias}.{_quote_ident(jk['target_column'])} = {t_alias}.{_quote_ident(jk['source_column'])}"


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
    apply_lc = bool(request.get("applyLifecycleFilter") or request.get("apply_lifecycle_filter"))

    graph = compile_ontology_graph(records)
    root_obj = _find_kernel_object(graph, object_ref)
    if not root_obj:
        raise KeyError(f"未找到或无权访问业务对象: {object_ref}")
    root_id = root_obj["id"]
    root_props = list(root_obj["properties"])
    root_table = str(root_obj["canonical_table"] or (root_props[0]["table"] if root_props else "")).strip()
    if not root_table:
        raise ValueError(f"业务对象 {root_id} 缺少物理表映射")

    source_tables: list[str] = list(root_obj.get("source_tables") or [])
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
    fan_out_warnings: list[dict[str, Any]] = []
    used_aliases: set[str] = set()
    alias_by_obj: dict[str, str] = {root_id: root_alias}
    props_by_obj: dict[str, list[dict[str, Any]]] = {root_id: root_props}
    table_by_obj: dict[str, str] = {root_id: root_table.lower()}
    obj_by_id: dict[str, dict[str, Any]] = {root_id: root_obj}
    active_tables: set[str] = {t.lower() for t in source_tables} if source_tables else {root_table.lower()}
    shard_cols: set[str] = {p["column"] for p in root_props} if len(source_tables) > 1 else set()

    def _next_alias(raw: str) -> str:
        nonlocal alias_seq
        out_alias = _safe_slug(raw)
        if out_alias in used_aliases:
            out_alias = f"{out_alias}_{alias_seq}"
            alias_seq += 1
        used_aliases.add(out_alias)
        return out_alias

    def _add_proj(alias: str, oid: str, tid: str, tbl: str, col: str, talias: str, inherited_from: str | None = None) -> None:
        out_alias = _next_alias(alias)
        select_parts.append(f"{talias}.{_quote_ident(col)} AS {_quote_ident(out_alias)}")
        entry: dict[str, Any] = {"alias": out_alias, "object_id": oid, "term_id": tid, "table": tbl, "column": col}
        if inherited_from:
            entry["inherited_from"] = inherited_from
        selected.append(entry)

    for ref in req_props:
        hit = _match_property(root_props, str(ref))
        if not hit:
            raise PermissionError(f"业务对象 {root_id} 不存在或无权访问属性: {ref}")
        _add_proj(hit["column"], root_id, hit["term_id"], hit["table"], hit["column"], root_alias, hit.get("inherited_from"))

    estimated_joins = 0
    for hop in request.get("traverse") or []:
        from_ref = str(hop.get("fromObjectId") or hop.get("from_object_id") or "").strip()
        from_obj = _find_kernel_object(graph, from_ref) if from_ref else root_obj
        from_id = from_obj["id"] if from_obj else ""
        from_alias = alias_by_obj.get(from_id)
        if not from_obj or not from_alias:
            raise ValueError(f"遍历起点对象未挂载或不可访问: {from_ref or root_id}")

        edge = _find_traversable_edge(graph, from_id, hop)
        if not edge:
            raise PermissionError(
                f"未找到或无权遍历关系: {hop.get('relationId') or hop.get('relation_id') or hop.get('relationType') or hop.get('targetObjectId') or hop.get('target_object_id')}"
            )
        target_id = edge["target"] if edge["source"] == from_id else edge["source"]
        target_obj = _find_kernel_object(graph, target_id)
        if not target_obj:
            raise PermissionError(f"目标业务对象不可访问: {target_id}")
        target_props = list(target_obj["properties"])
        target_table = str(target_obj["canonical_table"] or (target_props[0]["table"] if target_props else "")).strip()
        if not target_table:
            raise ValueError(f"目标业务对象 {target_id} 缺少物理表映射")

        jtype = "INNER" if str(hop.get("joinType") or hop.get("join_type") or "").upper() == "INNER" else "LEFT"
        eff_card = _eff_cardinality(edge, from_id)
        prov_meta: dict[str, Any] = (
            {"is_inferred": True, "axiom": edge.get("axiom"), "derived_from": edge.get("derived_from")}
            if edge.get("is_inferred")
            else {}
        )
        t_alias = f"t{alias_seq}"
        alias_seq += 1

        chain_steps = edge.get("chain_steps")
        join_keys = edge.get("join_keys") or []
        via_table = str(edge.get("via_table") or "").strip()

        if chain_steps and len(chain_steps) == 2:
            s1, s2 = chain_steps[0], chain_steps[1]
            mid_obj = _find_kernel_object(graph, s1["target"])
            mid_table = str(s1.get("intermediate_table") or (mid_obj or {}).get("canonical_table") or s1["join_keys"][0]["target_table"]).strip()
            if estimated_joins + 2 > budget["max_joins"]:
                raise ValueError(f"查询预算超限：关联跳转总数超出上限 ({budget['max_joins']})")
            m_alias = f"m{alias_seq}"
            alias_seq += 1
            jk1, jk2 = s1["join_keys"][0], s2["join_keys"][0]
            if from_id == root_id and len(source_tables) > 1:
                shard_cols.add(jk1["source_column"])
            on1 = _single_on(jk1, from_alias, m_alias, True)
            on2 = _single_on(jk2, m_alias, t_alias, True)
            join_sqls.append(f"{jtype} JOIN {_quote_table(mid_table)} {m_alias} ON {on1} {jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on2}")
            joins.append({
                "relation_id": edge["id"],
                "relation_type": edge["relation_type"],
                "cardinality": eff_card,
                "source_object_id": from_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "via_table": mid_table,
                "join_type": jtype,
                "on": f"{on1} | {on2}",
                **prov_meta,
            })
            active_tables.add(mid_table.lower())
            estimated_joins += 2
        elif via_table and len(join_keys) >= 2:
            if estimated_joins + 2 > budget["max_joins"]:
                raise ValueError(f"查询预算超限：关联跳转总数超出上限 ({budget['max_joins']})")
            b_alias = f"b{alias_seq}"
            alias_seq += 1
            jk_a, jk_b = join_keys[0], join_keys[1]
            forward = edge["source"] == from_id
            if from_id == root_id and len(source_tables) > 1:
                shard_cols.add(jk_a["target_column"] if forward else jk_b["target_column"])
            if forward:
                on_a = f"{from_alias}.{_quote_ident(jk_a['target_column'])} = {b_alias}.{_quote_ident(jk_a['source_column'])}"
                on_b = f"{b_alias}.{_quote_ident(jk_b['source_column'])} = {t_alias}.{_quote_ident(jk_b['target_column'])}"
            else:
                on_a = f"{from_alias}.{_quote_ident(jk_b['target_column'])} = {b_alias}.{_quote_ident(jk_b['source_column'])}"
                on_b = f"{b_alias}.{_quote_ident(jk_a['source_column'])} = {t_alias}.{_quote_ident(jk_a['target_column'])}"
            join_sqls.append(f"{jtype} JOIN {_quote_table(via_table)} {b_alias} ON {on_a} {jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on_b}")
            joins.append({
                "relation_id": edge["id"],
                "relation_type": edge["relation_type"],
                "cardinality": eff_card or "N:M",
                "source_object_id": from_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "via_table": via_table,
                "join_type": jtype,
                "on": f"{on_a} | {on_b}",
                **prov_meta,
            })
            active_tables.add(via_table.lower())
            estimated_joins += 2
        elif len(join_keys) >= 1:
            if estimated_joins + 1 > budget["max_joins"]:
                raise ValueError(f"查询预算超限：关联跳转总数超出上限 ({budget['max_joins']})")
            jk = join_keys[0]
            forward = edge["source"] == from_id
            mapped_cols = graph.get("mapped_columns_by_table") or {}
            if edge.get("is_inferred") and mapped_cols:
                from_tbl_key = (table_by_obj.get(from_id) or "").lower()
                tgt_tbl_key = target_table.lower()
                from_col = (jk["source_column"] if forward else jk["target_column"]).lower()
                tgt_col = (jk["target_column"] if forward else jk["source_column"]).lower()
                from_set = mapped_cols.get(from_tbl_key)
                tgt_set = mapped_cols.get(tgt_tbl_key)
                if (from_set is not None and from_col not in from_set) or (tgt_set is not None and tgt_col not in tgt_set):
                    raise ValueError(f"推导关系 {edge['id']} 的连接键未通过新对象物理映射校验，禁止直接生成 JOIN")
            if from_id == root_id and len(source_tables) > 1:
                shard_cols.add(jk["source_column"] if forward else jk["target_column"])
            on_c = _single_on(jk, from_alias, t_alias, forward)
            join_sqls.append(f"{jtype} JOIN {_quote_table(target_table)} {t_alias} ON {on_c}")
            joins.append({
                "relation_id": edge["id"],
                "relation_type": edge["relation_type"],
                "cardinality": eff_card,
                "source_object_id": from_id,
                "target_object_id": target_id,
                "target_table": target_table,
                "join_type": jtype,
                "on": on_c,
                **prov_meta,
            })
            estimated_joins += 1
        else:
            raise ValueError(f"关系 {edge['id']} 缺少结构化 join_keys")

        alias_by_obj[target_id] = t_alias
        props_by_obj[target_id] = target_props
        table_by_obj[target_id] = target_table.lower()
        obj_by_id[target_id] = target_obj
        active_tables.add(target_table.lower())

        hop_props = hop.get("properties")
        if hop_props is None:
            hop_props = [] if has_aggregates else [p["column"] for p in target_props[:6]]
        tgt_prefix = _safe_slug(str(target_obj["name"] or target_id))[:16]
        for ref in hop_props:
            hit = _match_property(target_props, str(ref))
            if not hit:
                raise PermissionError(f"目标对象 {target_id} 不存在或无权访问属性: {ref}")
            _add_proj(f"{tgt_prefix}_{hit['column']}", target_id, hit["term_id"], hit["table"], hit["column"], t_alias, hit.get("inherited_from"))

    def _resolve_ref(prop_ref: str, obj_ref: str = "") -> tuple[str, str, dict[str, Any]]:
        obj = _find_kernel_object(graph, obj_ref) if obj_ref else root_obj
        oid = obj["id"] if obj else ""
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
            _add_proj(prop["column"], oid, prop["term_id"], prop["table"], prop["column"], talias, prop.get("inherited_from"))

    warned_fan_out: set[str] = set()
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
            entry: dict[str, Any] = {"alias": out_alias, "object_id": oid, "term_id": prop["term_id"], "table": prop["table"], "column": prop["column"], "aggregate": fn}
            if prop.get("inherited_from"):
                entry["inherited_from"] = prop["inherited_from"]
            selected.append(entry)
            if fn in ("SUM", "AVG"):
                for j in joins:
                    if j["source_object_id"] != oid or not _is_fan_out(j.get("cardinality")):
                        continue
                    wk = f"{oid}|{j['relation_id']}"
                    if wk in warned_fan_out:
                        continue
                    warned_fan_out.add(wk)
                    owner = obj_by_id.get(oid) or {}
                    ident = owner.get("identity") or {}
                    pk = (ident.get("business_keys") or ident.get("primary_keys") or [None])[0]
                    fan_out_warnings.append({
                        "object_id": oid,
                        "relation_id": j["relation_id"],
                        "cardinality": j.get("cardinality") or "1:N",
                        "distinct_hint": f"COUNT(DISTINCT {alias_by_obj.get(oid)}.{pk})" if pk else None,
                        "message": f"聚合 {fn}({prop['column']}) 位于 {j.get('cardinality')} 关系 {j['relation_id']} 的“1”端，可能存在行放大（fan-out）重复累加风险。",
                    })

    user_where_clauses: list[str] = []

    def _push_in(talias: str, col: str, vals: list[str], negate: bool = False) -> None:
        if dialect == "postgres":
            params.append(vals)
            expr = f"{talias}.{_quote_ident(col)}::text = ANY(${len(params)}::text[])"
            user_where_clauses.append(f"NOT ({expr})" if negate else expr)
        else:
            ph = "%s" if dialect == "pyformat" else "?"
            placeholders = ", ".join([ph] * len(vals))
            params.extend(vals)
            user_where_clauses.append(f"{talias}.{_quote_ident(col)} {'NOT IN' if negate else 'IN'} ({placeholders})")

    for flt in request.get("filters") or []:
        op = str(flt.get("operator") or "=").upper()
        if op not in _ALLOWED_OPS:
            raise ValueError(f"不支持的过滤操作符: {op}")
        _oid, talias, hit = _resolve_ref(str(flt.get("property") or ""), str(flt.get("objectId") or flt.get("object_id") or ""))
        val = flt.get("value")
        if op == "IN":
            if not isinstance(val, list) or not (1 <= len(val) <= 100):
                raise ValueError("IN 过滤值必须是 1..100 项数组")
            _push_in(talias, hit["column"], [str(v) for v in val])
        else:
            params.append(val)
            ph = f"${len(params)}" if dialect == "postgres" else ("%s" if dialect == "pyformat" else "?")
            user_where_clauses.append(f"{talias}.{_quote_ident(hit['column'])} {op} {ph}")

    if apply_lc:
        for oid, obj in obj_by_id.items():
            lc = obj.get("business_lifecycle") or {}
            status_col = str(lc.get("status_column") or lc.get("column") or "").strip()
            if not status_col or not _SAFE_IDENT_RE.match(status_col):
                continue
            talias = alias_by_obj.get(oid)
            if not talias:
                continue
            if oid == root_id and len(source_tables) > 1:
                shard_cols.add(status_col)
            active_states = [str(s) for s in (lc.get("active_states") or []) if str(s).strip()]
            terminal_states = [str(s) for s in (lc.get("terminal_states") or []) if str(s).strip()]
            if active_states:
                _push_in(talias, status_col, active_states, negate=False)
            elif terminal_states:
                _push_in(talias, status_col, terminal_states, negate=True)

    guard_params = list(params)
    active_obj_ids = set(alias_by_obj.keys())
    active_term_ids = {p["term_id"] for p in selected if p.get("term_id")}
    applied_constraints: list[dict[str, Any]] = []
    constraint_where_clauses: list[str] = []
    for c in (raw_constraints if raw_constraints is not None else (records.get("constraints") or [])):
        raw_filter = str(c.get("sql_filter") or c.get("default_where") or "").strip()
        has_ast = c.get("filter_ast") is not None
        if not raw_filter and not has_ast:
            continue
        target = str(c.get("target") or "").strip()
        tbl_raw = str(c.get("table") or "").strip().lower()
        matches_target = bool(target) and (target in active_obj_ids or target in active_term_ids)
        matches_table = bool(tbl_raw) and (tbl_raw in active_tables)
        if not (matches_target or matches_table):
            continue
        try:
            ast = resolve_constraint_filter_ast(c)
        except ValueError as exc:
            raise ValueError(f"拒绝不安全的强制过滤约束 ({c.get('id') or 'unknown'}): {exc}") from exc
        if ast is None:
            continue
        inferred_table = tbl_raw or table_by_obj.get(target) or next(
            (p["table"].lower() for p in selected if p.get("term_id") == target), root_table.lower()
        )
        matched_obj_id = (
            target if target in alias_by_obj
            else next((oid for oid, t in table_by_obj.items() if t == inferred_table), None)
            or next((p["object_id"] for p in selected if p.get("term_id") == target), None)
            or root_id
        )
        target_alias = alias_by_obj.get(matched_obj_id) or root_alias
        c_sql, c_params, c_cols = compile_filter_ast(
            ast,
            dialect=dialect,
            param_offset=len(params),
            table_alias=target_alias,
        )
        params.extend(c_params)
        if matched_obj_id == root_id and len(source_tables) > 1:
            shard_cols.update(c_cols)
        applied_constraints.append({
            "id": str(c.get("id") or ""),
            "table": inferred_table,
            "sql_filter": raw_filter or c_sql,
            "filter_ast": ast,
            "scope": c.get("scope"),
        })
        constraint_where_clauses.append(f"({c_sql})")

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

    from_expr = f"{_quote_table(root_table)} {root_alias}"
    if len(source_tables) > 1 and shard_cols:
        cols_expr = ", ".join(_quote_ident(c) for c in sorted(shard_cols))
        union_arms = [f"SELECT {cols_expr} FROM {_quote_table(tbl)}" for tbl in source_tables]
        from_expr = f"({' UNION ALL '.join(union_arms)}) {root_alias}"

    def _build_sql(where_list: list[str]) -> str:
        parts = [
            f"SELECT {', '.join(select_parts)}",
            f"FROM {from_expr}",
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
    notes: list[str] = []
    if applied_constraints:
        notes.append(f"TBox 强制约束已注入: {', '.join(c['id'] for c in applied_constraints)}")
    if fan_out_warnings:
        notes.append(f"聚合行放大警告: {len(fan_out_warnings)} 项")
    display_sql = f"{sql}\n/* {' | '.join(notes)} */" if notes else sql

    result: dict[str, Any] = {
        "object_id": root_id,
        "object_name": str(root_obj["name"] or root_id),
        "canonical_table": root_table,
        "dialect": dialect,
        "sql": sql,
        "guard_sql": guard_sql,
        "display_sql": display_sql,
        "params": params,
        "guard_params": guard_params,
        "selected_projections": selected,
        "joins": joins,
        "applied_constraints": applied_constraints,
        "fan_out_warnings": fan_out_warnings,
        "estimated_joins": estimated_joins,
        "limit": limit,
        "budget": budget,
    }
    if len(source_tables) > 1:
        result["source_tables"] = source_tables
    return result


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
