# SPDX-License-Identifier: Apache-2.0
"""Unified Typed Lightweight Ontology Kernel (Python parity with server/ontologyKernel.ts).

Bridges TBox Type System, Object Relations, Reasoning Engine, ABox Projection,
and Metric Queries through a single permission-filtered compiled semantic graph.
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any

SUBSUMPTION_TYPES = frozenset({"subclass_of", "is_a", "inherits"})
EQUIVALENT_TYPES = frozenset({"equivalent_class", "same_as"})
SYMMETRIC_TYPES = frozenset({"disjoint_with", "equivalent_class", "same_as", "symmetric_with"})
TRANSITIVE_TYPES = frozenset({"subclass_of", "is_a", "inherits", "part_of", "located_in", "ancestor_of"})
BUILTIN_INVERSES: dict[str, str] = {
    "contains": "belongs_to",
    "belongs_to": "contains",
    "part_of": "has_part",
    "has_part": "part_of",
    "parent_of": "child_of",
    "child_of": "parent_of",
    "subclass_of": "superclass_of",
    "superclass_of": "subclass_of",
    "owns": "owned_by",
    "owned_by": "owns",
}

_NON_NUMERIC_TYPE_RE = re.compile(
    r"\b(varchar|char|text|citext|uuid|json|jsonb|date|time|timestamp|bool|boolean|bytea|enum)\b",
    re.IGNORECASE,
)


def normalize_term_type(raw_type: Any) -> str:
    low = str(raw_type or "").strip().lower()
    if low in {"metric", "measure", "kpi"}:
        return "metric"
    if low in {"entity_key", "primary_key", "pk"}:
        return "entity_key"
    if low in {"entity", "class", "object", "object_type", "business_concept", "concept"}:
        return "entity"
    return "attribute"


def flip_cardinality(card: str | None) -> str | None:
    if not card:
        return None
    c = card.strip().upper()
    if c == "1:N":
        return "N:1"
    if c == "N:1":
        return "1:N"
    if c in {"1:1", "N:M", "M:N"}:
        return c
    return card


def reverse_join_keys(keys: list[dict[str, str]]) -> list[dict[str, str]]:
    return [
        {
            "source_table": k["target_table"],
            "source_column": k["target_column"],
            "target_table": k["source_table"],
            "target_column": k["source_column"],
        }
        for k in reversed(keys)
    ]


def _parse_join_keys(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        st = str(item.get("source_table") or "").strip()
        sc = str(item.get("source_column") or "").strip()
        tt = str(item.get("target_table") or "").strip()
        tc = str(item.get("target_column") or "").strip()
        if st and sc and tt and tc:
            out.append({"source_table": st, "source_column": sc, "target_table": tt, "target_column": tc})
    return out


def _to_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [str(x or "").strip() for x in raw if str(x or "").strip()]


def is_type_compatible_with_subsumption(graph: dict[str, Any], term_id: str, declared: str) -> bool:
    decl_low = str(declared or "").strip().lower()
    if not decl_low:
        return True
    if term_id.lower() == decl_low:
        return True

    decl_canon = normalize_term_type(decl_low)
    actual_canon = graph["normalized_type_by_id"].get(term_id)
    actual_raw = str((graph["term_by_id"].get(term_id) or {}).get("type") or "").strip().lower()
    if actual_raw == decl_low or actual_canon == decl_low:
        return True
    if decl_low in {
        "entity", "class", "object", "object_type", "business_concept",
        "metric", "measure", "kpi", "attribute", "property", "entity_key",
    } and actual_canon == decl_canon:
        return True

    for anc in graph["ancestors_by_id"].get(term_id, set()):
        if anc.lower() == decl_low:
            return True
        if str((graph["term_by_id"].get(anc) or {}).get("type") or "").strip().lower() == decl_low:
            return True
    for eq in graph["equivalents_by_id"].get(term_id, set()):
        if eq.lower() == decl_low:
            return True
        if str((graph["term_by_id"].get(eq) or {}).get("type") or "").strip().lower() == decl_low:
            return True
    return False


def compile_ontology_graph(
    records: dict[str, list[dict[str, Any]]],
    *,
    max_depth: int = 4,
    max_inferences: int = 120,
) -> dict[str, Any]:
    depth_limit = max(2, min(int(max_depth or 4), 6))
    inf_limit = max(10, min(int(max_inferences or 120), 400))

    terms = records.get("terms") or []
    mappings = records.get("mappings") or []
    relations = records.get("relations") or []
    constraints = records.get("constraints") or []

    term_by_id: dict[str, dict[str, Any]] = {}
    normalized_type_by_id: dict[str, str] = {}
    for t in terms:
        tid = str(t.get("id") or "").strip()
        if not tid:
            continue
        term_by_id[tid] = t
        normalized_type_by_id[tid] = normalize_term_type(t.get("type"))

    mapped_cols_by_table: dict[str, set[str]] = {}
    data_type_by_tc: dict[str, str] = {}
    for m in mappings:
        tbl = str(m.get("table") or "").strip().lower()
        col = str(m.get("column") or "").strip().lower()
        if tbl and col:
            mapped_cols_by_table.setdefault(tbl, set()).add(col)
            raw_dt = str(m.get("data_type") or m.get("type") or "").strip()
            if raw_dt:
                data_type_by_tc[f"{tbl}.{col}"] = raw_dt

    explicit_obj_rels: list[dict[str, Any]] = []
    prop_ids_by_obj: dict[str, set[str]] = {}
    sub_adj: dict[str, set[str]] = {}
    eq_adj: dict[str, list[tuple[str, str]]] = {}
    explicit_triples: set[tuple[str, str, str]] = set()

    for r in relations:
        src = str(r.get("source") or r.get("from_term") or "").strip()
        dst = str(r.get("target") or r.get("to_term") or "").strip()
        rtype = str(r.get("relation_type") or "related_to").strip().lower()
        rid = str(r.get("id") or f"{src}_{rtype}_{dst}").strip()
        if src not in term_by_id or dst not in term_by_id:
            continue
        if rtype == "has_property":
            prop_ids_by_obj.setdefault(src, set()).add(dst)
            continue

        explicit_triples.add((src, rtype, dst))
        edge: dict[str, Any] = {
            "id": rid,
            "source": src,
            "relation_type": rtype,
            "target": dst,
            "domain": str(r.get("domain") or "").strip().lower() or None,
            "range": str(r.get("range") or "").strip().lower() or None,
            "cardinality": str(r.get("cardinality") or "").strip() or None,
            "via_table": str(r.get("via_table") or "").strip() or None,
            "join_keys": _parse_join_keys(r.get("join_keys")),
            "connection_condition": str(r.get("connection_condition") or "").strip() or None,
            "inverse_of": str(r.get("inverse_of") or "").strip().lower() or None,
            "is_functional": r.get("is_functional") is True,
            "is_symmetric": r.get("is_symmetric") is True,
            "is_transitive": r.get("is_transitive") is True,
            "is_default": r.get("is_default") is True,
            "is_inferred": False,
            "axiom": None,
            "derived_from": [rid],
            "explanation": None,
            "chain_steps": None,
            "raw": r,
        }
        explicit_obj_rels.append(edge)
        if rtype in SUBSUMPTION_TYPES and src != dst:
            sub_adj.setdefault(src, set()).add(dst)
        if rtype in EQUIVALENT_TYPES and src != dst:
            eq_adj.setdefault(src, []).append((dst, rid))
            eq_adj.setdefault(dst, []).append((src, rid))

    equivalents_by_id: dict[str, set[str]] = {}
    for tid in term_by_id:
        visited: set[str] = set()
        q = deque(p for p, _ in eq_adj.get(tid, []))
        while q and len(visited) < 32:
            cur = q.popleft()
            if cur == tid or cur in visited:
                continue
            visited.add(cur)
            for nxt, _ in eq_adj.get(cur, []):
                if nxt != tid and nxt not in visited:
                    q.append(nxt)
        if visited:
            equivalents_by_id[tid] = visited

    ancestors_by_id: dict[str, set[str]] = {}
    for tid in term_by_id:
        visited = set()
        q = deque(sub_adj.get(tid, set()))
        while q and len(visited) < 64:
            cur = q.popleft()
            if cur == tid or cur in visited:
                continue
            visited.add(cur)
            for nxt in sub_adj.get(cur, set()):
                if nxt != tid and nxt not in visited:
                    q.append(nxt)
            for eq in equivalents_by_id.get(cur, set()):
                if eq != tid and eq not in visited:
                    q.append(eq)
        if visited:
            ancestors_by_id[tid] = visited

    object_types: dict[str, dict[str, Any]] = {}
    direct_props_by_obj: dict[str, list[dict[str, Any]]] = {}
    for tid, t in term_by_id.items():
        if normalized_type_by_id.get(tid) != "entity":
            continue
        source_tables = _to_str_list(t.get("source_tables"))
        canonical = str(t.get("canonical_table") or (source_tables[0] if source_tables else "")).strip()
        eff_tables = source_tables if source_tables else ([canonical] if canonical else [])
        linked_pids = prop_ids_by_obj.get(tid, set())
        canon_low = canonical.lower()
        direct_props: list[dict[str, Any]] = []
        seen: set[str] = set()
        for m in mappings:
            mtid = str(m.get("term_id") or m.get("target_term") or "").strip()
            tbl = str(m.get("table") or "").strip()
            col = str(m.get("column") or "").strip()
            if not (tbl and col):
                continue
            if mtid not in linked_pids and not (canon_low and tbl.lower() == canon_low):
                continue
            key = f"{mtid}|{col.lower()}"
            if key in seen:
                continue
            seen.add(key)
            pt = term_by_id.get(mtid) or {}
            direct_props.append({
                "term_id": mtid,
                "name": str(pt.get("name") or col),
                "table": tbl,
                "column": col,
                "data_type": str(m.get("data_type") or m.get("type") or pt.get("data_type") or "").strip() or None,
                "aggregation_semantics": str(m.get("aggregation_semantics") or "").strip() or None,
            })
        direct_props_by_obj[tid] = direct_props
        raw_lc = t.get("business_lifecycle") if isinstance(t.get("business_lifecycle"), dict) else None
        raw_id = t.get("identity") if isinstance(t.get("identity"), dict) else None
        object_types[tid] = {
            "id": tid,
            "name": str(t.get("name") or tid),
            "raw_type": str(t.get("type") or "entity"),
            "type": "entity",
            "object_kind": str(t.get("object_kind") or "entity").lower(),
            "canonical_table": canonical or (direct_props[0]["table"] if direct_props else ""),
            "source_tables": eff_tables,
            "aliases": _to_str_list(t.get("aliases")),
            "identity": raw_id,
            "business_lifecycle": raw_lc,
            "ancestors": sorted(ancestors_by_id.get(tid, set())),
            "equivalents": sorted(equivalents_by_id.get(tid, set())),
            "properties": list(direct_props),
            "raw": t,
        }

    inherited_count = 0
    for obj in object_types.values():
        existing_cols = {p["column"].lower() for p in obj["properties"]}
        for parent_id in [*obj["ancestors"], *obj["equivalents"]]:
            for pp in direct_props_by_obj.get(parent_id, []):
                if pp["column"].lower() in existing_cols:
                    continue
                existing_cols.add(pp["column"].lower())
                obj["properties"].append({**pp, "inherited_from": parent_id})
                inherited_count += 1

    inferred_rels: list[dict[str, Any]] = []
    inferred_keys: set[tuple[str, str, str]] = set()

    def push_inferred(edge: dict[str, Any]) -> None:
        if len(inferred_rels) >= inf_limit:
            return
        if edge["source"] == edge["target"] and edge.get("axiom") != "symmetric":
            return
        key = (edge["source"], edge["relation_type"], edge["target"])
        if key in explicit_triples or key in inferred_keys:
            return
        inferred_keys.add(key)
        inferred_rels.append(edge)

    # 1) inverse_of & symmetric
    for e in explicit_obj_rels:
        inv_pred = e["inverse_of"] or BUILTIN_INVERSES.get(e["relation_type"], "")
        if inv_pred and e["source"] != e["target"]:
            push_inferred({
                "id": f"inf_inv_{e['id']}_{inv_pred}",
                "source": e["target"],
                "relation_type": inv_pred,
                "target": e["source"],
                "domain": e["range"],
                "range": e["domain"],
                "cardinality": flip_cardinality(e["cardinality"]),
                "via_table": e["via_table"],
                "join_keys": reverse_join_keys(e["join_keys"]) if e["join_keys"] else [],
                "is_inferred": True,
                "axiom": "inverse_of",
                "derived_from": [e["id"]],
                "explanation": f"由逆关系公理 {e['relation_type']} ↔ {inv_pred} 推导",
                "chain_steps": None,
            })
        if (e["is_symmetric"] or e["relation_type"] in SYMMETRIC_TYPES) and e["source"] != e["target"]:
            push_inferred({
                "id": f"inf_sym_{e['id']}",
                "source": e["target"],
                "relation_type": e["relation_type"],
                "target": e["source"],
                "domain": e["range"],
                "range": e["domain"],
                "cardinality": flip_cardinality(e["cardinality"]),
                "via_table": e["via_table"],
                "join_keys": reverse_join_keys(e["join_keys"]) if e["join_keys"] else [],
                "is_inferred": True,
                "axiom": "symmetric",
                "derived_from": [e["id"]],
                "explanation": f"由对称关系公理 {e['relation_type']} 推导",
                "chain_steps": None,
            })

    # 2) equivalent_class transfer (NEVER blindly copy join_keys across different physical tables!)
    def _norm_type_family(raw_dt: str | None) -> str | None:
        dt = (raw_dt or "").strip().lower()
        if not dt:
            return None
        if re.search(r"\b(bool|boolean)\b", dt):
            return "bool"
        if re.search(r"\b(date|time|timestamp)\b", dt):
            return "temporal"
        if re.search(r"\b(int|integer|bigint|smallint|serial|numeric|decimal|float|double|real|number)\b", dt):
            return "numeric"
        if re.search(r"\b(varchar|char|text|citext|uuid|string)\b", dt):
            return "string"
        return None

    def _resolve_eq_join_keys(edge: dict[str, Any], side: str, peer_id: str) -> tuple[list[dict[str, str]], str | None]:
        jks = edge.get("join_keys") or []
        if not jks:
            return [], None
        if edge.get("via_table"):
            return [], None
        orig_id = edge["source"] if side == "source" else edge["target"]
        orig_obj = object_types.get(orig_id)
        peer_obj = object_types.get(peer_id)
        orig_tbl = str((orig_obj or {}).get("canonical_table") or "").strip().lower()
        peer_tbl_raw = str((peer_obj or {}).get("canonical_table") or "").strip()
        peer_tbl = peer_tbl_raw.lower()
        if not orig_tbl or not peer_tbl:
            return [], None
        if orig_tbl == peer_tbl:
            return [dict(k) for k in jks], None
        peer_cols = mapped_cols_by_table.get(peer_tbl)
        if not peer_cols:
            return [], None
        remapped: list[dict[str, str]] = []
        for jk in jks:
            orig_col = (jk["source_column"] if side == "source" else jk["target_column"]).lower()
            if orig_col not in peer_cols:
                return [], None
            f_orig = _norm_type_family(data_type_by_tc.get(f"{orig_tbl}.{orig_col}"))
            f_peer = _norm_type_family(data_type_by_tc.get(f"{peer_tbl}.{orig_col}"))
            if f_orig and f_peer and f_orig != f_peer:
                return [], None
            if side == "source":
                remapped.append({**jk, "source_table": peer_tbl_raw})
            else:
                remapped.append({**jk, "target_table": peer_tbl_raw})
        return remapped, None

    if eq_adj:
        for e in explicit_obj_rels:
            if e["relation_type"] in EQUIVALENT_TYPES:
                continue
            for peer, eq_id in eq_adj.get(e["source"], []):
                if peer != e["target"]:
                    remapped_jks, via_tbl = _resolve_eq_join_keys(e, "source", peer)
                    push_inferred({
                        "id": f"inf_eq_{eq_id}_{e['id']}",
                        "source": peer,
                        "relation_type": e["relation_type"],
                        "target": e["target"],
                        "cardinality": e["cardinality"],
                        "via_table": via_tbl,
                        "join_keys": remapped_jks,
                        "is_inferred": True,
                        "axiom": "equivalent_class",
                        "derived_from": [eq_id, e["id"]],
                        "explanation": (
                            f"由等价类 {peer} ≡ {e['source']} 迁移关系 {e['relation_type']}（已校验物理映射并重映射连接键）"
                            if remapped_jks
                            else f"由等价类 {peer} ≡ {e['source']} 迁移语义关系 {e['relation_type']}（未通过新对象物理映射校验，不可直接用于 JOIN）"
                        ),
                        "chain_steps": None,
                    })
            for peer, eq_id in eq_adj.get(e["target"], []):
                if e["source"] != peer:
                    remapped_jks, via_tbl = _resolve_eq_join_keys(e, "target", peer)
                    push_inferred({
                        "id": f"inf_eq_{e['id']}_{eq_id}",
                        "source": e["source"],
                        "relation_type": e["relation_type"],
                        "target": peer,
                        "cardinality": e["cardinality"],
                        "via_table": via_tbl,
                        "join_keys": remapped_jks,
                        "is_inferred": True,
                        "axiom": "equivalent_class",
                        "derived_from": [e["id"], eq_id],
                        "explanation": (
                            f"由等价类 {e['target']} ≡ {peer} 迁移关系 {e['relation_type']}（已校验物理映射并重映射连接键）"
                            if remapped_jks
                            else f"由等价类 {e['target']} ≡ {peer} 迁移语义关系 {e['relation_type']}（未通过新对象物理映射校验，不可直接用于 JOIN）"
                        ),
                        "chain_steps": None,
                    })

    # 3) Bounded transitive closure
    trans_by_pred: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for e in explicit_obj_rels:
        if not e["is_transitive"] and e["relation_type"] not in TRANSITIVE_TYPES:
            continue
        trans_by_pred.setdefault(e["relation_type"], {}).setdefault(e["source"], []).append(e)
    for pred, adj_map in trans_by_pred.items():
        for start in sorted(adj_map.keys()):
            visited = {start}
            q: deque[tuple[str, int, list[str]]] = deque([(start, 0, [])])
            while q and len(inferred_rels) < inf_limit:
                cur, depth, via = q.popleft()
                if depth >= depth_limit:
                    continue
                for nxt in adj_map.get(cur, []):
                    tgt = nxt["target"]
                    if tgt in visited:
                        continue
                    visited.add(tgt)
                    next_via = [*via, nxt["id"]]
                    if depth >= 1:
                        push_inferred({
                            "id": f"inf_tr_{pred}_{start}_{tgt}",
                            "source": start,
                            "relation_type": pred,
                            "target": tgt,
                            "join_keys": [],
                            "is_inferred": True,
                            "axiom": "transitive",
                            "derived_from": next_via,
                            "explanation": f"由传递公理 {pred}（{len(next_via)} 跳）推导",
                            "chain_steps": None,
                        })
                    q.append((tgt, depth + 1, next_via))

    # 4) Two-hop property chains (with executable chain_steps when both hops carry join_keys)
    chains: list[dict[str, str]] = []
    for c in constraints:
        pc = c.get("property_chain")
        if isinstance(pc, dict) and pc.get("first") and pc.get("second") and pc.get("implies"):
            chains.append({
                "first": str(pc["first"]).strip().lower(),
                "second": str(pc["second"]).strip().lower(),
                "implies": str(pc["implies"]).strip().lower(),
                "rule_id": str(c.get("id") or "property_chain"),
            })
    for e in explicit_obj_rels:
        rc = (e.get("raw") or {}).get("property_chain")
        if isinstance(rc, list) and len(rc) == 2:
            chains.append({
                "first": str(rc[0]).strip().lower(),
                "second": str(rc[1]).strip().lower(),
                "implies": e["relation_type"],
                "rule_id": e["id"],
            })
    if chains:
        by_pred: dict[str, list[dict[str, Any]]] = {}
        for e in explicit_obj_rels:
            by_pred.setdefault(e["relation_type"], []).append(e)
        for ch in chains:
            for e1 in by_pred.get(ch["first"], []):
                for e2 in by_pred.get(ch["second"], []):
                    if e1["target"] != e2["source"] or e1["source"] == e2["target"]:
                        continue
                    mid_obj = object_types.get(e1["target"])
                    exec_chain = None
                    if e1["join_keys"] and e2["join_keys"]:
                        exec_chain = [
                            {
                                "relation_id": e1["id"],
                                "source": e1["source"],
                                "target": e1["target"],
                                "intermediate_table": (mid_obj or {}).get("canonical_table") or e1["join_keys"][0]["target_table"],
                                "join_keys": e1["join_keys"],
                                "via_table": e1["via_table"],
                            },
                            {
                                "relation_id": e2["id"],
                                "source": e2["source"],
                                "target": e2["target"],
                                "join_keys": e2["join_keys"],
                                "via_table": e2["via_table"],
                            },
                        ]
                    push_inferred({
                        "id": f"inf_pc_{ch['rule_id']}_{e1['id']}_{e2['id']}",
                        "source": e1["source"],
                        "relation_type": ch["implies"],
                        "target": e2["target"],
                        "join_keys": [],
                        "chain_steps": exec_chain,
                        "is_inferred": True,
                        "axiom": "property_chain",
                        "derived_from": [ch["rule_id"], e1["id"], e2["id"]],
                        "explanation": f"由属性链 {ch['first']} ∘ {ch['second']} ⇒ {ch['implies']} 推导",
                    })

    # Executable semantics diagnostics
    diagnostics: list[dict[str, Any]] = []
    if mapped_cols_by_table:
        for e in [*explicit_obj_rels, *inferred_rels]:
            for jk in e["join_keys"]:
                src_cols = mapped_cols_by_table.get(jk["source_table"].lower())
                if src_cols is not None and jk["source_column"].lower() not in src_cols:
                    diagnostics.append({
                        "code": "JOIN_KEY_UNMAPPED",
                        "severity": "warning",
                        "target": e["id"],
                        "message": f"关系 {e['id']} 的连接键 {jk['source_table']}.{jk['source_column']} 未在物理映射中登记",
                    })
                dst_cols = mapped_cols_by_table.get(jk["target_table"].lower())
                if dst_cols is not None and jk["target_column"].lower() not in dst_cols:
                    diagnostics.append({
                        "code": "JOIN_KEY_UNMAPPED",
                        "severity": "warning",
                        "target": e["id"],
                        "message": f"关系 {e['id']} 的连接键 {jk['target_table']}.{jk['target_column']} 未在物理映射中登记",
                    })
    for m in mappings:
        agg = str(m.get("aggregation_semantics") or "").strip().upper()
        if not (agg.startswith("SUM(") or agg.startswith("AVG(")):
            continue
        tbl = str(m.get("table") or "").strip().lower()
        col = str(m.get("column") or "").strip().lower()
        dt = str(m.get("data_type") or m.get("type") or data_type_by_tc.get(f"{tbl}.{col}") or "").strip()
        if dt and _NON_NUMERIC_TYPE_RE.search(dt):
            diagnostics.append({
                "code": "AGGREGATE_TYPE_MISMATCH",
                "severity": "warning",
                "target": str(m.get("id") or f"{tbl}.{col}"),
                "message": f"映射 {tbl}.{col} 的数据类型为 {dt}，但配置了数值聚合 {agg}",
            })

    all_obj_rels = [*explicit_obj_rels, *inferred_rels]
    executable_count = sum(
        1 for e in all_obj_rels if e["join_keys"] or (e.get("chain_steps") and len(e["chain_steps"]) >= 2)
    )
    multi_shard_count = sum(1 for o in object_types.values() if len(o["source_tables"]) > 1)

    return {
        "term_by_id": term_by_id,
        "normalized_type_by_id": normalized_type_by_id,
        "object_types": object_types,
        "mapped_columns_by_table": mapped_cols_by_table,
        "data_type_by_tc": data_type_by_tc,
        "ancestors_by_id": ancestors_by_id,
        "equivalents_by_id": equivalents_by_id,
        "explicit_object_relations": explicit_obj_rels,
        "inferred_object_relations": inferred_rels,
        "all_object_relations": all_obj_rels,
        "diagnostics": diagnostics,
        "stats": {
            "terms": len(term_by_id),
            "object_types": len(object_types),
            "explicit_object_relations": len(explicit_obj_rels),
            "inferred_object_relations": len(inferred_rels),
            "executable_object_relations": executable_count,
            "inherited_properties_count": inherited_count,
            "multi_shard_objects": multi_shard_count,
        },
    }
