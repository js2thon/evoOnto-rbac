# SPDX-License-Identifier: Apache-2.0
"""Lightweight permission-aware reasoning engine for EvoOntology.

Zero external dependencies: operates strictly over already RBAC-filtered records so
reasoning results can never leak denied terms, mappings, relations, or constraints.
"""

from __future__ import annotations

from collections import deque
from typing import Any


SUBSUMPTION_TYPES = {"subclass_of", "is_a", "inherits"}
EQUIVALENT_TYPES = {"equivalent_class", "same_as"}
SYMMETRIC_TYPES = {"disjoint_with", "equivalent_class", "same_as", "symmetric_with"}
TRANSITIVE_TYPES = {"subclass_of", "is_a", "inherits", "part_of", "located_in", "ancestor_of"}
BUILTIN_INVERSES = {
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


def _tokenize(text: str) -> set[str]:
    import re

    norm = str(text or "").lower().replace("_", " ")
    out: set[str] = set()
    for tok in re.findall(r"\w+", norm, flags=re.UNICODE):
        if len(tok) <= 1:
            continue
        out.add(tok)
        for run in re.findall(r"[\u4e00-\u9fff]+", tok):
            if len(run) <= 2:
                out.add(run)
            else:
                for i in range(len(run) - 1):
                    out.add(run[i : i + 2])
    return out


def check_consistency(records: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Validate structural integrity and logical consistency of an ontology record set."""
    terms = records.get("terms") or []
    mappings = records.get("mappings") or []
    relations = records.get("relations") or []
    constraints = records.get("constraints") or []

    term_ids = {str(t.get("id") or "").strip() for t in terms if t.get("id")}
    term_types = {str(t.get("id") or "").strip(): str(t.get("type") or "").strip().lower() for t in terms if t.get("id")}
    issues: list[dict[str, Any]] = []

    # 1) Duplicate term IDs
    seen_terms: set[str] = set()
    for t in terms:
        tid = str(t.get("id") or "").strip()
        if not tid:
            issues.append({"code": "TERM_MISSING_ID", "severity": "error", "message": "存在缺少 id 的术语记录"})
            continue
        if tid in seen_terms:
            issues.append({"code": "DUPLICATE_TERM_ID", "severity": "error", "target": tid, "message": f"术语 ID 重复: {tid}"})
        seen_terms.add(tid)

    # 2) Duplicate physical mappings & dangling term references
    mapping_by_col: dict[str, list[str]] = {}
    for m in mappings:
        mid = str(m.get("id") or "").strip()
        tid = str(m.get("term_id") or m.get("target_term") or "").strip()
        tbl = str(m.get("table") or "").strip().lower()
        col = str(m.get("column") or "").strip().lower()
        if tid and tid not in term_ids:
            issues.append({
                "code": "DANGLING_MAPPING_TERM",
                "severity": "error",
                "target": mid or f"{tbl}.{col}",
                "message": f"映射 {mid} 指向不存在的术语 {tid}",
            })
        if tbl and col:
            key = f"{tbl}.{col}"
            mapping_by_col.setdefault(key, []).append(tid or mid)
    for col_key, owners in mapping_by_col.items():
        if len(set(owners)) > 1:
            issues.append({
                "code": "DUPLICATE_MAPPING",
                "severity": "warning",
                "target": col_key,
                "message": f"物理列 {col_key} 被多个术语映射: {', '.join(sorted(set(owners)))}",
            })

    # 3) Dangling relations, self-loops, domain/range check, and cycle detection
    adj: dict[str, list[tuple[str, str, str]]] = {}
    hierarchical_types = {"subclass_of", "is_a", "inherits", "parent_of", "part_of"}
    for r in relations:
        rid = str(r.get("id") or "").strip()
        src = str(r.get("source") or r.get("from_term") or "").strip()
        dst = str(r.get("target") or r.get("to_term") or "").strip()
        rtype = str(r.get("relation_type") or "related_to").strip().lower()
        if not src or src not in term_ids:
            issues.append({
                "code": "DANGLING_RELATION_SOURCE",
                "severity": "error",
                "target": rid,
                "message": f"关系 {rid} 的源术语 {src or '<empty>'} 不存在",
            })
        if not dst or dst not in term_ids:
            issues.append({
                "code": "DANGLING_RELATION_TARGET",
                "severity": "error",
                "target": rid,
                "message": f"关系 {rid} 的目标术语 {dst or '<empty>'} 不存在",
            })
        if src and dst and src == dst:
            issues.append({
                "code": "SELF_LOOP_RELATION",
                "severity": "warning",
                "target": rid,
                "message": f"关系 {rid} 存在自环: {src} -> {dst}",
            })
        if src in term_ids and dst in term_ids:
            adj.setdefault(src, []).append((dst, rid, rtype))
            # Lightweight domain/range sanity check when explicitly declared
            dom = str(r.get("domain") or "").strip().lower()
            rng = str(r.get("range") or "").strip().lower()
            if dom and term_types.get(src) and term_types[src] != dom:
                issues.append({
                    "code": "DOMAIN_MISMATCH",
                    "severity": "warning",
                    "target": rid,
                    "message": f"关系 {rid} 源术语 {src} 类型为 {term_types[src]}，与声明 domain={dom} 不一致",
                })
            if rng and term_types.get(dst) and term_types[dst] != rng:
                issues.append({
                    "code": "RANGE_MISMATCH",
                    "severity": "warning",
                    "target": rid,
                    "message": f"关系 {rid} 目标术语 {dst} 类型为 {term_types[dst]}，与声明 range={rng} 不一致",
                })

    # Detect cycles in hierarchical/inheritance relations (and report general directed cycles as info/warn)
    def _find_cycle(only_hierarchical: bool) -> list[list[str]]:
        cycles: list[list[str]] = []
        color: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
        stack: list[str] = []
        seen_sig: set[tuple[str, ...]] = set()

        def dfs(node: str) -> None:
            color[node] = 1
            stack.append(node)
            for nxt, _rid, rtype in adj.get(node, []):
                if only_hierarchical and rtype not in hierarchical_types:
                    continue
                state = color.get(nxt, 0)
                if state == 1:
                    idx = stack.index(nxt)
                    cyc = stack[idx:] + [nxt]
                    sig = tuple(sorted(set(cyc)))
                    if sig not in seen_sig:
                        seen_sig.add(sig)
                        cycles.append(cyc)
                elif state == 0:
                    dfs(nxt)
            stack.pop()
            color[node] = 2

        for node in sorted(adj.keys()):
            if color.get(node, 0) == 0:
                dfs(node)
        return cycles

    for cyc in _find_cycle(only_hierarchical=True):
        issues.append({
            "code": "INHERITANCE_CYCLE",
            "severity": "error",
            "target": cyc[0],
            "message": f"检测到循环继承: {' -> '.join(cyc)}",
        })

    # 3b) OWL/RDFS axiom checks: disjoint_with conflicts, inverse_of hints, functional cardinality
    disjoint_adj: dict[str, set[str]] = {}
    sub_adj: dict[str, set[str]] = {}
    eq_adj: dict[str, set[str]] = {}
    rel_types_present: set[str] = set()
    rel_ids_present: set[str] = set()
    functional_targets: dict[tuple[str, str], set[str]] = {}
    for r in relations:
        rid = str(r.get("id") or "").strip()
        src = str(r.get("source") or r.get("from_term") or "").strip()
        dst = str(r.get("target") or r.get("to_term") or "").strip()
        rtype = str(r.get("relation_type") or "related_to").strip().lower()
        if rid:
            rel_ids_present.add(rid)
        if rtype:
            rel_types_present.add(rtype)
        if src not in term_ids or dst not in term_ids:
            continue
        if rtype == "disjoint_with" and src != dst:
            disjoint_adj.setdefault(src, set()).add(dst)
            disjoint_adj.setdefault(dst, set()).add(src)
        if rtype in SUBSUMPTION_TYPES and src != dst:
            sub_adj.setdefault(src, set()).add(dst)
        if rtype in EQUIVALENT_TYPES and src != dst:
            eq_adj.setdefault(src, set()).add(dst)
            eq_adj.setdefault(dst, set()).add(src)
        card = str(r.get("cardinality") or "").strip().lower()
        if r.get("is_functional") is True or card in {"1:1", "n:1", "many_to_one"}:
            functional_targets.setdefault((src, rtype), set()).add(dst)

    for r in relations:
        inv = str(r.get("inverse_of") or "").strip()
        if inv and inv.lower() not in rel_types_present and inv not in rel_ids_present:
            rid = str(r.get("id") or "").strip()
            issues.append({
                "code": "INVERSE_RELATION_HINT",
                "severity": "info",
                "target": rid,
                "message": f"关系 {rid} 声明了 inverse_of={inv}，但当前视图中尚无显式反向关系（将在推理时自动补全）",
            })

    for (src, rtype), tgts in functional_targets.items():
        if len(tgts) > 1:
            issues.append({
                "code": "FUNCTIONAL_CARDINALITY_VIOLATION",
                "severity": "warning",
                "target": src,
                "message": f"函数型关系 {src} --[{rtype}]--> 指向多个目标: {', '.join(sorted(tgts))}",
            })

    if disjoint_adj:
        reported_disjoint: set[tuple[str, str, str]] = set()
        for tid in sorted(term_ids):
            visited = {tid}
            q = deque([tid])
            while q and len(visited) < 64:
                cur = q.popleft()
                for nxt in sub_adj.get(cur, ()):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
                for nxt in eq_adj.get(cur, ()):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
            closure = sorted(visited)
            for i, a in enumerate(closure):
                dis_a = disjoint_adj.get(a)
                if not dis_a:
                    continue
                for b in closure[i + 1 :]:
                    if b not in dis_a:
                        continue
                    sig = (tid, a, b)
                    if sig in reported_disjoint:
                        continue
                    reported_disjoint.add(sig)
                    issues.append({
                        "code": "DISJOINT_CONFLICT",
                        "severity": "error",
                        "target": tid,
                        "message": f"检测到互斥公理冲突：{tid} 同时属于互斥概念 {a} 与 {b}",
                    })

    # 4) Constraints: dangling target + duplicate contradictory rules
    constraint_targets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for c in constraints:
        cid = str(c.get("id") or "").strip()
        tgt = str(c.get("target") or "").strip()
        ctype = str(c.get("constraint_type") or "").strip().lower()
        if tgt and tgt not in term_ids:
            issues.append({
                "code": "DANGLING_CONSTRAINT_TARGET",
                "severity": "warning",
                "target": cid,
                "message": f"约束 {cid} 指向不存在的术语 {tgt}",
            })
        if tgt and ctype:
            constraint_targets.setdefault((tgt, ctype), []).append(c)

    for (tgt, ctype), group in constraint_targets.items():
        if len(group) < 2:
            continue
        descs = {str(g.get("description") or "").strip() for g in group if g.get("description")}
        effects = {str(g.get("effect") or "").strip().lower() for g in group if g.get("effect")}
        if len(effects) > 1 and ("allow" in effects and "deny" in effects):
            issues.append({
                "code": "CONSTRAINT_CONFLICT",
                "severity": "error",
                "target": tgt,
                "message": f"术语 {tgt} 的 {ctype} 约束存在相互矛盾的 allow/deny 规则",
            })
        elif len(descs) > 1:
            issues.append({
                "code": "MULTIPLE_CONSTRAINTS",
                "severity": "info",
                "target": tgt,
                "message": f"术语 {tgt} 存在 {len(group)} 条同类型 ({ctype}) 约束，请确认是否冲突",
            })

    error_count = sum(1 for i in issues if i["severity"] == "error")
    warn_count = sum(1 for i in issues if i["severity"] == "warning")
    info_count = sum(1 for i in issues if i["severity"] == "info")
    return {
        "consistent": error_count == 0,
        "summary": {
            "terms": len(terms),
            "mappings": len(mappings),
            "relations": len(relations),
            "constraints": len(constraints),
            "errors": error_count,
            "warnings": warn_count,
            "info": info_count,
        },
        "issues": issues,
    }


def _resolve_term_ids(query: str, terms: list[dict[str, Any]]) -> list[str]:
    q = str(query or "").strip().lower()
    if not q:
        return []
    exact = [str(t["id"]) for t in terms if str(t.get("id") or "").strip().lower() == q]
    if exact:
        return exact
    partial: list[str] = []
    for t in terms:
        tid = str(t.get("id") or "").strip()
        name = str(t.get("name") or "").strip().lower()
        aliases = [str(a).strip().lower() for a in (t.get("aliases") or [])]
        if q == name or q in aliases or q in name or q in tid.lower():
            partial.append(tid)
    return partial


def find_paths(
    records: dict[str, list[dict[str, Any]]],
    source: str,
    target: str,
    *,
    max_hops: int = 4,
    max_paths: int = 5,
) -> dict[str, Any]:
    """Find shortest join/semantic paths between two terms inside filtered records."""
    terms = records.get("terms") or []
    mappings = records.get("mappings") or []
    relations = records.get("relations") or []
    constraints = records.get("constraints") or []

    term_by_id = {str(t.get("id")): t for t in terms if t.get("id")}
    maps_by_term: dict[str, list[dict[str, Any]]] = {}
    for m in mappings:
        tid = str(m.get("term_id") or m.get("target_term") or "").strip()
        if tid:
            maps_by_term.setdefault(tid, []).append(m)

    # Undirected adjacency so join paths work regardless of edge direction
    adj: dict[str, list[tuple[str, dict[str, Any], str]]] = {}
    for r in relations:
        s = str(r.get("source") or r.get("from_term") or "").strip()
        t = str(r.get("target") or r.get("to_term") or "").strip()
        if s in term_by_id and t in term_by_id:
            adj.setdefault(s, []).append((t, r, "outbound"))
            adj.setdefault(t, []).append((s, r, "inbound"))

    src_ids = _resolve_term_ids(source, terms)
    dst_ids = set(_resolve_term_ids(target, terms))
    if not src_ids or not dst_ids:
        return {
            "source": source,
            "target": target,
            "join_path_found": False,
            "paths": [],
            "message": "未在当前授权视图中找到匹配的源术语或目标术语。",
        }

    hops_limit = max(1, min(int(max_hops), 6))
    found_paths: list[dict[str, Any]] = []
    queue: deque[tuple[str, list[str], list[dict[str, Any]]]] = deque()
    for sid in src_ids:
        queue.append((sid, [sid], []))

    while queue and len(found_paths) < max_paths:
        cur, node_seq, edge_seq = queue.popleft()
        if cur in dst_ids and edge_seq:
            node_set = set(node_seq)
            impacted_constraints = [
                c
                for c in constraints
                if str(c.get("target") or "").strip() in node_set
                or str(c.get("scope") or "").strip().lower() == "global"
            ]
            join_conditions = [
                str(e["relation"].get("connection_condition"))
                for e in edge_seq
                if e["relation"].get("connection_condition")
            ]
            found_paths.append({
                "hops": len(edge_seq),
                "is_default": all(e["relation"].get("is_default") is True for e in edge_seq),
                "nodes": [
                    {
                        "id": nid,
                        "name": term_by_id[nid].get("name") or nid,
                        "tables": sorted({str(m.get("table")) for m in maps_by_term.get(nid, []) if m.get("table")}),
                    }
                    for nid in node_seq
                ],
                "edges": [
                    {
                        "id": e["relation"].get("id"),
                        "relation_type": e["relation"].get("relation_type"),
                        "direction": e["direction"],
                        "cardinality": e["relation"].get("cardinality"),
                        "is_default": True if e["relation"].get("is_default") is True else None,
                        "connection_condition": e["relation"].get("connection_condition"),
                        "description": e["relation"].get("description"),
                    }
                    for e in edge_seq
                ],
                "join_conditions": join_conditions,
                "impacted_constraints": impacted_constraints,
            })
            continue
        if len(edge_seq) >= hops_limit:
            continue
        for nxt, rel, direction in adj.get(cur, []):
            if nxt in node_seq:
                continue
            queue.append((nxt, node_seq + [nxt], edge_seq + [{"relation": rel, "direction": direction}]))

    found_paths.sort(key=lambda p: (0 if p.get("is_default") else 1, p["hops"]))
    min_hops = found_paths[0]["hops"] if found_paths else 0
    tied = sum(1 for p in found_paths if p["hops"] == min_hops)
    ambiguity_warning = (
        f"发现 {tied} 条等价最短连接路径（未标记默认路径），请结合业务语义显式选择关系或标记 is_default。"
        if tied > 1 and not found_paths[0].get("is_default")
        else None
    )
    return {
        "source": source,
        "target": target,
        "source_term_ids": src_ids,
        "target_term_ids": sorted(dst_ids),
        "paths": found_paths,
        "join_path_found": len(found_paths) > 0,
        "ambiguity_warning": ambiguity_warning,
    }


def explain_constraints(
    records: dict[str, list[dict[str, Any]]],
    query: str,
    target_term_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    q_low = str(query or "").strip().lower()
    q_tokens = _tokenize(q_low)
    matched: list[dict[str, Any]] = []
    for c in records.get("constraints") or []:
        reasons: list[str] = []
        tgt = str(c.get("target") or "").strip()
        if target_term_ids and tgt and tgt in target_term_ids:
            reasons.append(f"关联目标术语 {tgt}")
        for kw in c.get("trigger_keywords") or []:
            kw_low = str(kw or "").strip().lower()
            if kw_low and (kw_low in q_low or (_tokenize(kw_low) & q_tokens)):
                reasons.append(f"命中触发词「{kw}」")
                break
        scope = str(c.get("scope") or "").strip().lower()
        ctype = str(c.get("constraint_type") or "").strip().lower()
        if not tgt and (scope == "global" or ctype == "security"):
            reasons.append("全局/安全强制约束")
        if reasons:
            matched.append({
                "id": c.get("id"),
                "constraint_type": c.get("constraint_type"),
                "severity": c.get("severity") or "warn",
                "target": tgt or None,
                "scope": c.get("scope"),
                "description": c.get("description"),
                "reasons": reasons,
            })
    return matched


def evaluate_if_then_rules(
    records: dict[str, list[dict[str, Any]]],
    facts: list[str] | dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Forward-chaining evaluator for lightweight if-then / SWRL-like rules in constraints."""
    fact_tokens: set[str] = set()
    if isinstance(facts, dict):
        for k, v in facts.items():
            fact_tokens.add(f"{k}={v}".lower())
            fact_tokens.update(_tokenize(f"{k} {v}"))
    elif isinstance(facts, list):
        for f in facts:
            fact_tokens.add(str(f).strip().lower())
            fact_tokens.update(_tokenize(str(f)))

    derived: list[dict[str, Any]] = []
    changed = True
    fired_ids: set[str] = set()
    while changed:
        changed = False
        for c in records.get("constraints") or []:
            cid = str(c.get("id") or "")
            if cid in fired_ids:
                continue
            rule = c.get("rule")
            if not isinstance(rule, dict):
                continue
            conds = rule.get("if") or rule.get("conditions") or []
            then_val = rule.get("then") or rule.get("conclusion")
            if not isinstance(conds, list) or not conds or not then_val:
                continue
            if all(str(cond).strip().lower() in fact_tokens for cond in conds):
                fired_ids.add(cid)
                conclusions = then_val if isinstance(then_val, list) else [then_val]
                for item in conclusions:
                    fact_tokens.add(str(item).strip().lower())
                    fact_tokens.update(_tokenize(str(item)))
                derived.append({
                    "rule_id": cid,
                    "conditions": conds,
                    "conclusions": conclusions,
                    "explanation": c.get("description") or f"IF {' AND '.join(map(str, conds))} THEN {', '.join(map(str, conclusions))}",
                })
                changed = True
    return derived


def infer_axioms(
    records: dict[str, list[dict[str, Any]]],
    *,
    max_depth: int = 4,
    max_inferences: int = 100,
) -> list[dict[str, Any]]:
    """Lightweight OWL/RDFS axiom inference: inverse_of, symmetric, transitive, equivalent_class, property_chain."""
    terms = records.get("terms") or []
    relations = records.get("relations") or []
    constraints = records.get("constraints") or []
    term_ids = {str(t.get("id") or "").strip() for t in terms if t.get("id")}

    explicit: set[tuple[str, str, str]] = set()
    inferred_keys: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    valid_edges: list[dict[str, Any]] = []

    for r in relations:
        src = str(r.get("source") or r.get("from_term") or "").strip()
        dst = str(r.get("target") or r.get("to_term") or "").strip()
        rtype = str(r.get("relation_type") or "related_to").strip().lower()
        rid = str(r.get("id") or f"{src}_{rtype}_{dst}").strip()
        if src not in term_ids or dst not in term_ids:
            continue
        explicit.add((src, rtype, dst))
        valid_edges.append({"id": rid, "src": src, "rtype": rtype, "dst": dst, "raw": r})

    def push(axiom: str, src: str, rtype: str, dst: str, derived_from: list[str], explanation: str) -> None:
        if len(out) >= max_inferences:
            return
        if src == dst and axiom != "symmetric":
            return
        key = (src, rtype, dst)
        if key in explicit or key in inferred_keys:
            return
        inferred_keys.add(key)
        out.append({
            "axiom": axiom,
            "source": src,
            "relation_type": rtype,
            "target": dst,
            "derived_from": derived_from,
            "explanation": explanation,
        })

    # 1) inverse_of & symmetric
    for e in valid_edges:
        declared_inv = str(e["raw"].get("inverse_of") or "").strip().lower()
        inv_pred = declared_inv or BUILTIN_INVERSES.get(e["rtype"], "")
        if inv_pred and e["src"] != e["dst"]:
            push(
                "inverse_of",
                e["dst"],
                inv_pred,
                e["src"],
                [e["id"]],
                f"由逆关系公理 {e['rtype']} ↔ {inv_pred} 推导",
            )
        if (e["raw"].get("is_symmetric") is True or e["rtype"] in SYMMETRIC_TYPES) and e["src"] != e["dst"]:
            push(
                "symmetric",
                e["dst"],
                e["rtype"],
                e["src"],
                [e["id"]],
                f"由对称关系公理 {e['rtype']} 推导",
            )

    # 2) equivalent_class transfer
    eq_adj: dict[str, list[tuple[str, str]]] = {}
    for e in valid_edges:
        if e["rtype"] not in EQUIVALENT_TYPES or e["src"] == e["dst"]:
            continue
        eq_adj.setdefault(e["src"], []).append((e["dst"], e["id"]))
        eq_adj.setdefault(e["dst"], []).append((e["src"], e["id"]))
    if eq_adj:
        for e in valid_edges:
            if e["rtype"] in EQUIVALENT_TYPES:
                continue
            for peer, eq_id in eq_adj.get(e["src"], []):
                if peer != e["dst"]:
                    push(
                        "equivalent_class",
                        peer,
                        e["rtype"],
                        e["dst"],
                        [eq_id, e["id"]],
                        f"由等价类 {peer} ≡ {e['src']} 迁移关系 {e['rtype']}",
                    )
            for peer, eq_id in eq_adj.get(e["dst"], []):
                if e["src"] != peer:
                    push(
                        "equivalent_class",
                        e["src"],
                        e["rtype"],
                        peer,
                        [e["id"], eq_id],
                        f"由等价类 {e['dst']} ≡ {peer} 迁移关系 {e['rtype']}",
                    )

    # 3) Bounded transitive closure
    depth_limit = max(2, min(int(max_depth or 4), 6))
    trans_by_pred: dict[str, dict[str, list[tuple[str, str]]]] = {}
    for e in valid_edges:
        if e["raw"].get("is_transitive") is not True and e["rtype"] not in TRANSITIVE_TYPES:
            continue
        trans_by_pred.setdefault(e["rtype"], {}).setdefault(e["src"], []).append((e["dst"], e["id"]))
    for pred, adj_map in trans_by_pred.items():
        for start in sorted(adj_map.keys()):
            visited = {start}
            q: deque[tuple[str, int, list[str]]] = deque([(start, 0, [])])
            while q and len(out) < max_inferences:
                cur, depth, via = q.popleft()
                if depth >= depth_limit:
                    continue
                for nxt, rid in adj_map.get(cur, []):
                    if nxt in visited:
                        continue
                    visited.add(nxt)
                    next_via = [*via, rid]
                    if depth >= 1:
                        push(
                            "transitive",
                            start,
                            pred,
                            nxt,
                            next_via,
                            f"由传递公理 {pred}（{len(next_via)} 跳）推导",
                        )
                    q.append((nxt, depth + 1, next_via))

    # 4) Two-hop property chains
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
    for e in valid_edges:
        rc = e["raw"].get("property_chain")
        if isinstance(rc, list) and len(rc) == 2:
            chains.append({
                "first": str(rc[0]).strip().lower(),
                "second": str(rc[1]).strip().lower(),
                "implies": e["rtype"],
                "rule_id": e["id"],
            })
    if chains:
        edges_by_pred: dict[str, list[dict[str, Any]]] = {}
        for e in valid_edges:
            edges_by_pred.setdefault(e["rtype"], []).append(e)
        for ch in chains:
            for e1 in edges_by_pred.get(ch["first"], []):
                for e2 in edges_by_pred.get(ch["second"], []):
                    if e1["dst"] != e2["src"] or e1["src"] == e2["dst"]:
                        continue
                    push(
                        "property_chain",
                        e1["src"],
                        ch["implies"],
                        e2["dst"],
                        [ch["rule_id"], e1["id"], e2["id"]],
                        f"由属性链 {ch['first']} ∘ {ch['second']} ⇒ {ch['implies']} 推导",
                    )

    return out


def reason_over_ontology(
    records: dict[str, list[dict[str, Any]]],
    *,
    ontology_version: str,
    query: str = "",
    source: str = "",
    target: str = "",
    facts: list[str] | dict[str, Any] | None = None,
    include_consistency: bool = True,
    max_hops: int = 4,
) -> dict[str, Any]:
    """Unified permission-aware reasoning entry returning full provenance."""
    terms = records.get("terms") or []
    q_tokens = _tokenize(query)
    matched_term_ids: set[str] = set()
    for t in terms:
        tid = str(t.get("id") or "").strip()
        hay = " ".join([
            tid,
            str(t.get("name") or ""),
            str(t.get("definition") or ""),
            *[str(a) for a in (t.get("aliases") or [])],
        ]).lower()
        if query and ((query.lower() in hay) or bool(q_tokens & _tokenize(hay))):
            matched_term_ids.add(tid)

    path_result = (
        find_paths(records, source, target, max_hops=max_hops)
        if source and target
        else None
    )
    if path_result:
        for p in path_result.get("paths") or []:
            for n in p.get("nodes") or []:
                if n.get("id"):
                    matched_term_ids.add(str(n["id"]))

    triggered_constraints = explain_constraints(records, query, matched_term_ids)
    rule_inferences = evaluate_if_then_rules(records, facts if facts is not None else list(q_tokens))
    axiom_inferences = infer_axioms(records, max_depth=max_hops)
    consistency = check_consistency(records) if include_consistency else None

    used_relations = [
        e["id"]
        for p in ((path_result or {}).get("paths") or [])
        for e in (p.get("edges") or [])
        if e.get("id")
    ]
    return {
        "query": query,
        "matched_terms": [t for t in terms if str(t.get("id")) in matched_term_ids],
        "triggered_constraints": triggered_constraints,
        "rule_inferences": rule_inferences,
        "axiom_inferences": axiom_inferences,
        "paths": path_result,
        "consistency": consistency,
        "provenance": {
            "ontology_version": ontology_version,
            "used_terms": sorted(matched_term_ids),
            "used_relations": sorted(set(used_relations)),
            "used_constraints": sorted({str(c["id"]) for c in triggered_constraints if c.get("id")}),
            "permission_filtered": True,
        },
    }
