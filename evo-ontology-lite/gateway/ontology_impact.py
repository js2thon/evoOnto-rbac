# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib ontology impact analyzer (direct + indirect dependencies) mirroring server/ontologyImpact.ts."""

from __future__ import annotations

import re
from typing import Any


def analyze_ontology_impact(
    records: dict[str, list[dict[str, Any]]],
    family: str,
    item_id: str,
    users: list[dict[str, Any]] | None = None,
    eval_cases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    target_id = str(item_id or "").strip()
    terms = records.get("terms") or []
    mappings = records.get("mappings") or []
    relations = records.get("relations") or []
    constraints = records.get("constraints") or []
    user_list = users or []
    case_list = eval_cases or []

    affected_term_ids: set[str] = set()
    affected_cols: set[str] = set()
    affected_mappings: list[dict[str, str]] = []
    affected_relations: list[dict[str, str]] = []
    affected_constraints: list[dict[str, str]] = []
    affected_tables: set[str] = set()

    if family == "terms":
        affected_term_ids.add(target_id)
        for m in mappings:
            if str(m.get("term_id") or m.get("target_term") or "").strip() == target_id:
                affected_mappings.append({
                    "id": str(m.get("id") or ""),
                    "table": str(m.get("table") or ""),
                    "column": str(m.get("column") or ""),
                })
                if m.get("table"):
                    affected_tables.add(str(m["table"]))
                if m.get("column"):
                    affected_cols.add(str(m["column"]).lower())
        for r in relations:
            src = str(r.get("source") or r.get("from_term") or "").strip()
            dst = str(r.get("target") or r.get("to_term") or "").strip()
            if src == target_id or dst == target_id:
                affected_relations.append({
                    "id": str(r.get("id") or ""),
                    "source": src,
                    "target": dst,
                    "relation_type": str(r.get("relation_type") or "related_to"),
                })
        for c in constraints:
            tgt = str(c.get("target") or "").strip()
            if tgt == target_id:
                affected_constraints.append({
                    "id": str(c.get("id") or ""),
                    "target": tgt,
                    "constraint_type": str(c.get("constraint_type") or ""),
                    "severity": str(c.get("severity") or "warn"),
                })
    elif family == "mappings":
        found = next((m for m in mappings if str(m.get("id") or "") == target_id), None)
        if found:
            tid = str(found.get("term_id") or found.get("target_term") or "").strip()
            if tid:
                affected_term_ids.add(tid)
            if found.get("table"):
                affected_tables.add(str(found["table"]))
            if found.get("column"):
                affected_cols.add(str(found["column"]).lower())
            affected_mappings.append({
                "id": target_id,
                "table": str(found.get("table") or ""),
                "column": str(found.get("column") or ""),
            })
    elif family == "relations":
        found = next((r for r in relations if str(r.get("id") or "") == target_id), None)
        if found:
            src = str(found.get("source") or found.get("from_term") or "").strip()
            dst = str(found.get("target") or found.get("to_term") or "").strip()
            if src:
                affected_term_ids.add(src)
            if dst:
                affected_term_ids.add(dst)
            affected_relations.append({
                "id": target_id,
                "source": src,
                "target": dst,
                "relation_type": str(found.get("relation_type") or "related_to"),
            })
    elif family == "constraints":
        found = next((c for c in constraints if str(c.get("id") or "") == target_id), None)
        if found:
            tgt = str(found.get("target") or "").strip()
            if tgt:
                affected_term_ids.add(tgt)
            affected_constraints.append({
                "id": target_id,
                "target": tgt,
                "constraint_type": str(found.get("constraint_type") or ""),
                "severity": str(found.get("severity") or "warn"),
            })

    affected_metrics = [
        {"id": str(t.get("id") or ""), "name": str(t.get("name") or t.get("id") or "")}
        for t in terms
        if str(t.get("type") or "").lower() == "metric"
        and str(t.get("id") or "").strip() in affected_term_ids
    ]

    ref_tokens = {target_id.lower(), *{x.lower() for x in affected_term_ids}, *affected_cols}
    affected_derived: list[dict[str, str]] = []
    seen_derived: set[str] = set()
    for t in terms:
        tid = str(t.get("id") or "").strip()
        formula = str(t.get("formula") or "").strip()
        time_col = str(t.get("time_column") or "").strip().lower()
        if not formula and not time_col:
            continue
        hit_f = bool(formula) and (
            target_id.lower() in formula.lower()
            or any(tok.lower() in ref_tokens for tok in re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", formula))
        )
        hit_t = bool(time_col) and time_col in ref_tokens
        if (hit_f or hit_t) and tid not in seen_derived:
            seen_derived.add(tid)
            affected_derived.append({
                "id": tid,
                "name": str(t.get("name") or tid),
                "formula": formula or f"time_column:{time_col}",
            })

    affected_rel_ids = {r["id"] for r in affected_relations}
    affected_default_paths = [
        {
            "id": str(r.get("id") or ""),
            "source": str(r.get("source") or r.get("from_term") or ""),
            "target": str(r.get("target") or r.get("to_term") or ""),
        }
        for r in relations
        if r.get("is_default") is True
        and (
            str(r.get("id") or "") == target_id
            or str(r.get("id") or "") in affected_rel_ids
            or str(r.get("source") or r.get("from_term") or "").strip() in affected_term_ids
            or str(r.get("target") or r.get("to_term") or "").strip() in affected_term_ids
        )
    ]

    term_names_low = {
        str(t.get("name") or "").lower()
        for t in terms
        if str(t.get("id") or "").strip() in affected_term_ids and t.get("name")
    }
    affected_c_ids = {c["id"].lower() for c in affected_constraints}
    affected_eval_cases = []
    for ec in case_list:
        exp_t = [str(x).lower() for x in (ec.get("expectedTerms") or [])]
        exp_c = [str(x).lower() for x in (ec.get("expectedConstraints") or [])]
        ps = str(ec.get("pathSource") or "").lower()
        pt = str(ec.get("pathTarget") or "").lower()
        if (
            any(x in ref_tokens or x in term_names_low for x in exp_t)
            or any(x == target_id.lower() or x in affected_c_ids for x in exp_c)
            or (ps and (ps in ref_tokens or ps in term_names_low))
            or (pt and (pt in ref_tokens or pt in term_names_low))
        ):
            affected_eval_cases.append({"id": str(ec.get("id") or ""), "question": str(ec.get("question") or "")})

    table_low = {t.lower() for t in affected_tables}
    affected_users_count = 0
    for u in user_list:
        sem = u.get("semanticPolicies") or {}
        hit_e = any(bool((sem.get("entities") or {}).get(tid)) for tid in affected_term_ids)
        hit_r = any(bool((sem.get("relations") or {}).get(r["id"])) for r in affected_relations)
        hit_t = any(
            any(t == k.lower() or t.endswith(f".{k.lower()}") for t in table_low)
            for k in (u.get("policies") or {}).keys()
        )
        if hit_e or hit_r or hit_t:
            affected_users_count += 1

    total = (
        len(affected_mappings)
        + len(affected_relations)
        + len(affected_constraints)
        + len(affected_metrics)
        + len(affected_derived)
        + len(affected_default_paths)
        + len(affected_eval_cases)
    )
    if (
        affected_metrics
        or affected_derived
        or affected_default_paths
        or any(c["severity"] == "error" or c["constraint_type"] == "security" for c in affected_constraints)
        or total >= 5
    ):
        severity = "high"
    elif total >= 2 or affected_users_count > 0 or affected_eval_cases:
        severity = "medium"
    else:
        severity = "low"

    return {
        "family": family,
        "id": target_id,
        "severity": severity,
        "affectedMappings": affected_mappings,
        "affectedRelations": affected_relations,
        "affectedConstraints": affected_constraints,
        "affectedMetrics": affected_metrics,
        "affectedDerivedMetrics": affected_derived,
        "affectedDefaultPaths": affected_default_paths,
        "affectedEvalCases": affected_eval_cases,
        "affectedTables": sorted(affected_tables),
        "affectedUsersCount": affected_users_count,
        "summary": (
            f"直接影响 {len(affected_mappings)} 映射 / {len(affected_relations)} 关系 / "
            f"{len(affected_constraints)} 约束 / {len(affected_metrics)} 指标；"
            f"间接影响 {len(affected_derived)} 衍生指标 / {len(affected_default_paths)} 默认路径 / "
            f"{len(affected_eval_cases)} 评估用例，涉及 {affected_users_count} 个用户策略（风险：{severity}）。"
        ),
    }
