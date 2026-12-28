# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib Golden Eval regression suite mirroring server/evalSuite.ts."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .construction_engine import _similarity
from .reasoning_engine import check_consistency, explain_constraints, find_paths


def _eval_file(ws_dir: Path) -> Path:
    return ws_dir / "golden_eval.json"


def load_eval_cases(ws_dir: Path) -> list[dict[str, Any]]:
    f = _eval_file(ws_dir)
    if not f.exists():
        return []
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_eval_cases(ws_dir: Path, cases: list[dict[str, Any]]) -> None:
    ws_dir.mkdir(parents=True, exist_ok=True)
    _eval_file(ws_dir).write_text(json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8")


def add_eval_case(ws_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    q = str(payload.get("question") or "").strip()
    if not q:
        raise ValueError("评估问题不能为空")
    item: dict[str, Any] = {
        "id": f"eval_{uuid.uuid4().hex[:8]}",
        "question": q[:300],
        "expectedTerms": [str(x).strip() for x in (payload.get("expectedTerms") or []) if str(x).strip()],
        "expectedConstraints": [
            str(x).strip() for x in (payload.get("expectedConstraints") or []) if str(x).strip()
        ],
        "pathSource": str(payload.get("pathSource") or "").strip() or None,
        "pathTarget": str(payload.get("pathTarget") or "").strip() or None,
        "expectMetricFilter": str(payload.get("expectMetricFilter") or "").strip() or None,
        "expectMaskedColumn": str(payload.get("expectMaskedColumn") or "").strip() or None,
        "expectDerivedFormula": str(payload.get("expectDerivedFormula") or "").strip() or None,
        "createdAt": datetime.now(timezone.utc).isoformat(),
    }
    cases = load_eval_cases(ws_dir)
    cases.insert(0, item)
    save_eval_cases(ws_dir, cases[:200])
    return item


def delete_eval_case(ws_dir: Path, case_id: str) -> bool:
    cases = load_eval_cases(ws_dir)
    nxt = [c for c in cases if c.get("id") != case_id]
    if len(nxt) == len(cases):
        return False
    save_eval_cases(ws_dir, nxt)
    return True


def _starter_cases(records: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    starter: list[dict[str, Any]] = []
    for t in (records.get("terms") or [])[:5]:
        name = str(t.get("name") or t.get("id") or "").strip()
        if not name:
            continue
        tid = str(t.get("id") or name)
        linked = [
            str(c.get("id") or "")
            for c in (records.get("constraints") or [])
            if str(c.get("target") or "").strip() == tid and c.get("id")
        ]
        starter.append({
            "id": f"starter_{tid}",
            "question": f"查询{name}相关口径与约束",
            "expectedTerms": [tid],
            "expectedConstraints": linked,
        })
    return starter


def evaluate_ontology_version(
    version: str,
    records: dict[str, list[dict[str, Any]]],
    cases: list[dict[str, Any]],
) -> dict[str, Any]:
    effective = cases if cases else _starter_cases(records)
    terms = records.get("terms") or []
    constraints = records.get("constraints") or []
    mappings = records.get("mappings") or []
    cons = check_consistency(records)

    outcomes: list[dict[str, Any]] = []
    for c in effective:
        q = str(c.get("question") or "")
        matched_ids: set[str] = set()
        matched_names: set[str] = set()
        q_low = q.lower()
        for t in terms:
            tid = str(t.get("id") or "").strip()
            name = str(t.get("name") or "").strip()
            aliases = [str(a) for a in (t.get("aliases") or []) if str(a).strip()]
            cands = [x for x in [tid, name, *aliases] if x]
            matched = any(
                (len(c) >= 2 and c.lower() in q_low) or _similarity(q, c) >= 0.25
                for c in cands
            )
            if matched:
                if tid:
                    matched_ids.add(tid.lower())
                if name:
                    matched_names.add(name.lower())

        exp_terms = [str(x) for x in (c.get("expectedTerms") or [])]
        missing_terms = [e for e in exp_terms if e.lower() not in matched_ids and e.lower() not in matched_names]
        term_recall = 1.0 if not exp_terms else (len(exp_terms) - len(missing_terms)) / len(exp_terms)

        triggered = explain_constraints(records, q, matched_ids)
        trig_ids = {str(x.get("id") or "").lower() for x in triggered}
        exp_cons = [str(x) for x in (c.get("expectedConstraints") or [])]
        missing_cons = [e for e in exp_cons if e.lower() not in trig_ids]
        con_recall = 1.0 if not exp_cons else (len(exp_cons) - len(missing_cons)) / len(exp_cons)

        ps, pt = c.get("pathSource"), c.get("pathTarget")
        path_ok = find_paths(records, str(ps), str(pt), max_hops=4)["join_path_found"] if ps and pt else True

        mf = str(c.get("expectMetricFilter") or "").strip().lower()
        metric_filter_ok = (
            any(mf in str(x.get("sql_filter") or x.get("default_where") or "").lower() for x in constraints)
            if mf
            else True
        )

        mc = str(c.get("expectMaskedColumn") or "").strip().lower()
        masking_ok = (
            (
                any(
                    str(x.get("constraint_type") or "").lower() in ("privacy", "security")
                    and (mc in str(x.get("target") or "").lower() or mc in str(x.get("description") or "").lower())
                    for x in constraints
                )
                or any(
                    str(m.get("column") or "").lower() == mc and m.get("masked_for_user") is True
                    for m in mappings
                )
            )
            if mc
            else True
        )

        df = str(c.get("expectDerivedFormula") or "").strip().lower()
        formula_ok = (
            any(isinstance(t.get("formula"), str) and df in t["formula"].lower() for t in terms)
            if df
            else True
        )

        passed = term_recall == 1.0 and con_recall == 1.0 and path_ok and metric_filter_ok and masking_ok and formula_ok
        outcomes.append({
            "id": str(c.get("id") or ""),
            "question": q,
            "passed": passed,
            "termRecall": round(term_recall, 2),
            "constraintRecall": round(con_recall, 2),
            "pathOk": path_ok,
            "metricFilterOk": metric_filter_ok,
            "maskingOk": masking_ok,
            "formulaOk": formula_ok,
            "missingTerms": missing_terms,
            "missingConstraints": missing_cons,
        })

    passed_count = sum(1 for o in outcomes if o["passed"])
    total = len(outcomes) or 1
    return {
        "version": version,
        "totalCases": len(outcomes),
        "passedCases": passed_count,
        "passRate": round((passed_count / total) * 100, 1),
        "avgTermRecall": round(sum(o["termRecall"] for o in outcomes) / total, 2),
        "avgConstraintRecall": round(sum(o["constraintRecall"] for o in outcomes) / total, 2),
        "consistent": cons["consistent"],
        "errors": cons["summary"]["errors"],
        "cases": outcomes,
    }


def run_eval_regression(
    ws_dir: Path,
    target_version: str,
    target_records: dict[str, list[dict[str, Any]]],
    base_version: str | None = None,
    base_records: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    cases = load_eval_cases(ws_dir)
    target = evaluate_ontology_version(target_version, target_records, cases)
    if not base_version or base_records is None or base_version == target_version:
        return {"target": target, "base": None, "deltaPassRate": None, "regressions": [], "improvements": []}
    base = evaluate_ontology_version(base_version, base_records, cases)
    base_by_id = {c["id"]: c for c in base["cases"]}
    regressions = [c["id"] for c in target["cases"] if c["id"] in base_by_id and base_by_id[c["id"]]["passed"] and not c["passed"]]
    improvements = [c["id"] for c in target["cases"] if c["id"] in base_by_id and not base_by_id[c["id"]]["passed"] and c["passed"]]
    return {
        "target": target,
        "base": base,
        "deltaPassRate": round(target["passRate"] - base["passRate"], 1),
        "regressions": regressions,
        "improvements": improvements,
    }
