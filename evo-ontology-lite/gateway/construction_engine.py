# SPDX-License-Identifier: Apache-2.0
"""Rule-based + schema-driven ontology Construction Engine for EvoOntology.

Converts raw schema metadata (PostgreSQL/Dataphin/JDBC tables, columns, PK/FK,
constraints, and optional sample statistics) into a versionable EvoOntology bundle
annotated with confidence scores, provenance, multi-source alignment hints, and
auto-generated privacy/integrity constraints.
"""

from __future__ import annotations

import re
import time
from typing import Any

from .ontology_guard import is_sensitive_column_name

_METRIC_TYPES = ("int", "numeric", "decimal", "real", "double", "float", "money")
_METRIC_NAMES = (
    "amount", "amt", "price", "cost", "fee", "gmv", "revenue", "salary",
    "pay", "margin", "rate", "ratio", "count", "cnt", "qty", "quantity", "total", "balance",
)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").lower()).strip("_") or "item"


def _similarity(a: str, b: str) -> float:
    sa = set(re.findall(r"[a-z0-9\u4e00-\u9fff]{2,}", a.lower().replace("_", " ")))
    sb = set(re.findall(r"[a-z0-9\u4e00-\u9fff]{2,}", b.lower().replace("_", " ")))
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def build_ontology_from_schema(
    schema_bundle: dict[str, Any],
    *,
    existing_records: dict[str, list[dict[str, Any]]] | None = None,
    source_name: str = "schema_introspection",
    min_confidence: float = 0.5,
) -> dict[str, Any]:
    """Construct a confidence-annotated EvoOntology bundle from a raw schema scan."""
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    terms: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    relations: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    alignment_hints: list[dict[str, Any]] = []

    existing_terms = (existing_records or {}).get("terms") or []

    # Support either pre-shaped EvoOntology bundle (from pg_introspector) or raw tables[] list
    if schema_bundle.get("tables") and isinstance(schema_bundle["tables"], list):
        for tbl_obj in schema_bundle["tables"]:
            schema = str(tbl_obj.get("schema") or schema_bundle.get("schema") or "public").strip()
            tbl = str(tbl_obj.get("name") or tbl_obj.get("table") or "").strip()
            if not tbl:
                continue
            tbl_comment = str(tbl_obj.get("comment") or "").strip()
            full_tbl = f"{schema}.{tbl}"
            ev_id = f"ev_ctor_{_slug(schema)}_{_slug(tbl)}"
            cols = tbl_obj.get("columns") or []
            pk_cols = [str(c.get("name")) for c in cols if c.get("is_pk") or c.get("primary_key")]

            evidence.append({
                "id": ev_id,
                "source": source_name,
                "query": f"SCHEMA_SCAN {full_tbl}",
                "result": f"{len(cols)} columns scanned",
                "validation_method": "construction_engine_rule",
                "timestamp": now_iso,
            })

            # ObjectType term for the table itself
            obj_tid = f"obj_{_slug(schema)}_{_slug(tbl)}"
            terms.append({
                "id": obj_tid,
                "name": tbl_comment or tbl,
                "type": "entity",
                "definition": tbl_comment or f"业务实体 {full_tbl}",
                "scope": schema,
                "aliases": [tbl, full_tbl],
                "evidence_refs": [ev_id],
                "confidence": 0.9 if tbl_comment else 0.72,
                "source": "schema+rule",
                "lifecycle": {"state": "candidate"},
            })

            for col_obj in cols:
                cname = str(col_obj.get("name") or "").strip()
                if not cname:
                    continue
                ctype = str(col_obj.get("type") or col_obj.get("data_type") or "text").strip()
                comment = str(col_obj.get("comment") or "").strip()
                is_pk = bool(col_obj.get("is_pk") or col_obj.get("primary_key"))
                is_not_null = bool(col_obj.get("not_null") or col_obj.get("nullable") is False)
                enum_vals = col_obj.get("enum_values") or []
                sample_vals = col_obj.get("sample_values") or []
                pii = is_sensitive_column_name(cname)
                metric = (
                    cname.lower() != "id"
                    and not cname.lower().endswith("_id")
                    and any(h in ctype.lower() for h in _METRIC_TYPES)
                    and any(h in cname.lower() for h in _METRIC_NAMES)
                )
                conf = 0.92 if comment else (0.8 if (is_pk or metric or pii) else 0.62)
                if conf < min_confidence:
                    continue

                tid = f"term_{_slug(schema)}_{_slug(tbl)}_{_slug(cname)}"
                mid = f"map_{_slug(schema)}_{_slug(tbl)}_{_slug(cname)}"
                terms.append({
                    "id": tid,
                    "name": comment or f"{tbl}.{cname}",
                    "type": "metric" if metric else ("entity_key" if is_pk else "attribute"),
                    "definition": comment or f"{full_tbl}.{cname} ({ctype})",
                    "scope": f"{schema}_pii" if pii else schema,
                    "aliases": [cname, f"{tbl}.{cname}"],
                    "evidence_refs": [ev_id],
                    "confidence": conf,
                    "source": "schema+rule",
                    "lifecycle": {"state": "candidate"},
                })
                mapping: dict[str, Any] = {
                    "id": mid,
                    "term_id": tid,
                    "database_source": source_name,
                    "table": full_tbl,
                    "column": cname,
                    "validation": {"confidence": "high" if conf >= 0.8 else "medium", "evidence": [ev_id]},
                    "confidence": conf,
                    "lifecycle": {"state": "candidate"},
                }
                if metric:
                    mapping["aggregation_semantics"] = f"SUM({cname})"
                if pk_cols:
                    mapping["grain"] = ", ".join(pk_cols)
                if sample_vals and not pii:
                    mapping["sample_values"] = [str(v) for v in sample_vals[:5]]
                mappings.append(mapping)

                # Attach property relation from ObjectType -> Property Term
                relations.append({
                    "id": f"rel_has_{_slug(schema)}_{_slug(tbl)}_{_slug(cname)}",
                    "source": obj_tid,
                    "relation_type": "has_property",
                    "target": tid,
                    "description": f"{full_tbl} 包含属性 {cname}",
                    "evidence_refs": [ev_id],
                    "confidence": conf,
                })

                # Auto constraints: PII, NOT NULL, enum values
                if pii:
                    constraints.append({
                        "id": f"cst_pii_{_slug(schema)}_{_slug(tbl)}_{_slug(cname)}",
                        "target": tid,
                        "constraint_type": "privacy",
                        "trigger_keywords": [cname, tbl],
                        "severity": "warn",
                        "scope": "output_masking",
                        "description": f"检测到敏感字段 {full_tbl}.{cname}，建议配置脱敏或限制可见性。",
                        "evidence_refs": [ev_id],
                        "confidence": 0.9,
                    })
                elif is_not_null and not is_pk:
                    constraints.append({
                        "id": f"cst_nn_{_slug(schema)}_{_slug(tbl)}_{_slug(cname)}",
                        "target": tid,
                        "constraint_type": "data_quality",
                        "severity": "info",
                        "scope": schema,
                        "description": f"字段 {full_tbl}.{cname} 定义为 NOT NULL。",
                        "evidence_refs": [ev_id],
                        "confidence": 0.85,
                    })
                if isinstance(enum_vals, list) and enum_vals:
                    vals_str = ", ".join(str(v) for v in enum_vals[:10])
                    constraints.append({
                        "id": f"cst_enum_{_slug(schema)}_{_slug(tbl)}_{_slug(cname)}",
                        "target": tid,
                        "constraint_type": "domain_value",
                        "trigger_keywords": [cname],
                        "severity": "info",
                        "scope": schema,
                        "description": f"字段 {full_tbl}.{cname} 枚举取值范围: {vals_str}",
                        "evidence_refs": [ev_id],
                        "confidence": 0.85,
                    })

        # Foreign keys -> relations
        for fk in schema_bundle.get("foreign_keys") or []:
            src_tbl = str(fk.get("source_table") or "").strip()
            src_col = str(fk.get("source_column") or "").strip()
            dst_tbl = str(fk.get("target_table") or "").strip()
            dst_col = str(fk.get("target_column") or "").strip()
            schema = str(fk.get("schema") or schema_bundle.get("schema") or "public").strip()
            if src_tbl and src_col and dst_tbl and dst_col:
                relations.append({
                    "id": f"rel_fk_{_slug(src_tbl)}_{_slug(src_col)}_{_slug(dst_tbl)}",
                    "source": f"term_{_slug(schema)}_{_slug(src_tbl)}_{_slug(src_col)}",
                    "relation_type": "belongs_to",
                    "target": f"term_{_slug(schema)}_{_slug(dst_tbl)}_{_slug(dst_col)}",
                    "connection_condition": f"{schema}.{src_tbl}.{src_col} = {schema}.{dst_tbl}.{dst_col}",
                    "description": f"外键关联 {src_tbl}.{src_col} -> {dst_tbl}.{dst_col}",
                    "confidence": 0.95,
                    "source": "schema_fk",
                })
    else:
        # Enrich an already introspected bundle (e.g. from pg_introspector)
        for fam, target in (
            ("terms", terms),
            ("mappings", mappings),
            ("relations", relations),
            ("constraints", constraints),
            ("evidence", evidence),
        ):
            for rec in schema_bundle.get(fam) or []:
                item = dict(rec)
                if "confidence" not in item:
                    item["confidence"] = 0.85 if fam in ("relations", "constraints") else 0.78
                if "source" not in item:
                    item["source"] = source_name
                if float(item.get("confidence", 1.0)) >= min_confidence:
                    target.append(item)

    # Multi-source alignment detection against existing ontology terms
    for cand in terms:
        cname = str(cand.get("name") or "")
        for ex in existing_terms:
            if str(ex.get("id")) == str(cand.get("id")):
                continue
            sim = _similarity(cname, str(ex.get("name") or ""))
            if sim >= 0.65:
                alignment_hints.append({
                    "candidate_id": cand["id"],
                    "candidate_name": cname,
                    "existing_id": ex.get("id"),
                    "existing_name": ex.get("name"),
                    "similarity": round(sim, 2),
                    "suggestion": "merge_alias_or_review",
                })

    low_confidence_ids = [
        str(t["id"]) for t in terms if float(t.get("confidence", 1.0)) < 0.7
    ]
    return {
        "terms": terms,
        "mappings": mappings,
        "relations": relations,
        "constraints": constraints,
        "evidence": evidence,
        "alignment_hints": alignment_hints[:30],
        "low_confidence_ids": low_confidence_ids,
        "stats": {
            "terms": len(terms),
            "mappings": len(mappings),
            "relations": len(relations),
            "constraints": len(constraints),
            "evidence": len(evidence),
            "alignment_hints": len(alignment_hints),
            "low_confidence": len(low_confidence_ids),
        },
    }
