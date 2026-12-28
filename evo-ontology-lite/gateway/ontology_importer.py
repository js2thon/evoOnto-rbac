# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib multi-format external ontology importer mirroring server/ontologyImporter.ts."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

_PII_RE = re.compile(r"(phone|mobile|tel|email|id_card|idcard|ssn|passport|bank|card_no|salary|wage|mobile_no)", re.I)


def _slug(val: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", str(val or "").lower()).strip("_")
    return s or "item"


def _parse_csv(content: str) -> dict[str, Any]:
    reader = csv.DictReader(io.StringIO(content))
    terms: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    ev_id = f"ev_csv_{_slug(datetime.now(timezone.utc).isoformat())[:12]}"
    for idx, row in enumerate(reader):
        tbl = str(row.get("table") or "").strip()
        col = str(row.get("column") or "").strip()
        tname = str(row.get("term_name") or col or "").strip()
        if not tname and not col:
            continue
        tid = f"term_csv_{_slug(tbl)}_{_slug(col or str(idx))}"
        aliases = [a.strip() for a in str(row.get("aliases") or "").split("|") if a.strip()]
        terms.append({
            "id": tid,
            "name": tname,
            "type": "metric" if row.get("aggregation") else "attribute",
            "definition": str(row.get("definition") or f"CSV 导入字段 {tbl}.{col}").strip(),
            "scope": tbl.split(".")[0] if "." in tbl else "csv",
            "aliases": aliases,
            "evidence_refs": [ev_id],
        })
        if tbl and col:
            m: dict[str, Any] = {
                "id": f"map_csv_{_slug(tbl)}_{_slug(col)}",
                "term_id": tid,
                "database_source": "csv_dict",
                "table": tbl,
                "column": col,
            }
            if row.get("aggregation"):
                m["aggregation_semantics"] = str(row["aggregation"]).strip()
            mappings.append(m)
        if str(row.get("sensitive") or "").lower() in ("true", "1", "yes") or _PII_RE.search(col):
            constraints.append({
                "id": f"cst_csv_pii_{_slug(tbl)}_{_slug(col or str(idx))}",
                "target": tid,
                "constraint_type": "privacy",
                "severity": "warn",
                "scope": "output_masking",
                "description": f"敏感字段 {tbl}.{col} 建议脱敏。",
            })
    return {
        "detected_format": "csv_dict",
        "terms": terms,
        "mappings": mappings,
        "relations": [],
        "constraints": constraints,
        "evidence": [{"id": ev_id, "source": "csv_dict", "validation_method": "csv_import", "timestamp": datetime.now(timezone.utc).isoformat()}],
        "warnings": [],
    }


def _parse_openapi(parsed: dict[str, Any]) -> dict[str, Any]:
    schemas = (parsed.get("components") or {}).get("schemas") or parsed.get("definitions") or {}
    terms: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    relations: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    ev_id = "ev_openapi"
    for model_name, schema in schemas.items():
        if not isinstance(schema, dict):
            continue
        mtid = f"obj_oas_{_slug(model_name)}"
        terms.append({
            "id": mtid,
            "name": model_name,
            "type": "entity",
            "definition": str(schema.get("description") or f"OpenAPI 模型 {model_name}"),
            "scope": "api",
            "aliases": [model_name],
            "evidence_refs": [ev_id],
        })
        props = schema.get("properties") or {}
        for pname, pdef in props.items():
            if not isinstance(pdef, dict):
                continue
            tid = f"term_oas_{_slug(model_name)}_{_slug(pname)}"
            terms.append({
                "id": tid,
                "name": f"{model_name}.{pname}",
                "type": "attribute",
                "definition": str(pdef.get("description") or f"{model_name} 属性 {pname}"),
                "scope": "api",
                "aliases": [pname],
                "evidence_refs": [ev_id],
            })
            mappings.append({
                "id": f"map_oas_{_slug(model_name)}_{_slug(pname)}",
                "term_id": tid,
                "database_source": "openapi",
                "table": f"api.{_slug(model_name)}",
                "column": pname,
            })
            relations.append({
                "id": f"rel_oas_{_slug(model_name)}_{_slug(pname)}",
                "source": mtid,
                "relation_type": "has_property",
                "target": tid,
                "cardinality": "1:1",
            })
            if _PII_RE.search(pname):
                constraints.append({
                    "id": f"cst_oas_pii_{_slug(model_name)}_{_slug(pname)}",
                    "target": tid,
                    "constraint_type": "privacy",
                    "severity": "warn",
                    "scope": "output_masking",
                    "description": f"OpenAPI 敏感字段 {model_name}.{pname} 建议脱敏。",
                })
    return {
        "detected_format": "openapi_json",
        "terms": terms,
        "mappings": mappings,
        "relations": relations,
        "constraints": constraints,
        "evidence": [{"id": ev_id, "source": "openapi_json", "validation_method": "openapi_import", "timestamp": datetime.now(timezone.utc).isoformat()}],
        "warnings": [],
    }


def _parse_dbt_yaml(content: str) -> dict[str, Any]:
    terms: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    relations: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    cur_model = ""
    model_indent = -1
    cur_col = ""
    section = ""
    for line in content.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        trim = line.strip()
        if indent == 0 and re.match(r"^(models|semantic_models|metrics):\s*$", trim):
            section = trim.rstrip(":")
            cur_model = ""
            cur_col = ""
            continue
        nm = re.match(r"^-\s+name:\s*(.+)$", trim)
        if nm and section in ("models", "semantic_models"):
            name = nm.group(1).strip().strip("'\"")
            if not cur_model or indent <= model_indent:
                cur_model = name
                model_indent = indent
                cur_col = ""
                terms.append({"id": f"obj_dbt_{_slug(name)}", "name": name, "type": "entity", "definition": f"dbt 模型 {name}", "scope": "dbt"})
            else:
                cur_col = name
                tid = f"term_dbt_{_slug(cur_model)}_{_slug(name)}"
                terms.append({"id": tid, "name": f"{cur_model}.{name}", "type": "attribute", "definition": f"dbt 字段 {cur_model}.{name}", "scope": "dbt"})
                mappings.append({"id": f"map_dbt_{_slug(cur_model)}_{_slug(name)}", "term_id": tid, "database_source": "dbt", "table": f"dbt.{cur_model}", "column": name})
                relations.append({"id": f"rel_dbt_{_slug(cur_model)}_{_slug(name)}", "source": f"obj_dbt_{_slug(cur_model)}", "relation_type": "has_property", "target": tid, "cardinality": "1:1"})
                if _PII_RE.search(name):
                    constraints.append({"id": f"cst_dbt_pii_{_slug(cur_model)}_{_slug(name)}", "target": tid, "constraint_type": "privacy", "severity": "warn", "scope": "output_masking", "description": f"dbt 敏感字段 {cur_model}.{name}"})
        elif nm and section == "metrics":
            name = nm.group(1).strip().strip("'\"")
            terms.append({"id": f"metric_dbt_{_slug(name)}", "name": name, "type": "metric", "definition": f"dbt metric {name}", "scope": "dbt"})
    return {
        "detected_format": "dbt_yaml",
        "terms": terms,
        "mappings": mappings,
        "relations": relations,
        "constraints": constraints,
        "evidence": [{"id": "ev_dbt", "source": "dbt_yaml", "validation_method": "dbt_yaml_import", "timestamp": datetime.now(timezone.utc).isoformat()}],
        "warnings": [],
    }


def parse_external_ontology(content: str, fmt: str = "auto") -> dict[str, Any]:
    raw = str(content or "").strip()
    if not raw:
        raise ValueError("导入内容不能为空")
    eff = fmt if fmt and fmt != "auto" else "auto"
    if eff == "auto":
        if raw.startswith("{") or raw.startswith("["):
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and ("openapi" in parsed or "swagger" in parsed or ("components" in parsed and "schemas" in (parsed.get("components") or {}))):
                eff = "openapi_json"
            elif isinstance(parsed, dict) and "@graph" in parsed:
                eff = "json_ld"
            else:
                eff = "evo_json"
        elif re.search(r"^(models|semantic_models|metrics):", raw, re.M):
            eff = "dbt_yaml"
        elif "," in raw.splitlines()[0] and re.search(r"(table|column|term_name)", raw.splitlines()[0], re.I):
            eff = "csv_dict"
        else:
            eff = "evo_json"

    if eff == "csv_dict":
        return _parse_csv(raw)
    if eff == "openapi_json":
        return _parse_openapi(json.loads(raw))
    if eff == "dbt_yaml":
        return _parse_dbt_yaml(raw)
    if eff == "evo_json":
        parsed = json.loads(raw)
        return {
            "detected_format": "evo_json",
            "terms": parsed.get("terms") or [],
            "mappings": parsed.get("mappings") or [],
            "relations": parsed.get("relations") or [],
            "constraints": parsed.get("constraints") or [],
            "evidence": parsed.get("evidence") or [],
            "warnings": [],
        }
    if eff == "json_ld":
        parsed = json.loads(raw)
        graph = parsed.get("@graph") if isinstance(parsed, dict) else []
        terms = [
            {
                "id": _slug(str(n.get("@id") or f"node_{i}")),
                "name": str(n.get("label") or n.get("rdfs:label") or n.get("@id") or f"node_{i}"),
                "type": "entity",
                "definition": str(n.get("comment") or n.get("rdfs:comment") or ""),
            }
            for i, n in enumerate(graph or [])
            if isinstance(n, dict)
        ]
        return {"detected_format": "json_ld", "terms": terms, "mappings": [], "relations": [], "constraints": [], "evidence": [], "warnings": []}
    raise ValueError(f"Python 网关暂不支持格式: {eff}")
