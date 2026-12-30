# SPDX-License-Identifier: Apache-2.0
"""Lightweight FastAPI HTTP MCP + REST gateway combining EvoOntology, RBAC, and Dataphin JDBC."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .dataphin_jdbc import DataphinJdbcExecutor, SqliteReadOnlyExecutor
from .evo_adapter import GuardedEvoOntology
from .ontology_guard import (
    CallerContext,
    SecurityGuardError,
    mask_result_rows,
    validate_readonly_sql,
    verify_proxy_headers,
)
from .ontology_kernel import compile_ontology_graph
from .policy_store import GovernancePolicyStore
from .pg_introspector import introspect_postgres_schema, is_pg_env_configured

WORKSPACE_PATH = os.environ.get("EVO_WORKSPACE_PATH", "/app/workspace/.evoontology")
STATE_PATH = os.environ.get("GOVERNANCE_STATE_PATH", "/app/data/governance-state.json")
AUDIT_PATH = os.environ.get("EVO_AUDIT_PATH", "/app/data/evo-audit.jsonl")
EXECUTION_BACKEND = os.environ.get("EXECUTION_BACKEND", "dataphin").strip().lower()
SQLITE_DEMO_PATH = os.environ.get("SQLITE_DEMO_PATH", "/app/data/demo.sqlite")

app = FastAPI(title="EvoOntology Permission Gateway", version="1.0.0")

ontology = GuardedEvoOntology(WORKSPACE_PATH)
policy_store = GovernancePolicyStore(STATE_PATH, AUDIT_PATH)


def _get_executor() -> DataphinJdbcExecutor | SqliteReadOnlyExecutor:
    if EXECUTION_BACKEND == "sqlite":
        return SqliteReadOnlyExecutor(SQLITE_DEMO_PATH)
    return DataphinJdbcExecutor()


async def _authenticate(request: Request) -> CallerContext:
    body_bytes = await request.body()
    try:
        return verify_proxy_headers(
            request.headers,
            method=request.method,
            path=request.url.path,
            body_bytes=body_bytes,
        )
    except SecurityGuardError as exc:
        code = 401 if exc.code in (
            "UNAUTHENTICATED",
            "SIGNATURE_EXPIRED",
            "INVALID_SIGNATURE",
            "INVALID_TIMESTAMP",
            "SIGNING_SECRET_MISSING",
            "REPLAY_DETECTED",
            "BODY_DIGEST_MISMATCH",
            "NONCE_REQUIRED",
        ) else 403
        raise HTTPException(status_code=code, detail=str(exc)) from exc


def _require_admin(caller: CallerContext) -> None:
    if caller.role.lower() != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")


def _execute_guarded_sql(sql: str, caller: CallerContext, question: str = "") -> dict[str, Any]:
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    dialect = "sqlite" if EXECUTION_BACKEND == "sqlite" else "spark"

    try:
        safe_sql, tables, masked_selected, projection_mask_map = validate_readonly_sql(
            sql,
            policy,
            block_select_star=opts["block_select_star"],
            enforce_rls=opts["enforce_rls_predicates"],
            dialect=dialect,
        )
    except SecurityGuardError as exc:
        policy_store.record_audit(
            caller=caller,
            action="execute_sql",
            decision="deny",
            reason_code=exc.code,
            question=question,
            detail=str(exc),
            policy_version=policy.policy_version,
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    try:
        raw_result = _get_executor().execute_query(safe_sql, caller)
    except SecurityGuardError as exc:
        policy_store.record_audit(
            caller=caller,
            action="execute_sql",
            decision="deny",
            reason_code=exc.code,
            question=question,
            detail=str(exc),
            tables=tables,
            policy_version=policy.policy_version,
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    rows, applied = mask_result_rows(
        raw_result["rows"],
        policy,
        tables,
        projection_mask_map=projection_mask_map,
    )
    raw_result["rows"] = rows
    raw_result["executed_sql"] = safe_sql
    raw_result["masked_columns"] = sorted(set(masked_selected) | set(applied))
    raw_result["projection_masks"] = list(projection_mask_map.values())
    raw_result["policy_version"] = policy.policy_version

    decision_trace = {
        "policy_version": policy.policy_version,
        "engine": "python_gateway_pdp",
        "decision": "filtered" if raw_result["masked_columns"] else "allow",
        "reason_code": "OK",
        "projection_masks": list(projection_mask_map.values()),
        "enforce_rls": opts["enforce_rls_predicates"],
        "default_column_policy": opts["default_column_policy"],
    }
    raw_result["decision_trace"] = decision_trace

    policy_store.record_audit(
        caller=caller,
        action="execute_sql",
        decision="allow",
        reason_code="OK",
        question=question,
        detail=safe_sql,
        tables=tables,
        masked_columns=raw_result["masked_columns"],
        row_count=raw_result["row_count"],
        policy_version=policy.policy_version,
        decision_trace=decision_trace,
    )
    ontology.record_sanitized_trajectory(caller, "execute_sql", f"tables={','.join(tables)}")
    return raw_result


class BrowseBody(BaseModel):
    query: str = ""
    kind: str = "all"
    limit: int = Field(default=12, ge=1, le=24)
    version: str | None = None


class ResolveBody(BaseModel):
    mentions: list[str] = Field(default_factory=list)
    context: str = ""
    version: str | None = None


class SqlBody(BaseModel):
    sql: str
    question: str = ""


class ProposalBody(BaseModel):
    family: str
    operation: str = "upsert"
    record: dict[str, Any]
    reason: str = ""


class PgIntrospectBody(BaseModel):
    useEnv: bool = False
    host: str = ""
    port: int = Field(default=5432, ge=1, le=65535)
    database: str = ""
    user: str = ""
    password: str = ""
    ssl: bool = False
    schema: str = "public"
    tableFilter: str = ""
    maxTables: int = Field(default=30, ge=1, le=80)
    commit: bool = False


class ReasonBody(BaseModel):
    query: str = ""
    source: str = ""
    target: str = ""
    facts: list[str] | dict[str, Any] | None = None
    include_consistency: bool = True
    max_hops: int = Field(default=4, ge=1, le=6)
    version: str | None = None


class PathsBody(BaseModel):
    source: str
    target: str
    max_hops: int = Field(default=4, ge=1, le=6)
    version: str | None = None


class ConstructBody(BaseModel):
    schema_bundle: dict[str, Any]
    mode: str = "propose"
    min_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    source_name: str = "schema_introspection"


class ProposeFromTrajectoriesBody(BaseModel):
    min_occurrences: int = Field(default=2, ge=1, le=50)
    stage: bool = True


@app.get("/health")
def health() -> dict[str, Any]:
    exec_health: dict[str, Any] = {}
    try:
        exec_health = _get_executor().health_check()
    except Exception as exc:
        exec_health = {"backend": EXECUTION_BACKEND, "error": str(exc)[:120]}
    return {
        "status": "ok" if policy_store.audit_write_failures == 0 else "degraded",
        "ontology_version": ontology.active_version(),
        "policy_version": policy_store.get_policy_version(),
        "execution_backend": EXECUTION_BACKEND,
        "executor_health": exec_health,
        "audit_write_failures": policy_store.audit_write_failures,
        "workspace_exists": Path(WORKSPACE_PATH).is_dir(),
    }


@app.get("/api/evo/manifest")
async def api_manifest(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    return ontology.manifest(policy, hide_denied_columns=opts["hide_denied_columns"])


@app.get("/api/evo/workspace")
async def api_workspace(request: Request, version: str | None = Query(default=None)) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    try:
        return ontology.workspace_snapshot(
            policy,
            version=version,
            hide_denied_columns=opts["hide_denied_columns"],
            disable_sensitive_samples=opts["disable_sensitive_samples"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/evo/browse")
async def api_browse(request: Request, body: BrowseBody) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    res = ontology.browse_semantics(
        body.query,
        policy,
        kind=body.kind,
        limit=body.limit,
        version=body.version,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )
    ontology.record_sanitized_trajectory(caller, "browse_semantics", body.query)
    policy_store.record_audit(
        caller=caller,
        action="browse_semantics",
        decision="allow",
        reason_code="OK",
        question=body.query,
        detail=body.query,
        hidden_items=res["hidden_items_for_caller"],
        policy_version=policy.policy_version,
    )
    return res


@app.post("/api/evo/resolve")
async def api_resolve(request: Request, body: ResolveBody) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    res = ontology.resolve_semantics(
        body.mentions,
        policy,
        context=body.context,
        version=body.version,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )
    ontology.record_sanitized_trajectory(caller, "resolve_semantics", ",".join(body.mentions))
    policy_store.record_audit(
        caller=caller,
        action="resolve_semantics",
        decision="allow",
        reason_code="OK",
        question=body.context or ",".join(body.mentions),
        detail=",".join(body.mentions),
        hidden_items=res["hidden_items_for_caller"],
        policy_version=policy.policy_version,
    )
    return res


@app.post("/api/evo/preview")
async def api_preview(request: Request, body: SqlBody) -> dict[str, Any]:
    """Authoritative PDP dry-run preview without executing against the warehouse."""
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    dialect = "sqlite" if EXECUTION_BACKEND == "sqlite" else "spark"
    try:
        safe_sql, tables, masked_selected, projection_mask_map = validate_readonly_sql(
            body.sql,
            policy,
            block_select_star=opts["block_select_star"],
            enforce_rls=opts["enforce_rls_predicates"],
            dialect=dialect,
        )
        return {
            "decision": "filtered" if (masked_selected or projection_mask_map) else "allow",
            "reason_code": "OK",
            "policy_version": policy.policy_version,
            "effective_sql": safe_sql,
            "referenced_tables": tables,
            "masked_columns": masked_selected,
            "projection_masks": list(projection_mask_map.values()),
            "enforce_rls": opts["enforce_rls_predicates"],
            "default_column_policy": opts["default_column_policy"],
            "engine": "python_gateway_pdp",
        }
    except SecurityGuardError as exc:
        return {
            "decision": "deny",
            "reason_code": exc.code,
            "error": str(exc),
            "policy_version": policy.policy_version,
            "enforce_rls": opts["enforce_rls_predicates"],
            "default_column_policy": opts["default_column_policy"],
            "engine": "python_gateway_pdp",
        }


@app.post("/api/evo/sql")
async def api_sql(request: Request, body: SqlBody) -> dict[str, Any]:
    caller = await _authenticate(request)
    return _execute_guarded_sql(body.sql, caller, question=body.question)


@app.get("/api/evo/evolution/proposals")
async def api_list_proposals(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    return {"data": ontology.list_proposals()}


@app.post("/api/evo/evolution/propose")
async def api_propose(request: Request, body: ProposalBody) -> dict[str, Any]:
    caller = await _authenticate(request)
    try:
        proposal = ontology.stage_evolution_proposal(
            caller=caller,
            family=body.family,
            operation=body.operation,
            record=body.record,
            reason=body.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"data": proposal}


@app.post("/api/evo/evolution/publish/{proposal_id}")
async def api_publish(request: Request, proposal_id: str) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    try:
        published = ontology.publish_proposal(proposal_id, admin_uid=caller.delegation_uid)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"data": published}


@app.post("/api/evo/evolution/reject/{proposal_id}")
async def api_reject(request: Request, proposal_id: str) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    try:
        rejected = ontology.reject_proposal(proposal_id, admin_uid=caller.delegation_uid)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"data": rejected}


@app.get("/api/evo/audit")
async def api_audit(request: Request, limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    return {
        "data": policy_store.list_audit(limit=limit),
        "audit_write_failures": policy_store.audit_write_failures,
        "last_audit_error": policy_store.last_audit_error,
    }


@app.get("/api/evo/introspect/postgres/status")
async def api_pg_status(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    return {"envConfigured": is_pg_env_configured(), "mode": "evo_gateway"}


@app.post("/api/evo/introspect/postgres")
async def api_pg_introspect(request: Request, body: PgIntrospectBody) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    try:
        bundle = introspect_postgres_schema(body.model_dump())
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"PostgreSQL 探查失败：{exc}") from exc

    committed = None
    if body.commit and bundle["tables_scanned"] > 0:
        committed = ontology.commit_bundle(bundle, admin_uid=caller.delegation_uid)
    return {"bundle": bundle, "committed": committed}


@app.post("/api/evo/consistency")
async def check_consistency_endpoint(request: Request, body: dict[str, Any] | None = None) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    ver = (body or {}).get("version")
    return ontology.consistency_check(
        policy,
        version=str(ver) if ver else None,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )


@app.post("/api/evo/paths")
async def find_paths_endpoint(body: PathsBody, request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    return ontology.find_paths(
        body.source,
        body.target,
        policy,
        max_hops=body.max_hops,
        version=body.version,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )


@app.post("/api/evo/reason")
async def reason_endpoint(body: ReasonBody, request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    res = ontology.reason_over_ontology(
        body.query,
        policy,
        source=body.source,
        target=body.target,
        facts=body.facts,
        include_consistency=body.include_consistency,
        max_hops=body.max_hops,
        version=body.version,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )
    ontology.record_sanitized_trajectory(caller, "reason_over_ontology", f"q={body.query[:80]}", question=body.query)
    return res


@app.post("/api/evo/construct")
async def construct_endpoint(body: ConstructBody, request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    mode = body.mode if body.mode in ("dry_run", "propose", "commit") else "propose"
    if mode == "commit":
        _require_admin(caller)
    return ontology.build_from_schema(
        body.schema_bundle,
        caller=caller,
        mode=mode,
        min_confidence=body.min_confidence,
        source_name=body.source_name,
    )


@app.post("/api/evo/evolution/propose-from-trajectories")
async def propose_from_trajectories_endpoint(
    body: ProposeFromTrajectoriesBody, request: Request
) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    return ontology.propose_evolution_from_trajectories(
        caller=caller,
        min_occurrences=body.min_occurrences,
        stage=body.stage,
    )


@app.post("/api/evo/versions/{version}/activate")
async def activate_version_endpoint(version: str, request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    try:
        switched = ontology.switch_active_version(version, admin_uid=caller.delegation_uid)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    policy_store.record_audit(
        caller=caller,
        action="switch_ontology_version",
        decision="allow",
        reason_code="VERSION_ROLLBACK",
        detail=f"{switched['previous_version']} -> {switched['active_version']}",
    )
    return switched


@app.get("/api/evo/versions/diff")
async def diff_versions_endpoint(
    base: str,
    target: str,
    request: Request,
) -> dict[str, Any]:
    await _authenticate(request)
    if not base.strip() or not target.strip():
        raise HTTPException(status_code=400, detail="base and target versions are required")
    try:
        return ontology.diff_versions(base.strip(), target.strip())
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/evo/impact")
async def impact_endpoint(
    family: str,
    id: str,
    request: Request,
    version: str | None = None,
) -> dict[str, Any]:
    caller = await _authenticate(request)
    if family not in ("terms", "mappings", "relations", "constraints"):
        raise HTTPException(status_code=400, detail="invalid family")
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    return ontology.analyze_impact(
        family,
        id,
        policy,
        version=version,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )


@app.get("/api/evo/eval/cases")
async def list_eval_cases_endpoint(request: Request) -> dict[str, Any]:
    await _authenticate(request)
    return {"cases": ontology.list_eval_cases()}


@app.post("/api/evo/eval/cases")
async def create_eval_case_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    body = await request.json()
    try:
        created = ontology.create_eval_case(body if isinstance(body, dict) else {})
        return {"case": created}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/evo/eval/cases/{case_id}")
async def delete_eval_case_endpoint(case_id: str, request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    if not ontology.remove_eval_case(case_id):
        raise HTTPException(status_code=404, detail="eval case not found")
    return {"ok": True}


@app.post("/api/evo/eval/run")
async def run_eval_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    body = await request.json() if (await request.body()) else {}
    return ontology.run_eval_regression(
        policy,
        target_version=(body.get("targetVersion") or None) if isinstance(body, dict) else None,
        base_version=(body.get("baseVersion") or None) if isinstance(body, dict) else None,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )


@app.get("/api/evo/synonyms")
async def get_synonyms_endpoint(request: Request) -> dict[str, Any]:
    await _authenticate(request)
    return ontology.get_synonyms()


@app.put("/api/evo/synonyms")
async def put_synonyms_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    body = await request.json()
    groups = body.get("custom") if isinstance(body, dict) else []
    if not isinstance(groups, list):
        raise HTTPException(status_code=400, detail="custom must be an array of string arrays")
    return ontology.update_synonyms(groups)


@app.post("/api/evo/abox/project")
async def project_abox_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    body = await request.json() if (await request.body()) else {}
    if not isinstance(body, dict) or not (body.get("objectId") or body.get("object_id")):
        raise HTTPException(status_code=400, detail="请提供目标业务对象 objectId")
    # Never trust client-supplied policy_version — always bind to server-authoritative version
    policy_version = str(getattr(policy, "policy_version", None) or policy_store.get_policy_version() or "p0").strip()
    try:
        res = ontology.project_objects(
            body,
            policy,
            user_id=caller.delegation_uid or caller.user_id,
            role=caller.role,
            policy_version=policy_version,
            version=str(body.get("version") or "").strip() or None,
            hide_denied_columns=opts["hide_denied_columns"],
            disable_sensitive_samples=opts["disable_sensitive_samples"],
        )
        return {"mode": "compile", "dry_run": True, **res}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/evo/abox/cache/stats")
async def abox_cache_stats_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    return {"policy_version": policy_store.get_policy_version(), "stats": ontology.abox_cache.stats()}


@app.post("/api/evo/import")
async def import_ontology_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    body = await request.json()
    try:
        return ontology.import_bundle(
            str(body.get("content") or ""),
            str(body.get("format") or "auto"),
            commit=bool(body.get("commit", False)),
            admin_uid=caller.delegation_uid,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/evo/export")
async def export_ontology_endpoint(request: Request, version: str | None = None) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    ver, raw = ontology.load_records(version)
    if policy.is_admin_bypass:
        return {"version": ver, **raw}
    filtered, _ = ontology._filter_records(
        raw,
        policy,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )
    return {"version": ver, **filtered}


@app.get("/api/evo/metrics")
async def list_metrics_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    policy = policy_store.resolve_policy(caller)
    opts = policy_store.get_options()
    return ontology.list_metrics(
        policy,
        hide_denied_columns=opts["hide_denied_columns"],
        disable_sensitive_samples=opts["disable_sensitive_samples"],
    )


@app.post("/api/evo/introspect/dataphin")
async def introspect_dataphin_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    _require_admin(caller)
    if not hasattr(executor, "introspect_schema"):
        raise HTTPException(status_code=501, detail="Current execution backend is not Dataphin JDBC")
    body = await request.json() if (await request.body()) else {}
    raw_schema = executor.introspect_schema(
        caller,
        table_filter=str(body.get("tableFilter") or ""),
        max_tables=int(body.get("maxTables") or 30),
    )
    mode = str(body.get("mode") or "dry_run")
    return ontology.build_from_schema(
        raw_schema,
        caller=caller,
        mode=mode,
        source_name="dataphin_jdbc",
    )


# --- Streamable JSON-RPC 2.0 HTTP MCP Endpoint ---

_SHARED_MCP_CONTRACT_PATH = Path(__file__).resolve().parents[2] / "shared" / "mcpContract.json"
_SHARED_MCP_CONTRACT: dict[str, Any] = json.loads(
    _SHARED_MCP_CONTRACT_PATH.read_text(encoding="utf-8")
)

MCP_QA_INSTRUCTIONS = "\n".join(_SHARED_MCP_CONTRACT["instructions"])

MCP_PROMPTS = list(_SHARED_MCP_CONTRACT["prompts"])

MCP_TOOLS = [
    *_SHARED_MCP_CONTRACT["coreTools"],
    *_SHARED_MCP_CONTRACT.get("pythonExtraTools", []),
]

_SIMPLE_AGG_RE = re.compile(
    r"^\s*(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*|\*)\s*\)\s*$",
    re.IGNORECASE,
)


def _build_projection_self_heal_hints(policy: Any, opts: dict[str, Any], object_ref: str) -> dict[str, Any]:
    _, raw = ontology.load_records()
    if policy.is_admin_bypass:
        view = raw
    else:
        view, _ = ontology._filter_records(
            raw,
            policy,
            hide_denied_columns=opts["hide_denied_columns"],
            disable_sensitive_samples=opts["disable_sensitive_samples"],
        )
    graph = compile_ontology_graph(view)
    obj_by_id = graph["object_types"]
    all_objects = list(obj_by_id.values())
    objects = [
        {"id": o["id"], "name": o["name"], "canonicalTable": o["canonical_table"]}
        for o in all_objects[:20]
    ]
    needle = object_ref.strip().lower()
    matched = None
    for o in all_objects:
        aliases = [str(a).lower() for a in (o.get("aliases") or [])]
        if (
            str(o["id"]).lower() == needle
            or str(o["name"]).lower() == needle
            or needle in aliases
        ):
            matched = o
            break
    if not matched:
        return {
            "authorized_objects": objects,
            "suggestion": "请使用 authorized_objects 中的 id 或 name 重试 project_objects，或先调用 browse_semantics。",
        }
    available_props = [p["column"] for p in (matched.get("properties") or [])[:30]]
    available_rels = []
    for r in graph["all_object_relations"]:
        if r["source"] != matched["id"] and r["target"] != matched["id"]:
            continue
        tgt_id = r["target"] if r["source"] == matched["id"] else r["source"]
        tgt_obj = obj_by_id.get(tgt_id)
        available_rels.append(
            {
                "relationId": r["id"],
                "relationType": r["relation_type"],
                "targetObjectId": tgt_id,
                "targetObjectName": tgt_obj["name"] if tgt_obj else tgt_id,
                "cardinality": r["cardinality"],
                "hasJoinKeys": bool(r.get("join_keys") or r.get("via_table")),
            }
        )
        if len(available_rels) >= 20:
            break
    return {
        "matched_object": {
            "id": matched["id"],
            "name": matched["name"],
            "canonicalTable": matched["canonical_table"],
        },
        "available_properties": available_props,
        "available_relations": available_rels,
        "suggestion": "请使用 available_properties 中的字段和 available_relations 中的 relationId/targetObjectId 修正参数后重试 project_objects。",
    }


@app.post("/mcp")
async def mcp_endpoint(request: Request) -> dict[str, Any]:
    caller = await _authenticate(request)
    payload = await request.json()
    rpc_id = payload.get("id")
    method = str(payload.get("method") or "")
    params = payload.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}, "prompts": {}},
                "serverInfo": {"name": "evoontology-rbac-gateway", "version": "1.1.0"},
                "instructions": MCP_QA_INSTRUCTIONS,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": MCP_TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"prompts": MCP_PROMPTS}}
    if method == "prompts/get":
        prompt_name = str(params.get("name") or "")
        if prompt_name != "ontology_grounded_qa":
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32602, "message": f"Unknown prompt: {prompt_name}"},
            }
        prompt_args = params.get("arguments") or {}
        q = str(prompt_args.get("question") or "").strip() or "<用户问题>"
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "description": MCP_PROMPTS[0]["description"],
                "messages": [
                    {
                        "role": "user",
                        "content": {"type": "text", "text": f"{MCP_QA_INSTRUCTIONS}\n\n当前用户问题：{q}"},
                    }
                ],
            },
        }

    if method == "tools/call":
        import json

        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        policy = policy_store.resolve_policy(caller)
        opts = policy_store.get_options()
        is_error = False
        try:
            if name == "browse_semantics":
                result = ontology.browse_semantics(
                    str(args.get("query") or ""),
                    policy,
                    kind=str(args.get("kind") or "all"),
                    limit=int(args.get("limit") or 12),
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "resolve_semantics":
                result = ontology.resolve_semantics(
                    list(args.get("mentions") or []),
                    policy,
                    context=str(args.get("context") or ""),
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "execute_sql":
                fallback_reason = str(args.get("fallback_reason") or "").strip()
                q_text = str(args.get("question") or "").strip()
                audit_question = f"{q_text} [fallback: {fallback_reason}]" if fallback_reason else q_text
                exec_res = _execute_guarded_sql(
                    str(args.get("sql") or ""),
                    caller,
                    question=audit_question,
                )
                exec_res["provenance"] = {
                    "ontology_version": ontology.active_version(),
                    "policy_version": policy.policy_version,
                    "query_path": "raw_sql",
                    "fallback_reason": fallback_reason or None,
                    "execution_backend": EXECUTION_BACKEND,
                    "row_count": exec_res.get("row_count", 0),
                    "truncated": bool(exec_res.get("truncated", False)),
                    "masked_columns": exec_res.get("masked_columns", []),
                    "applied_row_filters": exec_res.get("applied_row_filters", []),
                }
                result = exec_res
            elif name == "get_my_permissions":
                result = {
                    "user_id": caller.user_id,
                    "delegation_uid": caller.delegation_uid,
                    "role": caller.role,
                    "allowed_tables": sorted(policy.allowed_tables),
                    "denied_tables": sorted(policy.denied_tables),
                    "column_access": dict(policy.column_access),
                    "is_admin_bypass": policy.is_admin_bypass,
                }
            elif name == "reason_over_ontology":
                result = ontology.reason_over_ontology(
                    str(args.get("query") or ""),
                    policy,
                    source=str(args.get("source") or ""),
                    target=str(args.get("target") or ""),
                    max_hops=int(args.get("max_hops") or 4),
                    include_consistency=bool(args.get("include_consistency", True)),
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "check_consistency":
                result = ontology.consistency_check(
                    policy,
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "find_ontology_paths":
                result = ontology.find_paths(
                    str(args.get("source") or ""),
                    str(args.get("target") or ""),
                    policy,
                    max_hops=int(args.get("max_hops") or 4),
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "list_metrics":
                result = ontology.list_metrics(
                    policy,
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "query_metric":
                metric_ref = str(args.get("metric_id") or "").strip()
                q_text = str(args.get("question") or "").strip() or f"MCP query_metric {metric_ref}"
                listed = ontology.list_metrics(
                    policy,
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
                needle = metric_ref.lower()
                matched_metric = next(
                    (
                        m
                        for m in listed.get("metrics") or []
                        if str(m.get("id") or "").lower() == needle
                        or str(m.get("name") or "").lower() == needle
                    ),
                    None,
                )
                if not matched_metric:
                    result = {
                        "error": f"未找到当前账号有权限访问的指标: {metric_ref}",
                        "status_code": 404,
                        "query_path": "metric",
                        "retryable": True,
                        "hints": {"authorized_metrics": listed.get("metrics") or []},
                    }
                    is_error = True
                else:
                    agg_m = _SIMPLE_AGG_RE.match(str(matched_metric.get("aggregation") or ""))
                    if not agg_m:
                        result = {
                            "error": f"指标 {matched_metric['id']} 使用复合公式，Python 网关仅支持简单聚合编译，请改用 project_objects 或 Node 服务端 query_metric。",
                            "status_code": 400,
                            "query_path": "metric",
                            "retryable": True,
                            "hints": {"metric": matched_metric},
                        }
                        is_error = True
                    else:
                        _, raw = ontology.load_records()
                        view = raw if policy.is_admin_bypass else ontology._filter_records(
                            raw,
                            policy,
                            hide_denied_columns=opts["hide_denied_columns"],
                            disable_sensitive_samples=opts["disable_sensitive_samples"],
                        )[0]
                        graph = compile_ontology_graph(view)
                        m_tbl = str(matched_metric.get("table") or "").lower()
                        target_obj = next(
                            (
                                o
                                for o in graph["object_types"].values()
                                if str(o.get("canonical_table") or "").lower() == m_tbl
                                or m_tbl in [t.lower() for t in (o.get("source_tables") or [])]
                            ),
                            None,
                        )
                        if not target_obj:
                            result = {
                                "error": f"指标 {matched_metric['id']} 对应表 {m_tbl} 未绑定可投影的授权业务对象。",
                                "status_code": 400,
                                "query_path": "metric",
                                "retryable": True,
                                "hints": {"metric": matched_metric},
                            }
                            is_error = True
                        else:
                            agg_fn = agg_m.group(1).upper()
                            agg_col = agg_m.group(2)
                            proj_req: dict[str, Any] = {
                                "objectId": target_obj["id"],
                                "aggregates": [
                                    {
                                        "function": agg_fn,
                                        "property": None if agg_col == "*" else agg_col,
                                        "alias": str(matched_metric["id"]),
                                    }
                                ],
                                "groupBy": [
                                    {"property": str(col)} for col in (args.get("group_by") or [])
                                ],
                                "filters": [
                                    {
                                        "property": str(f.get("column") or f.get("property") or ""),
                                        "operator": str(f.get("operator") or "="),
                                        "value": f.get("value"),
                                    }
                                    for f in (args.get("filters") or [])
                                    if isinstance(f, dict)
                                ],
                                "limit": int(args.get("limit") or 50),
                            }
                            policy_ver = str(policy.policy_version or policy_store.get_policy_version() or "p0")
                            proj_res = ontology.project_objects(
                                proj_req,
                                policy,
                                user_id=caller.delegation_uid or caller.user_id,
                                role=caller.role,
                                policy_version=policy_ver,
                                hide_denied_columns=opts["hide_denied_columns"],
                                disable_sensitive_samples=opts["disable_sensitive_samples"],
                            )
                            proj = proj_res["projection"]
                            policy_store.record_audit(
                                caller=caller,
                                action="query_metric",
                                decision="allow",
                                reason_code="OK",
                                question=q_text,
                                detail=proj.get("display_sql") or proj.get("sql") or "",
                                tables=proj.get("source_tables") or [proj.get("canonical_table")],
                                policy_version=policy_ver,
                            )
                            result = {
                                "mode": "compile",
                                "dry_run": True,
                                "metric": matched_metric,
                                "compiled_sql": proj.get("sql"),
                                "params": proj.get("params"),
                                "projection": proj,
                                "provenance": {
                                    "ontology_version": proj_res["version"],
                                    "policy_version": policy_ver,
                                    "query_path": "metric",
                                    "metric_id": matched_metric["id"],
                                    "execution_backend": "sql_only",
                                    "applied_constraints": [c.get("id") for c in (proj.get("applied_constraints") or [])],
                                    "referenced_tables": proj.get("source_tables") or [proj.get("canonical_table")],
                                    "row_count": 0,
                                    "truncated": False,
                                    "masked_columns": [],
                                    "applied_row_filters": [],
                                },
                            }
            elif name == "project_objects":
                object_ref = str(args.get("objectId") or args.get("object_id") or "").strip()
                q_text = str(args.get("question") or "").strip() or f"MCP project_objects {object_ref}"
                requested_mode = "execute" if (str(args.get("mode") or "").lower() == "execute" or bool(args.get("execute"))) else "compile"
                policy_ver = str(policy.policy_version or policy_store.get_policy_version() or "p0")
                if not object_ref:
                    result = {
                        "error": "objectId is required",
                        "status_code": 400,
                        "query_path": "projection",
                        "retryable": True,
                        "hints": _build_projection_self_heal_hints(policy, opts, ""),
                    }
                    is_error = True
                else:
                    try:
                        proj_res = ontology.project_objects(
                            dict(args),
                            policy,
                            user_id=caller.delegation_uid or caller.user_id,
                            role=caller.role,
                            policy_version=policy_ver,
                            version=str(args.get("version") or "").strip() or None,
                            hide_denied_columns=opts["hide_denied_columns"],
                            disable_sensitive_samples=opts["disable_sensitive_samples"],
                        )
                        proj = proj_res["projection"]
                        ref_tables = proj.get("source_tables") or [proj.get("canonical_table")]
                        policy_store.record_audit(
                            caller=caller,
                            action="project_objects",
                            decision="allow",
                            reason_code="OK",
                            question=q_text,
                            detail=proj.get("display_sql") or proj.get("sql") or "",
                            tables=ref_tables,
                            policy_version=policy_ver,
                        )
                        result = {
                            "mode": "compile",
                            "dry_run": True,
                            **proj_res,
                            "note": (
                                "Python 网关 MCP 当前返回确定性参数化编译结果（sql_only），如需在物理库执行请将编译后的受控 SQL 交由执行器运行。"
                                if requested_mode == "execute"
                                else None
                            ),
                            "provenance": {
                                "ontology_version": proj_res["version"],
                                "policy_version": policy_ver,
                                "query_path": "projection",
                                "execution_backend": "sql_only",
                                "applied_constraints": [c.get("id") for c in (proj.get("applied_constraints") or [])],
                                "referenced_tables": ref_tables,
                                "row_count": 0,
                                "truncated": False,
                                "masked_columns": [],
                                "applied_row_filters": [],
                            },
                        }
                    except (KeyError, ValueError, PermissionError) as proj_exc:
                        code = 403 if isinstance(proj_exc, PermissionError) else (404 if isinstance(proj_exc, KeyError) else 400)
                        policy_store.record_audit(
                            caller=caller,
                            action="project_objects",
                            decision="deny" if code == 403 else "filtered",
                            reason_code=f"HTTP_{code}",
                            question=q_text,
                            detail=str(proj_exc),
                            policy_version=policy_ver,
                        )
                        result = {
                            "error": str(proj_exc),
                            "status_code": code,
                            "query_path": "projection",
                            "retryable": code != 403,
                            "hints": _build_projection_self_heal_hints(policy, opts, object_ref),
                        }
                        is_error = True
            elif name == "analyze_impact":
                result = ontology.analyze_impact(
                    str(args.get("family") or "terms"),
                    str(args.get("id") or ""),
                    policy,
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "eval_ontology":
                result = ontology.run_eval_regression(
                    policy,
                    target_version=str(args.get("target_version") or "") or None,
                    base_version=str(args.get("base_version") or "") or None,
                    hide_denied_columns=opts["hide_denied_columns"],
                    disable_sensitive_samples=opts["disable_sensitive_samples"],
                )
            elif name == "import_ontology_bundle":
                _require_admin(caller)
                result = ontology.import_bundle(
                    str(args.get("content") or ""),
                    str(args.get("format") or "auto"),
                    commit=bool(args.get("commit", False)),
                    admin_uid=caller.delegation_uid,
                )
            elif name == "diff_versions":
                result = ontology.diff_versions(
                    str(args.get("base_version") or ""),
                    str(args.get("target_version") or ""),
                )
            else:
                result = {"error": f"Unknown tool: {name}"}
                is_error = True
        except HTTPException as exc:
            result = {"error": exc.detail, "status_code": exc.status_code}
            is_error = True
        except Exception as exc:
            result = {"error": str(exc)}
            is_error = True

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, default=str)}],
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }
