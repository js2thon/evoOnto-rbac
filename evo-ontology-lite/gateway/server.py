# SPDX-License-Identifier: Apache-2.0
"""Lightweight FastAPI HTTP MCP + REST gateway combining EvoOntology, RBAC, and Dataphin JDBC."""

from __future__ import annotations

import os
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

MCP_QA_INSTRUCTIONS = "\n".join(
    [
        "你已接入 EvoOntology RBAC 本体语义与受控查询服务。为保证与 Web 管控台口径一致，请严格遵循以下流程：",
        "1. 先调用 browse_semantics 或 resolve_semantics 检索授权术语、物理映射（mappings）、关联关系（relations）与口径/隐私约束（constraints）。",
        "2. 涉及跨表关联、约束解释或规则推断时，先调用 reason_over_ontology / find_ontology_paths 验证最短 JOIN 路径与适用约束。",
        "3. 构造只读 SELECT SQL（禁止 SELECT *），严格遵循返回的所有 constraint 与 relation 连接条件；聚合统计优先下推到 SQL 执行。",
        "4. 调用 execute_sql 时务必同时传入用户的自然语言原问题（question 参数），以便审计与口径追溯。",
        "5. 总结答案时，请明确引用返回的 provenance 中的本体版本、策略版本、脱敏字段（masked_columns）与行数，不要编造未返回的数据。",
    ]
)

MCP_PROMPTS = [
    {
        "name": "ontology_grounded_qa",
        "description": "Standard grounded Q&A SOP: resolve ontology semantics first, respect constraints/RLS/masking, pass question to execute_sql, and cite provenance.",
        "arguments": [{"name": "question", "description": "User business question", "required": True}],
    }
]

MCP_TOOLS = [
    {
        "name": "browse_semantics",
        "description": "Search the permission-filtered EvoOntology layer (with CJK bigram recall and automatic graph closure returning connected mappings, relations, and constraints).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "kind": {"type": "string", "enum": ["term", "mapping", "relation", "constraint", "all"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 24},
            },
            "required": ["query"],
        },
    },
    {
        "name": "resolve_semantics",
        "description": "Resolve business concept mentions to authorized table/column mappings, join relations, and keyword-triggered constraints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mentions": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
                "context": {"type": "string"},
            },
            "required": ["mentions"],
        },
    },
    {
        "name": "execute_sql",
        "description": "Execute a validated read-only SQL query via Dataphin JDBC Delegation (enforces column visibility, lineage masking, and RLS). Always pass `question` and cite `provenance`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string"},
                "question": {"type": "string"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "get_my_permissions",
        "description": "Return the signed-in caller's effective table, column, masking, and RLS permissions.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "reason_over_ontology",
        "description": "Permission-aware reasoning over the filtered ontology: triggers constraints with explanations, evaluates if-then rules, finds join paths, and returns provenance.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "source": {"type": "string"},
                "target": {"type": "string"},
                "max_hops": {"type": "integer", "minimum": 1, "maximum": 6},
                "include_consistency": {"type": "boolean"},
            },
        },
    },
    {
        "name": "check_consistency",
        "description": "Run structural & logical consistency checks on the caller's authorized ontology view.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "find_ontology_paths",
        "description": "Find shortest authorized semantic/JOIN paths between two ontology terms and list impacted constraints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string"},
                "target": {"type": "string"},
                "max_hops": {"type": "integer", "minimum": 1, "maximum": 6},
            },
            "required": ["source", "target"],
        },
    },
    {
        "name": "list_metrics",
        "description": "List authorized business metrics from the active ontology.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "analyze_impact",
        "description": "Analyze direct and indirect blast radius (mappings, relations, constraints, derived metrics, default paths, eval cases) before editing or deleting a node.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "family": {"type": "string", "enum": ["terms", "mappings", "relations", "constraints"]},
                "id": {"type": "string"},
            },
            "required": ["family", "id"],
        },
    },
    {
        "name": "eval_ontology",
        "description": "Run Golden Eval regression checks against the active or specified ontology version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_version": {"type": "string"},
                "base_version": {"type": "string"},
            },
        },
    },
    {
        "name": "import_ontology_bundle",
        "description": "Admin-only: parse EvoOntology JSON, JSON-LD, dbt YAML, OpenAPI JSON, or CSV dictionary and optionally commit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "format": {"type": "string", "enum": ["auto", "evo_json", "json_ld", "dbt_yaml", "openapi_json", "csv_dict"]},
                "commit": {"type": "boolean"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "diff_versions",
        "description": "Compare two ontology versions (added, removed, modified, consistency delta).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_version": {"type": "string"},
                "target_version": {"type": "string"},
            },
            "required": ["base_version", "target_version"],
        },
    },
]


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
                exec_res = _execute_guarded_sql(
                    str(args.get("sql") or ""),
                    caller,
                    question=str(args.get("question") or ""),
                )
                exec_res["provenance"] = {
                    "ontology_version": ontology.active_version(),
                    "execution_backend": EXECUTION_BACKEND,
                    "row_count": exec_res.get("row_count", 0),
                    "truncated": bool(exec_res.get("truncated", False)),
                    "masked_columns": exec_res.get("masked_columns", []),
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
