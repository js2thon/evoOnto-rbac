# SPDX-License-Identifier: Apache-2.0
"""FastAPI router for RBAC / Dataphin data-permission settings, policies, sync, and audit."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from auto_ontology.dal import data_permissions as dal
from auto_ontology.security.ontology_guard import (
    SecurityGuardError,
    verify_proxy_headers,
)
from auto_ontology.server.identity import resolve_internal_user
from auto_ontology.server.owners import require_admin

router = APIRouter()


class SettingsUpdateBody(BaseModel):
    enable_delegation_headers: bool = True
    account_type: str = "SOURCE_USER_ID"
    delegation_claim: str = "employee_id"
    hide_denied_columns: bool = True
    block_select_star: bool = True
    disable_sensitive_samples: bool = True
    enforce_rls_predicates: bool = True
    default_table_policy: str = "deny"


class PolicyItemBody(BaseModel):
    id: str | None = None
    subject_type: str = "delegation_uid"
    subject_id: str
    table_name: str
    column_name: str = ""
    access: str = "allow"
    mask_strategy: str = "partial"
    rls_column: str | None = None
    rls_operator: str | None = None
    rls_value: str | None = None
    sensitive: bool = False


class PoliciesUpsertBody(BaseModel):
    items: list[PolicyItemBody] = Field(default_factory=list)
    replace_all: bool = False


@router.get("/data-permissions/settings")
def get_permission_settings(request: Request) -> dict[str, Any]:
    require_admin(request)
    return {"data": dal.get_settings(use_cache=False)}


@router.put("/data-permissions/settings")
def update_permission_settings(
    request: Request,
    body: SettingsUpdateBody,
) -> dict[str, Any]:
    admin_id = require_admin(request)
    try:
        updated = dal.update_settings(body.model_dump(), updated_by=admin_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"data": updated}


@router.get("/data-permissions/policies")
def list_permission_policies(
    request: Request,
    subject_id: str | None = Query(default=None),
    table_name: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
) -> dict[str, Any]:
    require_admin(request)
    return {
        "data": dal.list_policies(
            subject_id=subject_id,
            table_name=table_name,
            limit=limit,
        )
    }


@router.put("/data-permissions/policies")
def upsert_permission_policies(
    request: Request,
    body: PoliciesUpsertBody,
) -> dict[str, Any]:
    admin_id = require_admin(request)
    try:
        rows = dal.upsert_policies(
            [item.model_dump() for item in body.items],
            updated_by=admin_id,
            replace_all=body.replace_all,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"data": rows}


@router.post("/data-permissions/sync")
def sync_permission_policies(
    request: Request,
    body: PoliciesUpsertBody,
) -> dict[str, Any]:
    """Batch sync endpoint for scheduled Dataphin OpenAPI / CLI policy sync jobs."""
    admin_id = require_admin(request)
    try:
        rows = dal.upsert_policies(
            [item.model_dump() for item in body.items],
            updated_by=admin_id,
            replace_all=body.replace_all,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "data": rows,
        "synced_count": len(body.items),
        "replace_all": body.replace_all,
    }


@router.delete("/data-permissions/policies/{policy_id}")
def delete_permission_policy(request: Request, policy_id: str) -> dict[str, Any]:
    require_admin(request)
    if not dal.delete_policy(policy_id):
        raise HTTPException(status_code=404, detail=f"Policy {policy_id!r} not found")
    return {"data": {"id": policy_id}}


@router.get("/data-permissions/audit")
def get_permission_audit(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    require_admin(request)
    return {"data": dal.list_audit_logs(limit=limit)}


@router.get("/data-permissions/me")
def get_my_effective_permissions(request: Request) -> dict[str, Any]:
    """Return the signed-in caller's effective data-permission summary."""
    user_id = resolve_internal_user(request, required=False)
    if not user_id:
        raise HTTPException(status_code=401, detail="Authenticated user required")

    try:
        caller = verify_proxy_headers(request.headers)
        role = caller.role
        delegation_uid = caller.delegation_uid
        account_type = caller.account_type
    except SecurityGuardError:
        from auto_ontology.server.users import postgres_dal

        role = postgres_dal.get_user_role(user_id) or "viewer"
        delegation_uid = user_id
        account_type = str(dal.get_settings().get("account_type") or "SOURCE_USER_ID")

    policy = dal.resolve_user_data_policy(
        user_id=user_id,
        delegation_uid=delegation_uid,
        role=role,
    )
    return {
        "data": {
            "user_id": user_id,
            "role": role,
            "account_type": account_type,
            "delegation_uid": delegation_uid,
            "default_table_policy": policy.default_table_policy,
            "is_admin_bypass": policy.is_admin_bypass,
            "allowed_tables": sorted(policy.allowed_tables),
            "denied_tables": sorted(policy.denied_tables),
            "column_access": dict(policy.column_access),
            "mask_strategies": dict(policy.mask_strategies),
            "rls_predicates": [
                {
                    "table_name": p.table_name,
                    "column": p.column,
                    "operator": p.operator,
                    "value": p.value,
                }
                for p in policy.rls_predicates
            ],
        }
    }
