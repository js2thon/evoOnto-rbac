# SPDX-License-Identifier: Apache-2.0
"""Helper client aligned with official auto-ontology ``/api/chat/completions`` SSE & permissions API."""

from __future__ import annotations

import json
from typing import Any

import httpx


class OntologyMcpGatewayClient:
    """Forwards the caller's Bearer token to Auto Ontology without holding DB credentials."""

    def __init__(self, gateway_base_url: str, timeout_sec: float = 60.0) -> None:
        self.gateway_base_url = gateway_base_url.rstrip("/")
        self.timeout_sec = timeout_sec

    async def get_my_permissions(self, bearer_token: str) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {bearer_token}"}
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(
                f"{self.gateway_base_url}/api/data-permissions/me",
                headers=headers,
            )
        resp.raise_for_status()
        return resp.json().get("data", {})

    async def ask_ontology_sql(
        self,
        bearer_token: str,
        question: str,
        *,
        conversation_id: str | None = None,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        }
        body: dict[str, Any] = {"question": question}
        if conversation_id:
            body["conversation_id"] = conversation_id

        result_payload: dict[str, Any] | None = None
        async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
            async with client.stream(
                "POST",
                f"{self.gateway_base_url}/api/chat/completions",
                headers=headers,
                json=body,
            ) as resp:
                if resp.status_code == 401:
                    return {
                        "ok": False,
                        "message": "SSO / OAuth 登录凭证无效、已吊销或缺少网关签名，请重新授权。",
                    }
                if resp.status_code == 403:
                    await resp.aread()
                    try:
                        detail = resp.json().get("detail") or resp.json().get("error") or "无权访问目标表或字段"
                    except ValueError:
                        detail = resp.text.strip()[:200]
                    return {
                        "ok": False,
                        "message": f"数据权限校验未通过：{detail}。如需访问，请在 Dataphin 发起申请。",
                    }
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        event = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if event.get("type") == "result":
                        result_payload = event.get("answer") or {}
                    elif event.get("type") == "error":
                        return {"ok": False, "message": str(event.get("message") or "查询失败")}

        if result_payload is None:
            return {"ok": False, "message": "未收到查询结果，可能已取消或无匹配本体。"}

        rows = result_payload.get("sql_response_from_db") or []
        out: dict[str, Any] = {"ok": True, **result_payload}
        if isinstance(rows, list) and len(rows) == 0 and result_payload.get("sql_code"):
            out["assistant_instruction"] = (
                "查询结果为空；若确认业务应有数据，可能命中了行级权限过滤，"
                "请联系管理员核对当前 SSO 账号的数据权限范围。"
            )
        return out
