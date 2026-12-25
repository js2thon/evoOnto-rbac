from __future__ import annotations

from typing import Any

import httpx


class OntologyMcpGatewayClient:
    """MCP 工具薄代理：不持有任何 Dataphin AK/SK，透传用户 Bearer Token。"""

    def __init__(self, gateway_base_url: str, timeout_sec: float = 30.0) -> None:
        self.gateway_base_url = gateway_base_url.rstrip("/")
        self.timeout_sec = timeout_sec

    async def ask_ontology_sql(
        self,
        bearer_token: str,
        question: str,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
            resp = await client.post(
                f"{self.gateway_base_url}/api/mcp/query",
                headers=headers,
                json={"question": question},
            )

        if resp.status_code == 401:
            return {
                "ok": False,
                "message": "SSO / OAuth 登录凭证无效或已吊销，请重新授权后再试。",
            }

        if resp.status_code == 403:
            detail = resp.json().get("error", "无权访问目标表或字段")
            return {
                "ok": False,
                "message": f"数据权限校验未通过：{detail}。如需访问，请在 Dataphin 发起表/列权限申请。",
            }

        resp.raise_for_status()
        payload = resp.json()
        if payload.get("row_count", 0) == 0 and payload.get("notice"):
            payload["assistant_instruction"] = payload["notice"]
        return {"ok": True, **payload}
