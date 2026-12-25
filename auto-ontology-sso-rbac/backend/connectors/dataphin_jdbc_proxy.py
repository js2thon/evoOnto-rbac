from __future__ import annotations

import logging
import os
from typing import Any
from urllib.parse import quote

import jaydebeapi

from backend.security.ontology_guard import CallerContext

logger = logging.getLogger("dataphin.jdbc.proxy")


class DataphinJdbcProxyExecutor:
    """基于 Dataphin JDBC 代理模式（Delegation Mode）执行查询。

    使用平台级 AK/SK 建连，但每次查询动态注入当前 SSO 用户的
    account_type 与 delegation_uid，由 Dataphin 引擎实时执行行/列级权限控制。
    """

    def __init__(self) -> None:
        self.host = os.environ["DATAPHIN_JDBC_HOST"]
        self.port = os.environ.get("DATAPHIN_JDBC_PORT", "10000")
        self.tenant_id = os.environ["DATAPHIN_TENANT_ID"]
        self.compute_project = os.environ["DATAPHIN_COMPUTE_PROJECT"]
        self.platform_ak = os.environ["DATAPHIN_PLATFORM_AK"]
        self.platform_sk = os.environ["DATAPHIN_PLATFORM_SK"]
        self.jar_path = os.environ.get(
            "DATAPHIN_JDBC_JAR", "/opt/drivers/dataphin-jdbc-driver.jar"
        )
        self.driver_class = os.environ.get(
            "DATAPHIN_JDBC_DRIVER", "com.aliyun.dataphin.jdbc.DataphinDriver"
        )
        self.max_rows = int(os.environ.get("DATAPHIN_MAX_ROWS", "500"))

    def _build_url(self, caller: CallerContext) -> str:
        return (
            f"jdbc:dataphin://{self.host}:{self.port}/dataphin_db"
            f"?tenant_id={quote(self.tenant_id)}"
            f"&ssl=true"
            f"&compute_project={quote(self.compute_project)}"
            f"&account_type={quote(caller.account_type)}"
            f"&delegation_uid={quote(caller.delegation_uid)}"
        )

    def execute_query(self, sql: str, caller: CallerContext) -> dict[str, Any]:
        jdbc_url = self._build_url(caller)
        conn = None
        cursor = None
        try:
            # 严禁跨不同 delegation_uid 复用同一 JDBC Session
            conn = jaydebeapi.connect(
                self.driver_class,
                jdbc_url,
                [self.platform_ak, self.platform_sk],
                self.jar_path,
            )
            cursor = conn.cursor()
            cursor.execute(sql)

            columns = [desc[0] for desc in (cursor.description or [])]
            rows = cursor.fetchmany(self.max_rows)
            records = [dict(zip(columns, row)) for row in rows]

            logger.info(
                "jdbc_proxy_query_ok user=%s delegation_uid=%s rows=%d",
                caller.user_id,
                caller.delegation_uid,
                len(records),
            )

            result: dict[str, Any] = {
                "columns": columns,
                "rows": records,
                "row_count": len(records),
                "delegation_uid": caller.delegation_uid,
            }
            if len(records) == 0:
                result["notice"] = (
                    "查询结果为空；若确认业务应有数据，可能命中了 Dataphin 行级权限自动过滤，"
                    "请联系管理员核对当前 SSO 账号的数据权限范围。"
                )
            return result
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None:
                conn.close()
