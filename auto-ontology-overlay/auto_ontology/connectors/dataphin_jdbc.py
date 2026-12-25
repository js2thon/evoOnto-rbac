# SPDX-License-Identifier: Apache-2.0
"""Hardened Dataphin JDBC Delegation Mode executor & SQLDatabase connector."""

from __future__ import annotations

import logging
import os
import threading
from typing import Any, Optional
from urllib.parse import parse_qs, quote, urlparse

import pandas as pd

from auto_ontology.connectors.base import SQLDatabase
from auto_ontology.security.ontology_guard import (
    CallerContext,
    SecurityGuardError,
    validate_delegation_identity,
)

logger = logging.getLogger(__name__)

# Bounded JVM/JDBC concurrency gate prevents connection storms under load while
# keeping every JDBC connection strictly scoped to one delegation_uid (fail-closed).
_MAX_CONCURRENT_JDBC = max(1, int(os.environ.get("DATAPHIN_MAX_CONCURRENCY", "8")))
_JDBC_SEMAPHORE = threading.BoundedSemaphore(_MAX_CONCURRENT_JDBC)


class DataphinJdbcProxyExecutor:
    """Executes SQL via Dataphin JDBC Delegation Mode under the caller's identity.

    Requires Java (openjdk-17-jre-headless), jaydebeapi, and the official
    Dataphin JDBC jar downloaded from your Dataphin console (matching your
    instance version, e.g. V4.4+).
    """

    def __init__(
        self,
        *,
        host: str | None = None,
        port: str | None = None,
        tenant_id: str | None = None,
        compute_project: str | None = None,
        platform_ak: str | None = None,
        platform_sk: str | None = None,
        jar_path: str | None = None,
        driver_class: str | None = None,
        max_rows: int | None = None,
        timeout_sec: int | None = None,
    ) -> None:
        self.host = host or os.environ["DATAPHIN_JDBC_HOST"]
        self.port = str(port or os.environ.get("DATAPHIN_JDBC_PORT", "10000"))
        self.tenant_id = tenant_id or os.environ["DATAPHIN_TENANT_ID"]
        self.compute_project = compute_project or os.environ["DATAPHIN_COMPUTE_PROJECT"]
        self.platform_ak = platform_ak or os.environ["DATAPHIN_PLATFORM_AK"]
        self.platform_sk = platform_sk or os.environ["DATAPHIN_PLATFORM_SK"]
        self.jar_path = jar_path or os.environ.get(
            "DATAPHIN_JDBC_JAR", "/opt/drivers/dataphin-jdbc-driver.jar"
        )
        self.driver_class = driver_class or os.environ.get(
            "DATAPHIN_JDBC_DRIVER", "com.aliyun.dataphin.jdbc.DataphinDriver"
        )
        self.max_rows = max_rows or int(os.environ.get("DATAPHIN_MAX_ROWS", "500"))
        self.timeout_sec = timeout_sec or int(os.environ.get("DATAPHIN_QUERY_TIMEOUT_SEC", "30"))

    def _build_url(self, caller: CallerContext) -> str:
        account_type, delegation_uid = validate_delegation_identity(
            caller.account_type, caller.delegation_uid
        )
        return (
            f"jdbc:dataphin://{self.host}:{self.port}/dataphin_db"
            f"?tenant_id={quote(self.tenant_id, safe='')}"
            f"&ssl=true"
            f"&compute_project={quote(self.compute_project, safe='')}"
            f"&account_type={quote(account_type, safe='')}"
            f"&delegation_uid={quote(delegation_uid, safe='')}"
        )

    def execute_query(self, sql: str, caller: CallerContext) -> dict[str, Any]:
        import jaydebeapi  # Lazy import so builds without WITH_DATAPHIN_JAVA stay clean

        if not os.path.exists(self.jar_path):
            raise FileNotFoundError(
                f"Dataphin JDBC driver jar not found at {self.jar_path}. "
                "Download it from Dataphin Console (服务 -> 应用管理 / AccessKey 管理) "
                "and mount it to /opt/drivers/dataphin-jdbc-driver.jar."
            )

        jdbc_url = self._build_url(caller)
        acquired = _JDBC_SEMAPHORE.acquire(timeout=float(self.timeout_sec))
        if not acquired:
            raise SecurityGuardError(
                "Dataphin query queue is busy; please retry shortly.",
                code="DATAPHIN_BUSY",
            )

        conn = None
        cursor = None
        try:
            # Fail-closed: never reuse a JDBC session across different delegation_uids.
            conn = jaydebeapi.connect(
                self.driver_class,
                jdbc_url,
                [self.platform_ak, self.platform_sk],
                self.jar_path,
            )
            cursor = conn.cursor()
            if hasattr(cursor, "setQueryTimeout"):
                try:
                    cursor.setQueryTimeout(self.timeout_sec)
                except Exception:
                    pass
            cursor.execute(sql)

            columns = [desc[0] for desc in (cursor.description or [])]
            rows = cursor.fetchmany(self.max_rows)
            records = [dict(zip(columns, row)) for row in rows]

            logger.info(
                "dataphin_jdbc_proxy_ok user=%s delegation_uid=%s rows=%d",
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
                    "查询结果为空；若确认业务应有数据，可能命中了 Dataphin 行级权限过滤，"
                    "请联系管理员核对当前 SSO 账号的数据权限范围。"
                )
            return result
        except SecurityGuardError:
            raise
        except Exception as exc:
            msg = str(exc)
            logger.warning(
                "dataphin_jdbc_proxy_error user=%s delegation_uid=%s err=%s",
                caller.user_id,
                caller.delegation_uid,
                msg,
            )
            # Sanitize error message so AK/SK, JDBC URL, or internal metadata never leak.
            lowered = msg.lower()
            if "permission" in lowered or "denied" in lowered or "unauthorized" in lowered or "无权" in msg:
                raise SecurityGuardError(
                    "Dataphin 数据权限拒绝：当前 SSO 账号无权访问请求的库表或字段。",
                    code="DATAPHIN_PERMISSION_DENIED",
                ) from exc
            raise RuntimeError(
                "Dataphin 查询执行失败，请检查代理服务状态或联系管理员。"
            ) from exc
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            _JDBC_SEMAPHORE.release()


class DataphinDatabase(SQLDatabase):
    """Upstream ``SQLDatabase`` adapter backed by Dataphin JDBC Delegation Mode.

    Supports connection URLs of the form:
      ``dataphin://<host>:<port>/<compute_project>?tenant_id=...&schemas=dw_sales``
    """

    def __init__(self, connection_string: str, schemas: Optional[list[str]] = None) -> None:
        parsed = urlparse(connection_string)
        qs = parse_qs(parsed.query)
        self._host = parsed.hostname or os.environ.get("DATAPHIN_JDBC_HOST", "")
        self._port = str(parsed.port or os.environ.get("DATAPHIN_JDBC_PORT", "10000"))
        self._compute_project = parsed.path.lstrip("/") or os.environ.get(
            "DATAPHIN_COMPUTE_PROJECT", ""
        )
        self._tenant_id = (qs.get("tenant_id") or [os.environ.get("DATAPHIN_TENANT_ID", "")])[0]
        self._schemas = schemas or [s for raw in qs.get("schemas", []) for s in raw.split(",") if s]
        self._executor = DataphinJdbcProxyExecutor(
            host=self._host,
            port=self._port,
            tenant_id=self._tenant_id,
            compute_project=self._compute_project,
        )
        self._active_caller: CallerContext | None = None

    def with_caller(self, caller: CallerContext) -> "DataphinDatabase":
        clone = DataphinDatabase.__new__(DataphinDatabase)
        clone._host = self._host
        clone._port = self._port
        clone._compute_project = self._compute_project
        clone._tenant_id = self._tenant_id
        clone._schemas = list(self._schemas)
        clone._executor = self._executor
        clone._active_caller = caller
        return clone

    @property
    def dialect(self) -> str:
        # Closest sqlglot dialect for Dataphin Spark/MaxCompute SQL syntax
        return "spark"

    @property
    def database_name(self) -> str:
        return self._compute_project or "dataphin"

    def qualify(self, schema: Optional[str], table: str) -> str:
        return f"{schema}.{table}" if schema else table

    def _require_caller(self) -> CallerContext:
        if self._active_caller is None:
            raise SecurityGuardError(
                "Dataphin connector requires an authenticated SSO CallerContext (fail-closed).",
                code="UNAUTHENTICATED",
            )
        return self._active_caller

    def execute(self, sql: str, parameters: Optional[list] = None) -> pd.DataFrame:
        caller = self._require_caller()
        result = self._executor.execute_query(sql, caller)
        df = pd.DataFrame(result["rows"], columns=result["columns"])
        if result.get("notice"):
            df.attrs["dataphin_notice"] = result["notice"]
        return df

    @staticmethod
    def _safe_ident(value: str) -> str:
        import re

        cleaned = (value or "").strip()
        if not re.match(r"^[A-Za-z0-9_]+$", cleaned):
            raise SecurityGuardError(f"Unsafe SQL identifier: {cleaned!r}", code="INVALID_IDENTIFIER")
        return cleaned

    def get_tables(self) -> pd.DataFrame:
        rows: list[dict[str, Any]] = []
        for schema in self._schemas or [self._compute_project]:
            safe_schema = self._safe_ident(schema)
            df = self.execute(f"SHOW TABLES IN {safe_schema}")
            for _, row in df.iterrows():
                table_name = row.get("tableName") or row.get("table_name") or row.iloc[0]
                rows.append({"schema_name": safe_schema, "table_name": str(table_name)})
        return pd.DataFrame(rows, columns=["schema_name", "table_name"])

    def get_columns(self) -> pd.DataFrame:
        rows: list[dict[str, Any]] = []
        for _, tbl in self.get_tables().iterrows():
            schema = self._safe_ident(str(tbl["schema_name"]))
            table = self._safe_ident(str(tbl["table_name"]))
            df = self.execute(f"DESCRIBE {schema}.{table}")
            for idx, col in df.iterrows():
                col_name = str(col.iloc[0]).strip()
                if not col_name or col_name.startswith("#"):
                    continue
                data_type = str(col.iloc[1]).strip() if len(col) > 1 else "string"
                rows.append(
                    {
                        "schema_name": schema,
                        "table_name": table,
                        "column_name": col_name,
                        "data_type": data_type,
                        "is_nullable": True,
                        "ordinal_position": int(idx) + 1,
                    }
                )
        return pd.DataFrame(
            rows,
            columns=[
                "schema_name",
                "table_name",
                "column_name",
                "data_type",
                "is_nullable",
                "ordinal_position",
            ],
        )

    def get_queries(self, hours: int = 24) -> pd.DataFrame:
        return pd.DataFrame(columns=["query_text", "execution_time"])

    def get_views(self) -> pd.DataFrame:
        return pd.DataFrame(columns=["schema_name", "table_name", "view_definition"])

    def get_pks(self) -> pd.DataFrame:
        return pd.DataFrame(columns=["schema_name", "table_name", "column_name"])

    def get_fks(self) -> pd.DataFrame:
        return pd.DataFrame(
            columns=[
                "schema_name",
                "table_name",
                "column_name",
                "ref_schema_name",
                "ref_table_name",
                "ref_column_name",
            ]
        )

    def get_partition_columns(self) -> pd.DataFrame | None:
        return None

    def close(self) -> None:
        return None
