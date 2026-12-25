# SPDX-License-Identifier: Apache-2.0
"""Dataphin JDBC Delegation executor + optional read-only SQLite smoke-test backend."""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .ontology_guard import CallerContext, SecurityGuardError, validate_delegation_identity

logger = logging.getLogger(__name__)

_MAX_CONCURRENT_JDBC = max(1, int(os.environ.get("DATAPHIN_MAX_CONCURRENCY", "8")))
_JDBC_SEMAPHORE = threading.BoundedSemaphore(_MAX_CONCURRENT_JDBC)


class DataphinJdbcExecutor:
    """Executes SQL via Dataphin JDBC Delegation Mode using com.aliyun.dataphin.jdbc.DataphinDriver."""

    def __init__(self) -> None:
        self.host = os.environ["DATAPHIN_JDBC_HOST"]
        self.port = str(os.environ.get("DATAPHIN_JDBC_PORT", "10000"))
        self.tenant_id = os.environ["DATAPHIN_TENANT_ID"]
        self.compute_project = os.environ["DATAPHIN_COMPUTE_PROJECT"]
        self.platform_ak = os.environ["DATAPHIN_PLATFORM_AK"]
        self.platform_sk = os.environ["DATAPHIN_PLATFORM_SK"]
        self.jar_path = os.environ.get("DATAPHIN_JDBC_JAR", "/opt/drivers/dataphin-jdbc-driver.jar")
        self.driver_class = os.environ.get(
            "DATAPHIN_JDBC_DRIVER", "com.aliyun.dataphin.jdbc.DataphinDriver"
        )
        self.max_rows = int(os.environ.get("DATAPHIN_MAX_ROWS", "500"))
        self.timeout_sec = int(os.environ.get("DATAPHIN_QUERY_TIMEOUT_SEC", "30"))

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
        import jaydebeapi  # Lazy import so containers without Java stay clean

        if not os.path.exists(self.jar_path):
            raise FileNotFoundError(
                f"Dataphin JDBC driver jar not found at {self.jar_path}. "
                "Download it from Dataphin Console and mount it read-only."
            )

        jdbc_url = self._build_url(caller)
        if not _JDBC_SEMAPHORE.acquire(timeout=float(self.timeout_sec)):
            raise SecurityGuardError("Dataphin query queue is busy; retry shortly.", code="DATAPHIN_BUSY")

        conn = None
        cursor = None
        try:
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
            return _format_result(columns, records, caller.delegation_uid)
        except SecurityGuardError:
            raise
        except Exception as exc:
            msg = str(exc)
            logger.warning("dataphin_jdbc_error uid=%s err=%s", caller.delegation_uid, msg)
            low = msg.lower()
            if any(k in low for k in ("permission", "denied", "unauthorized")) or "无权" in msg:
                raise SecurityGuardError(
                    "Dataphin 数据权限拒绝：当前 SSO 账号无权访问请求的库表或字段。",
                    code="DATAPHIN_PERMISSION_DENIED",
                ) from exc
            raise RuntimeError("Dataphin 查询执行失败，请检查代理服务状态或联系管理员。") from exc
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


class SqliteReadOnlyExecutor:
    """Optional lightweight read-only SQLite executor for local smoke testing."""

    def __init__(self, db_path: str) -> None:
        self.db_path = Path(db_path).resolve()
        self.max_rows = int(os.environ.get("DATAPHIN_MAX_ROWS", "500"))

    def execute_query(self, sql: str, caller: CallerContext) -> dict[str, Any]:
        if not self.db_path.is_file():
            raise FileNotFoundError(f"SQLite file not found: {self.db_path}")
        conn = sqlite3.connect(self.db_path.as_uri() + "?mode=ro", uri=True)
        try:
            conn.row_factory = sqlite3.Row
            allowed = {
                sqlite3.SQLITE_SELECT,
                sqlite3.SQLITE_READ,
                sqlite3.SQLITE_FUNCTION,
                sqlite3.SQLITE_RECURSIVE,
            }

            def _authorizer(action: int, _arg1: Any, arg2: Any, _db: Any, _src: Any) -> int:
                if action == sqlite3.SQLITE_FUNCTION and str(arg2).lower() == "load_extension":
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY

            conn.set_authorizer(_authorizer)
            cursor = conn.execute(sql)
            columns = [desc[0] for desc in (cursor.description or [])]
            fetched = cursor.fetchmany(self.max_rows)
            records = [dict(zip(columns, row)) for row in fetched]
            return _format_result(columns, records, caller.delegation_uid)
        finally:
            conn.close()


def _format_result(columns: list[str], records: list[dict[str, Any]], uid: str) -> dict[str, Any]:
    res: dict[str, Any] = {
        "columns": columns,
        "rows": records,
        "row_count": len(records),
        "delegation_uid": uid,
    }
    if not records:
        res["notice"] = (
            "查询结果为空；若确认业务应有数据，可能命中了行级权限过滤，"
            "请联系管理员核对当前 SSO 账号的数据权限范围。"
        )
    return res
