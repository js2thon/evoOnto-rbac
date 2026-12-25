# SPDX-License-Identifier: Apache-2.0
"""Guarded SQLDatabase wrapper enforcing policy AST validation, RLS, masking, and audit."""

from __future__ import annotations

from typing import Any, Optional

import pandas as pd

from auto_ontology.connectors.base import SQLDatabase
from auto_ontology.dal.data_permissions import record_audit
from auto_ontology.security.ontology_guard import (
    CallerContext,
    SecurityGuardError,
    UserDataPolicy,
    mask_result_rows,
    validate_readonly_sql,
)


class GuardedSQLDatabase(SQLDatabase):
    """Wraps any upstream ``SQLDatabase`` connector with per-caller enforcement."""

    def __init__(
        self,
        inner: SQLDatabase,
        caller: CallerContext,
        policy: UserDataPolicy,
        *,
        block_select_star: bool = True,
        enforce_rls: bool = True,
    ) -> None:
        # Bind caller directly onto DataphinDatabase instances so JDBC uses delegation_uid
        if hasattr(inner, "with_caller"):
            inner = inner.with_caller(caller)
        self._inner = inner
        self._caller = caller
        self._policy = policy
        self._block_select_star = block_select_star
        self._enforce_rls = enforce_rls

    @property
    def dialect(self) -> str:
        return self._inner.dialect

    @property
    def database_name(self) -> str:
        return self._inner.database_name

    def qualify(self, schema: Optional[str], table: str) -> str:
        return self._inner.qualify(schema, table)

    def execute(self, sql: str, parameters: Optional[list] = None) -> pd.DataFrame:
        try:
            safe_sql, referenced_tables, masked_selected = validate_readonly_sql(
                sql,
                self._policy,
                block_select_star=self._block_select_star,
                enforce_rls=self._enforce_rls,
                dialect=self._inner.dialect,
            )
        except SecurityGuardError as exc:
            record_audit(
                user_id=self._caller.user_id,
                delegation_uid=self._caller.delegation_uid,
                account_type=self._caller.account_type,
                role=self._caller.role,
                decision="deny",
                reason_code=exc.code,
                sql_preview=sql,
            )
            raise

        try:
            df = self._inner.execute(safe_sql, parameters=parameters)
        except SecurityGuardError as exc:
            record_audit(
                user_id=self._caller.user_id,
                delegation_uid=self._caller.delegation_uid,
                account_type=self._caller.account_type,
                role=self._caller.role,
                decision="deny",
                reason_code=exc.code,
                sql_preview=safe_sql,
                tables_referenced=referenced_tables,
            )
            raise

        # Defense-in-depth result-layer masking (protects non-Dataphin DBs too)
        masked_cols_applied: list[str] = list(masked_selected)
        if not df.empty and not self._policy.is_admin_bypass:
            records = df.to_dict(orient="records")
            redacted, applied = mask_result_rows(records, self._policy, referenced_tables)
            if applied:
                notice = df.attrs.get("dataphin_notice")
                df = pd.DataFrame(redacted, columns=list(df.columns))
                if notice:
                    df.attrs["dataphin_notice"] = notice
                masked_cols_applied = sorted(set(masked_cols_applied) | set(applied))

        hidden_cols: list[str] = []
        for tbl in referenced_tables:
            hidden_cols.extend(
                f"{tbl}.{col}" for col in sorted(self._policy.hidden_columns_for_table(tbl))
            )

        record_audit(
            user_id=self._caller.user_id,
            delegation_uid=self._caller.delegation_uid,
            account_type=self._caller.account_type,
            role=self._caller.role,
            decision="allow",
            reason_code="OK",
            sql_preview=safe_sql,
            tables_referenced=referenced_tables,
            hidden_columns=hidden_cols,
            masked_columns=masked_cols_applied,
            row_count=len(df),
        )
        return df

    def get_tables(self) -> pd.DataFrame:
        df = self._inner.get_tables()
        if df.empty or self._policy.is_admin_bypass:
            return df
        keep = [
            self._policy.is_table_allowed(
                f"{row.get('schema_name', '')}.{row.get('table_name', '')}".strip(".")
            )
            for _, row in df.iterrows()
        ]
        return df[keep].reset_index(drop=True)

    def get_columns(self) -> pd.DataFrame:
        df = self._inner.get_columns()
        if df.empty or self._policy.is_admin_bypass:
            return df
        keep = []
        for _, row in df.iterrows():
            full = f"{row.get('schema_name', '')}.{row.get('table_name', '')}".strip(".")
            col = str(row.get("column_name", ""))
            keep.append(
                self._policy.is_table_allowed(full)
                and self._policy.column_mode(full, col) != "deny"
            )
        return df[keep].reset_index(drop=True)

    def get_queries(self, hours: int = 24) -> pd.DataFrame:
        return self._inner.get_queries(hours=hours)

    def get_views(self) -> pd.DataFrame:
        return self._inner.get_views()

    def get_pks(self) -> pd.DataFrame:
        return self._inner.get_pks()

    def get_fks(self) -> pd.DataFrame:
        return self._inner.get_fks()

    def get_partition_columns(self) -> pd.DataFrame | None:
        return self._inner.get_partition_columns()

    def close(self) -> None:
        self._inner.close()
