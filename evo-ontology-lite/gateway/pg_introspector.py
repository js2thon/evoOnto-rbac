# SPDX-License-Identifier: Apache-2.0
"""Read-only PostgreSQL schema introspector for EvoOntology (optional psycopg/psycopg2)."""

from __future__ import annotations

import ipaddress
import os
import re
import time
from typing import Any

from .construction_engine import build_ontology_from_schema

_SAFE_SCHEMA_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_METRIC_TYPES = ("int", "numeric", "decimal", "real", "double", "float", "money")
_METRIC_NAMES = (
    "amount", "amt", "price", "cost", "fee", "gmv", "revenue", "salary",
    "pay", "margin", "rate", "ratio", "count", "cnt", "qty", "quantity", "total", "balance",
)
_PII_NAMES = (
    "phone", "mobile", "tel", "id_card", "idcard", "ssn", "email", "mail",
    "salary", "payroll", "wage", "bank", "card_no", "password", "secret", "token",
)


def _slug(value: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")
    return s or "item"


def _is_blocked_metadata_host(raw_host: str) -> bool:
    host = raw_host.strip().lower().strip("[]")
    if host in ("metadata.google.internal", "metadata") or host.endswith(".metadata.internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_unspecified:
            return True
    except ValueError:
        pass
    return False


def is_pg_env_configured() -> bool:
    return bool(os.environ.get("PG_ONTOLOGY_URL", "").strip())


def _connect(params: dict[str, Any]):
    env_url = os.environ.get("PG_ONTOLOGY_URL", "").strip()
    use_env = bool(params.get("useEnv")) or (not params.get("host") and bool(env_url))
    kwargs: dict[str, Any] = {"connect_timeout": 6}

    if use_env:
        if not env_url:
            raise ValueError("PG_ONTOLOGY_URL is not configured on server")
        dsn: str | None = env_url
    else:
        dsn = None
        host = str(params.get("host") or "").strip()
        port = int(params.get("port") or 5432)
        database = str(params.get("database") or "").strip()
        user = str(params.get("user") or "").strip()
        password = str(params.get("password") or "")
        if not host or any(ch in host for ch in " \t\r\n/\\:@?#") or "://" in host:
            raise ValueError("Invalid PostgreSQL host")
        if _is_blocked_metadata_host(host):
            raise ValueError("Blocked link-local or metadata host")
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535")
        if not database or not user:
            raise ValueError("Database and user are required")
        kwargs.update(
            host=host,
            port=port,
            dbname=database,
            user=user,
            password=password,
            sslmode="require" if params.get("ssl") else "prefer",
        )

    try:
        import psycopg  # type: ignore

        return psycopg.connect(dsn, **kwargs) if dsn else psycopg.connect(**kwargs)
    except ImportError:
        try:
            import psycopg2  # type: ignore

            return psycopg2.connect(dsn, **kwargs) if dsn else psycopg2.connect(**kwargs)
        except ImportError as exc:
            raise RuntimeError(
                "psycopg or psycopg2 is not installed. Run: pip install 'psycopg[binary]>=3.1,<4'"
            ) from exc


def introspect_postgres_schema(params: dict[str, Any]) -> dict[str, Any]:
    schema = str(params.get("schema") or "public").strip()
    if not _SAFE_SCHEMA_RE.match(schema):
        raise ValueError(f"Invalid schema name: {schema}")
    raw_filter = str(params.get("tableFilter") or "").strip()
    table_like = f"%{raw_filter}%" if raw_filter else None
    raw_selected = params.get("selectedTables")
    selected_tables: list[str] = []
    if isinstance(raw_selected, list):
        seen: set[str] = set()
        prefix = f"{schema}."
        for item in raw_selected:
            name = str(item or "").strip()
            if name.startswith(prefix):
                name = name[len(prefix) :].strip()
            if name and len(name) <= 128 and name not in seen:
                seen.add(name)
                selected_tables.append(name)
            if len(selected_tables) >= 80:
                break
    has_selected = len(selected_tables) > 0
    max_tables = max(1, min(max(int(params.get("maxTables") or 30), len(selected_tables)), 80))

    conn = _connect(params)
    try:
        conn.autocommit = False
        cur = conn.cursor()
        cur.execute("BEGIN READ ONLY")
        cur.execute("SET LOCAL statement_timeout = 8000")

        eff_like = None if has_selected else table_like
        cur.execute(
            """
            SELECT c.relname, obj_description(c.oid, 'pg_class')
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s
              AND c.relkind IN ('r', 'v', 'm', 'p')
              AND (%s::text IS NULL OR c.relname ILIKE %s::text)
              AND (%s::text[] IS NULL OR c.relname = ANY(%s::text[]))
            ORDER BY c.relname
            LIMIT %s
            """,
            (schema, eff_like, eff_like, selected_tables if has_selected else None, selected_tables if has_selected else None, max_tables),
        )
        tables = cur.fetchall()
        table_names = [row[0] for row in tables]
        comment_map = {row[0]: (row[1] or "") for row in tables}
        if not table_names:
            conn.rollback()
            return {
                "schema": schema,
                "tables_scanned": 0,
                "columns_scanned": 0,
                "foreign_keys_found": 0,
                "terms": [],
                "mappings": [],
                "relations": [],
                "constraints": [],
                "evidence": [],
                "summary_tables": [],
            }

        cur.execute(
            """
            SELECT
              c.relname,
              a.attname,
              pg_catalog.format_type(a.atttypid, a.atttypmod),
              col_description(c.oid, a.attnum),
              EXISTS (
                SELECT 1 FROM pg_constraint pk
                WHERE pk.conrelid = c.oid AND pk.contype = 'p' AND a.attnum = ANY(pk.conkey)
              )
            FROM pg_attribute a
            JOIN pg_class c ON c.oid = a.attrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s
              AND c.relname = ANY(%s)
              AND a.attnum > 0
              AND NOT a.attisdropped
            ORDER BY c.relname, a.attnum
            """,
            (schema, table_names),
        )
        cols_rows = cur.fetchall()

        cur.execute(
            """
            SELECT con.conname, src_tbl.relname, src_col.attname, dst_tbl.relname, dst_col.attname
            FROM pg_constraint con
            JOIN pg_class src_tbl ON src_tbl.oid = con.conrelid
            JOIN pg_namespace src_ns ON src_ns.oid = src_tbl.relnamespace
            JOIN pg_class dst_tbl ON dst_tbl.oid = con.confrelid
            JOIN pg_namespace dst_ns ON dst_ns.oid = dst_tbl.relnamespace
            JOIN LATERAL unnest(con.conkey, con.confkey) AS cols(src_attnum, dst_attnum) ON TRUE
            JOIN pg_attribute src_col ON src_col.attrelid = src_tbl.oid AND src_col.attnum = cols.src_attnum
            JOIN pg_attribute dst_col ON dst_col.attrelid = dst_tbl.oid AND dst_col.attnum = cols.dst_attnum
            WHERE con.contype = 'f'
              AND src_ns.nspname = %s
              AND dst_ns.nspname = %s
              AND src_tbl.relname = ANY(%s)
            ORDER BY src_tbl.relname, con.conname
            """,
            (schema, schema, table_names),
        )
        fk_rows = cur.fetchall()
        conn.rollback()

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        cols_by_table: dict[str, list[tuple[Any, ...]]] = {}
        for row in cols_rows:
            cols_by_table.setdefault(row[0], []).append(row)

        summary_tables: list[dict[str, Any]] = []
        ir_tables: list[dict[str, Any]] = []
        for tbl in table_names:
            cols = cols_by_table.get(tbl, [])
            tbl_comment = comment_map.get(tbl, "")
            pii_cols = [c[1] for c in cols if any(h in c[1].lower() for h in _PII_NAMES)]
            summary_tables.append(
                {
                    "schema": schema,
                    "table": tbl,
                    "comment": tbl_comment,
                    "column_count": len(cols),
                    "pii_columns": pii_cols,
                }
            )
            ir_tables.append(
                {
                    "schema": schema,
                    "name": tbl,
                    "comment": tbl_comment,
                    "system_source": "postgresql",
                    "columns": [
                        {
                            "name": c[1],
                            "type": c[2],
                            "comment": c[3] or "",
                            "is_pk": bool(c[4]),
                        }
                        for c in cols
                    ],
                }
            )

        built = build_ontology_from_schema(
            {
                "schema": schema,
                "tables": ir_tables,
                "foreign_keys": [
                    {
                        "source_table": src_tbl,
                        "source_column": src_col,
                        "target_table": dst_tbl,
                        "target_column": dst_col,
                        "constraint_name": con_name,
                    }
                    for con_name, src_tbl, src_col, dst_tbl, dst_col in fk_rows
                ],
            },
            source_name="postgresql",
        )
        _ = (now_iso, _slug, _METRIC_TYPES, _METRIC_NAMES)

        return {
            "schema": schema,
            "tables_scanned": len(table_names),
            "columns_scanned": len(cols_rows),
            "foreign_keys_found": len(fk_rows),
            "terms": built["terms"],
            "mappings": built["mappings"],
            "relations": built["relations"],
            "constraints": built["constraints"],
            "evidence": built["evidence"],
            "disambiguation_candidates": built.get("disambiguation_candidates", []),
            "summary_tables": summary_tables,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
