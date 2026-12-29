# SPDX-License-Identifier: Apache-2.0
"""Read-only PostgreSQL schema introspector for EvoOntology (optional psycopg/psycopg2)."""

from __future__ import annotations

import ipaddress
import os
import re
import time
from typing import Any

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

        def _term_id(tbl: str, col: str) -> str:
            return f"term_pg_{_slug(schema)}_{_slug(tbl)}_{_slug(col)}"

        def _obj_id(tbl: str) -> str:
            return f"obj_pg_{_slug(schema)}_{_slug(tbl)}"

        terms: list[dict[str, Any]] = []
        mappings: list[dict[str, Any]] = []
        relations: list[dict[str, Any]] = []
        constraints: list[dict[str, Any]] = []
        evidence: list[dict[str, Any]] = []
        summary_tables: list[dict[str, Any]] = []

        for tbl in table_names:
            cols = cols_by_table.get(tbl, [])
            tbl_comment = comment_map.get(tbl, "")
            ev_id = f"ev_pg_{_slug(schema)}_{_slug(tbl)}"
            pii_cols: list[str] = []
            pk_cols = [c[1] for c in cols if c[4]]

            evidence.append(
                {
                    "id": ev_id,
                    "source": "postgres_catalog",
                    "query": f"SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = '{schema}' AND table_name = '{tbl}'",
                    "result": f"{len(cols)} columns discovered",
                    "validation_method": "information_schema_scan",
                    "timestamp": now_iso,
                }
            )
            obj_tid = _obj_id(tbl)
            terms.append(
                {
                    "id": obj_tid,
                    "name": tbl_comment or tbl,
                    "type": "entity",
                    "object_kind": "entity",
                    "definition": tbl_comment or f"PostgreSQL 业务实体 {schema}.{tbl}",
                    "scope": schema,
                    "aliases": [tbl, f"{schema}.{tbl}"],
                    "source_tables": [f"{schema}.{tbl}"],
                    "canonical_table": f"{schema}.{tbl}",
                    "identity": {"primary_keys": pk_cols, "business_keys": [], "surrogate_keys": [c for c in pk_cols if c.lower() == "id"]},
                    "boundary": {"role": "aggregate_root", "physical_tables": [f"{schema}.{tbl}"], "system_source": "postgresql"},
                    "evidence_refs": [ev_id],
                    "lifecycle": {"state": "active"},
                }
            )
            for _, col_name, data_type, col_comment, is_pk in cols:
                t_id = _term_id(tbl, col_name)
                m_id = f"map_pg_{_slug(schema)}_{_slug(tbl)}_{_slug(col_name)}"
                pii = any(h in col_name.lower() for h in _PII_NAMES)
                metric = (
                    col_name.lower() != "id"
                    and not col_name.lower().endswith("_id")
                    and any(h in str(data_type).lower() for h in _METRIC_TYPES)
                    and any(h in col_name.lower() for h in _METRIC_NAMES)
                )
                if pii:
                    pii_cols.append(col_name)

                terms.append(
                    {
                        "id": t_id,
                        "name": (col_comment or "").strip() or f"{tbl}.{col_name}",
                        "type": "metric" if metric else ("entity_key" if is_pk else "attribute"),
                        "definition": (col_comment or "").strip()
                        or tbl_comment
                        or f"PostgreSQL {schema}.{tbl}.{col_name} ({data_type})",
                        "scope": f"{schema}_pii" if pii else schema,
                        "aliases": [col_name, f"{tbl}.{col_name}"],
                        "evidence_refs": [ev_id],
                        "lifecycle": {"state": "active"},
                    }
                )
                mappings.append(
                    {
                        "id": m_id,
                        "term_id": t_id,
                        "database_source": "postgresql",
                        "table": f"{schema}.{tbl}",
                        "column": col_name,
                        **({"aggregation_semantics": f"SUM({col_name})"} if metric else {}),
                        **({"grain": ", ".join(pk_cols)} if pk_cols else {}),
                        "validation": {"confidence": "high", "evidence": [ev_id]},
                        "lifecycle": {"state": "active"},
                    }
                )
                relations.append(
                    {
                        "id": f"rel_pg_has_{_slug(schema)}_{_slug(tbl)}_{_slug(col_name)}",
                        "source": obj_tid,
                        "relation_type": "has_property",
                        "target": t_id,
                        "description": f"{schema}.{tbl} 包含属性 {col_name}",
                        "evidence_refs": [ev_id],
                        "lifecycle": {"state": "active"},
                    }
                )
                if pii:
                    constraints.append(
                        {
                            "id": f"cst_pg_pii_{_slug(schema)}_{_slug(tbl)}_{_slug(col_name)}",
                            "target": t_id,
                            "constraint_type": "privacy",
                            "trigger_keywords": [col_name, tbl],
                            "severity": "warn",
                            "scope": "output_masking",
                            "description": f"检测到潜在敏感字段 {schema}.{tbl}.{col_name}，建议在数据权限策略中配置脱敏或限制可见性。",
                            "evidence_refs": [ev_id],
                            "lifecycle": {"state": "active"},
                        }
                    )

            summary_tables.append(
                {
                    "schema": schema,
                    "table": tbl,
                    "comment": tbl_comment,
                    "column_count": len(cols),
                    "pii_columns": pii_cols,
                }
            )

        pk_by_table = {
            tbl: {c[1].lower() for c in cols_by_table.get(tbl, []) if c[4]}
            for tbl in table_names
        }
        for con_name, src_tbl, src_col, dst_tbl, dst_col in fk_rows:
            src_oid = _obj_id(src_tbl)
            dst_oid = _obj_id(dst_tbl)
            src_pks = pk_by_table.get(src_tbl, set())
            cardinality = "1:1" if (len(src_pks) == 1 and src_col.lower() in src_pks) else "N:1"
            relations.append(
                {
                    "id": f"rel_pg_{_slug(con_name)}_{_slug(src_col)}",
                    "source": src_oid,
                    "relation_type": "belongs_to",
                    "target": dst_oid,
                    "domain": "entity",
                    "range": "entity",
                    "cardinality": cardinality,
                    "join_keys": [
                        {
                            "source_table": f"{schema}.{src_tbl}",
                            "source_column": src_col,
                            "target_table": f"{schema}.{dst_tbl}",
                            "target_column": dst_col,
                        }
                    ],
                    "connection_condition": f"{schema}.{src_tbl}.{src_col} = {schema}.{dst_tbl}.{dst_col}",
                    "description": f"由 PostgreSQL 外键约束 {con_name} 自动提升为业务对象关系（映射键: {src_tbl}.{src_col} -> {dst_tbl}.{dst_col}）。",
                    "source_kind": "schema_fk",
                    "evidence_refs": [f"ev_pg_{_slug(schema)}_{_slug(src_tbl)}"],
                    "lifecycle": {"state": "active"},
                }
            )

        return {
            "schema": schema,
            "tables_scanned": len(table_names),
            "columns_scanned": len(cols_rows),
            "foreign_keys_found": len(fk_rows),
            "terms": terms,
            "mappings": mappings,
            "relations": relations,
            "constraints": constraints,
            "evidence": evidence,
            "summary_tables": summary_tables,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
