import net from 'net';
import pg from 'pg';
import { buildOntologyFromSchema } from './constructionEngine.ts';

const { Client } = pg;

const SAFE_SCHEMA_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SAFE_ID_RE = /^[a-z0-9_]+$/;
const METRIC_TYPE_HINTS = [
  'int',
  'numeric',
  'decimal',
  'real',
  'double',
  'float',
  'money',
];
const METRIC_NAME_HINTS = [
  'amount',
  'amt',
  'price',
  'cost',
  'fee',
  'gmv',
  'revenue',
  'salary',
  'pay',
  'margin',
  'rate',
  'ratio',
  'count',
  'cnt',
  'qty',
  'quantity',
  'total',
  'balance',
  'score',
];
const PII_NAME_HINTS = [
  'phone',
  'mobile',
  'tel',
  'id_card',
  'idcard',
  'ssn',
  'email',
  'mail',
  'salary',
  'payroll',
  'wage',
  'bank',
  'card_no',
  'password',
  'passwd',
  'secret',
  'token',
];

export interface PgIntrospectInput {
  useEnv?: boolean;
  host?: string;
  port?: number;
  database?: string;
  user?: string;
  password?: string;
  ssl?: boolean;
  schema?: string;
  tableFilter?: string;
  selectedTables?: string[];
  maxTables?: number;
}

export interface IntrospectedOntologyBundle {
  schema: string;
  tables_scanned: number;
  columns_scanned: number;
  foreign_keys_found: number;
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  evidence: Record<string, unknown>[];
  disambiguation_candidates?: Record<string, unknown>[];
  summary_tables: {
    schema: string;
    table: string;
    comment: string;
    column_count: number;
    pii_columns: string[];
  }[];
}

function slug(value: string): string {
  const s = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (s && SAFE_ID_RE.test(s)) return s;
  return 'item';
}

function isBlockedMetadataHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.metadata.internal')
  ) {
    return true;
  }
  if (net.isIPv4(host)) {
    // Block link-local cloud metadata range 169.254.0.0/16 and unspecified 0.0.0.0
    if (host.startsWith('169.254.') || host === '0.0.0.0') return true;
  }
  if (net.isIPv6(host)) {
    if (host.startsWith('fe80:') || host.startsWith('fd00:ec2:') || host === '::') {
      return true;
    }
  }
  return false;
}

function validateHostAndPort(host: string, port: number): { host: string; port: number } {
  const cleanHost = host.trim();
  if (!cleanHost || cleanHost.length > 253) {
    throw new Error('请填写有效的 PostgreSQL 主机地址。');
  }
  if (/[\s/\\:@?#]/.test(cleanHost) || cleanHost.includes('://')) {
    throw new Error('主机地址只能填写域名或 IP，不能包含协议、路径或特殊字符。');
  }
  if (isBlockedMetadataHost(cleanHost)) {
    throw new Error('出于安全限制，不允许连接云元数据或链路本地地址。');
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('端口必须是 1 到 65535 之间的整数。');
  }
  return { host: cleanHost, port };
}

function validateSchema(schema?: string): string {
  const s = (schema || 'public').trim();
  if (!SAFE_SCHEMA_RE.test(s)) {
    throw new Error(`非法的 schema 名称: ${s}`);
  }
  return s;
}

function isPiiColumn(colName: string): boolean {
  const low = colName.toLowerCase();
  return PII_NAME_HINTS.some((h) => low.includes(h));
}

function isMetricColumn(colName: string, dataType: string): boolean {
  const nLow = colName.toLowerCase();
  const tLow = dataType.toLowerCase();
  if (nLow === 'id' || nLow.endsWith('_id')) return false;
  const looksNumeric = METRIC_TYPE_HINTS.some((h) => tLow.includes(h));
  const looksMetricName = METRIC_NAME_HINTS.some((h) => nLow.includes(h));
  return looksNumeric && looksMetricName;
}

function buildClientConfig(input: PgIntrospectInput): pg.ClientConfig {
  const envUrl = (process.env.PG_ONTOLOGY_URL || '').trim();
  if (input.useEnv || (!input.host && envUrl)) {
    if (!envUrl) {
      throw new Error('服务端未配置 PG_ONTOLOGY_URL 环境变量，请在表单中填写连接信息。');
    }
    return {
      connectionString: envUrl,
      connectionTimeoutMillis: 6000,
      query_timeout: 8000,
      application_name: 'evoontology_introspector',
    };
  }

  const { host, port } = validateHostAndPort(String(input.host || ''), Number(input.port || 5432));
  const database = String(input.database || '').trim();
  const user = String(input.user || '').trim();
  const password = String(input.password || '');

  if (!database || !user) {
    throw new Error('请填写数据库名与用户名。');
  }

  return {
    host,
    port,
    database,
    user,
    password,
    ssl: input.ssl ? true : false,
    connectionTimeoutMillis: 6000,
    query_timeout: 8000,
    application_name: 'evoontology_introspector',
  };
}

export function isPgEnvConfigured(): boolean {
  return Boolean((process.env.PG_ONTOLOGY_URL || '').trim());
}

export async function introspectPostgresSchema(
  input: PgIntrospectInput
): Promise<IntrospectedOntologyBundle> {
  const schema = validateSchema(input.schema);
  const rawFilter = String(input.tableFilter || '').trim();
  const tableLike = rawFilter ? `%${rawFilter}%` : null;
  const selectedTables = Array.isArray(input.selectedTables)
    ? Array.from(
        new Set(
          input.selectedTables
            .map((t) => {
              const trimmed = String(t || '').trim();
              if (!trimmed) return '';
              const dotIdx = trimmed.indexOf('.');
              if (dotIdx > 0 && trimmed.slice(0, dotIdx) === schema) {
                return trimmed.slice(dotIdx + 1).trim();
              }
              return trimmed;
            })
            .filter((t) => t.length > 0 && t.length <= 128)
        )
      ).slice(0, 80)
    : [];
  const hasSelectedTables = selectedTables.length > 0;
  const maxTables = Math.max(
    1,
    Math.min(Math.max(Number(input.maxTables || 30), selectedTables.length), 80)
  );

  const client = new Client(buildClientConfig(input));
  await client.connect();

  try {
    // Strictly enforce read-only transaction with bounded statement execution time
    await client.query('BEGIN READ ONLY');
    await client.query('SET LOCAL statement_timeout = 8000');

    const tablesRes = await client.query<{
      table_name: string;
      table_comment: string | null;
    }>(
      `
      SELECT
        c.relname AS table_name,
        obj_description(c.oid, 'pg_class') AS table_comment
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = $1
        AND c.relkind IN ('r', 'v', 'm', 'p')
        AND ($2::text IS NULL OR c.relname ILIKE $2)
        AND ($4::text[] IS NULL OR c.relname = ANY($4::text[]))
      ORDER BY c.relname
      LIMIT $3
      `,
      [schema, hasSelectedTables ? null : tableLike, maxTables, hasSelectedTables ? selectedTables : null]
    );

    const tableNames = tablesRes.rows.map((r) => r.table_name);
    if (tableNames.length === 0) {
      await client.query('ROLLBACK');
      return {
        schema,
        tables_scanned: 0,
        columns_scanned: 0,
        foreign_keys_found: 0,
        terms: [],
        mappings: [],
        relations: [],
        constraints: [],
        evidence: [],
        summary_tables: [],
      };
    }

    const colsRes = await client.query<{
      table_name: string;
      column_name: string;
      data_type: string;
      is_nullable: string;
      column_comment: string | null;
      is_primary_key: boolean;
    }>(
      `
      SELECT
        c.relname AS table_name,
        a.attname AS column_name,
        pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
        CASE WHEN a.attnotnull THEN 'NO' ELSE 'YES' END AS is_nullable,
        col_description(c.oid, a.attnum) AS column_comment,
        EXISTS (
          SELECT 1
          FROM pg_constraint pk
          WHERE pk.conrelid = c.oid
            AND pk.contype = 'p'
            AND a.attnum = ANY(pk.conkey)
        ) AS is_primary_key
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = $1
        AND c.relname = ANY($2::text[])
        AND a.attnum > 0
        AND NOT a.attisdropped
      ORDER BY c.relname, a.attnum
      `,
      [schema, tableNames]
    );

    const fkRes = await client.query<{
      constraint_name: string;
      source_table: string;
      source_column: string;
      target_table: string;
      target_column: string;
    }>(
      `
      SELECT
        con.conname AS constraint_name,
        src_tbl.relname AS source_table,
        src_col.attname AS source_column,
        dst_tbl.relname AS target_table,
        dst_col.attname AS target_column
      FROM pg_constraint con
      JOIN pg_class src_tbl ON src_tbl.oid = con.conrelid
      JOIN pg_namespace src_ns ON src_ns.oid = src_tbl.relnamespace
      JOIN pg_class dst_tbl ON dst_tbl.oid = con.confrelid
      JOIN pg_namespace dst_ns ON dst_ns.oid = dst_tbl.relnamespace
      JOIN LATERAL unnest(con.conkey, con.confkey) AS cols(src_attnum, dst_attnum) ON TRUE
      JOIN pg_attribute src_col ON src_col.attrelid = src_tbl.oid AND src_col.attnum = cols.src_attnum
      JOIN pg_attribute dst_col ON dst_col.attrelid = dst_tbl.oid AND dst_col.attnum = cols.dst_attnum
      WHERE con.contype = 'f'
        AND src_ns.nspname = $1
        AND dst_ns.nspname = $1
        AND src_tbl.relname = ANY($2::text[])
      ORDER BY src_tbl.relname, con.conname
      `,
      [schema, tableNames]
    );

    await client.query('ROLLBACK');

    const colsByTable = new Map<string, typeof colsRes.rows>();
    for (const row of colsRes.rows) {
      const list = colsByTable.get(row.table_name) || [];
      list.push(row);
      colsByTable.set(row.table_name, list);
    }

    const tableCommentMap = new Map(
      tablesRes.rows.map((r) => [r.table_name, r.table_comment || ''])
    );

    const summaryTables: IntrospectedOntologyBundle['summary_tables'] = [];
    const irTables = tableNames.map((table) => {
      const cols = colsByTable.get(table) || [];
      const tableComment = tableCommentMap.get(table) || '';
      const piiCols = cols.filter((c) => isPiiColumn(c.column_name)).map((c) => c.column_name);
      summaryTables.push({
        schema,
        table,
        comment: tableComment,
        column_count: cols.length,
        pii_columns: piiCols,
      });
      return {
        schema,
        name: table,
        comment: tableComment,
        system_source: 'postgresql',
        columns: cols.map((c) => ({
          name: c.column_name,
          type: c.data_type,
          comment: c.column_comment?.trim() || '',
          is_pk: Boolean(c.is_primary_key),
          nullable: c.is_nullable !== 'NO',
        })),
      };
    });

    const built = buildOntologyFromSchema(
      {
        schema,
        tables: irTables,
        foreign_keys: fkRes.rows.map((fk) => ({
          source_table: fk.source_table,
          source_column: fk.source_column,
          target_table: fk.target_table,
          target_column: fk.target_column,
          constraint_name: fk.constraint_name,
        })),
      },
      { sourceName: 'postgresql' }
    );

    // Keep unused helper references cleanly guarded
    void slug;
    void isMetricColumn;

    return {
      schema,
      tables_scanned: tableNames.length,
      columns_scanned: colsRes.rows.length,
      foreign_keys_found: fkRes.rows.length,
      terms: built.terms,
      mappings: built.mappings,
      relations: built.relations,
      constraints: built.constraints,
      evidence: built.evidence,
      disambiguation_candidates: built.disambiguation_candidates as unknown as Record<string, unknown>[],
      summary_tables: summaryTables,
    };
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback errors on broken connections
    }
    throw err;
  } finally {
    await client.end().catch(() => {});
  }
}
