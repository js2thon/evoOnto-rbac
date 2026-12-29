import net from 'net';
import pg from 'pg';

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

    const nowIso = new Date().toISOString();
    const terms: Record<string, unknown>[] = [];
    const mappings: Record<string, unknown>[] = [];
    const relations: Record<string, unknown>[] = [];
    const constraints: Record<string, unknown>[] = [];
    const evidence: Record<string, unknown>[] = [];
    const summaryTables: IntrospectedOntologyBundle['summary_tables'] = [];

    const colsByTable = new Map<string, typeof colsRes.rows>();
    for (const row of colsRes.rows) {
      const list = colsByTable.get(row.table_name) || [];
      list.push(row);
      colsByTable.set(row.table_name, list);
    }

    const colTermId = (table: string, col: string) =>
      `term_pg_${slug(schema)}_${slug(table)}_${slug(col)}`;
    const objTermId = (table: string) => `obj_pg_${slug(schema)}_${slug(table)}`;

    const tableCommentMap = new Map(
      tablesRes.rows.map((r) => [r.table_name, r.table_comment || ''])
    );

    for (const table of tableNames) {
      const cols = colsByTable.get(table) || [];
      const tableComment = tableCommentMap.get(table) || '';
      const evId = `ev_pg_${slug(schema)}_${slug(table)}`;
      const piiCols: string[] = [];
      const pkCols = cols.filter((c) => c.is_primary_key).map((c) => c.column_name);

      evidence.push({
        id: evId,
        source: 'postgres_catalog',
        query: `SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = '${schema}' AND table_name = '${table}'`,
        result: `${cols.length} columns discovered${tableComment ? ` · ${tableComment}` : ''}`,
        validation_method: 'information_schema_scan',
        timestamp: nowIso,
      });

      const objTid = objTermId(table);
      terms.push({
        id: objTid,
        name: tableComment || table,
        type: 'entity',
        object_kind: 'entity',
        definition: tableComment || `PostgreSQL 业务实体 ${schema}.${table}`,
        scope: schema,
        aliases: [table, `${schema}.${table}`],
        source_tables: [`${schema}.${table}`],
        canonical_table: `${schema}.${table}`,
        identity: {
          primary_keys: pkCols,
          business_keys: [],
          surrogate_keys: pkCols.filter((c) => c.toLowerCase() === 'id'),
        },
        boundary: {
          role: 'aggregate_root',
          physical_tables: [`${schema}.${table}`],
          system_source: 'postgresql',
        },
        evidence_refs: [evId],
        lifecycle: { state: 'active' },
      });

      for (const col of cols) {
        const tId = colTermId(table, col.column_name);
        const mId = `map_pg_${slug(schema)}_${slug(table)}_${slug(col.column_name)}`;
        const pii = isPiiColumn(col.column_name);
        const metric = isMetricColumn(col.column_name, col.data_type);
        if (pii) piiCols.push(col.column_name);

        terms.push({
          id: tId,
          name: col.column_comment?.trim() || `${table}.${col.column_name}`,
          type: metric ? 'metric' : col.is_primary_key ? 'entity_key' : 'attribute',
          definition:
            col.column_comment?.trim() ||
            tableComment ||
            `PostgreSQL 表 ${schema}.${table} 的字段 ${col.column_name}（${col.data_type}）。`,
          scope: pii ? `${schema}_pii` : schema,
          aliases: [col.column_name, `${table}.${col.column_name}`],
          evidence_refs: [evId],
          lifecycle: { state: 'active' },
        });

        mappings.push({
          id: mId,
          term_id: tId,
          database_source: 'postgresql',
          table: `${schema}.${table}`,
          column: col.column_name,
          aggregation_semantics: metric ? `SUM(${col.column_name})` : undefined,
          grain: pkCols.length > 0 ? pkCols.join(', ') : undefined,
          validation: { confidence: 'high', evidence: [evId] },
          lifecycle: { state: 'active' },
        });

        relations.push({
          id: `rel_pg_has_${slug(schema)}_${slug(table)}_${slug(col.column_name)}`,
          source: objTid,
          relation_type: 'has_property',
          target: tId,
          description: `${schema}.${table} 包含属性 ${col.column_name}`,
          evidence_refs: [evId],
          lifecycle: { state: 'active' },
        });

        if (pii) {
          constraints.push({
            id: `cst_pg_pii_${slug(schema)}_${slug(table)}_${slug(col.column_name)}`,
            target: tId,
            constraint_type: 'privacy',
            trigger_keywords: [col.column_name, table],
            severity: 'warn',
            scope: 'output_masking',
            description: `检测到潜在敏感字段 ${schema}.${table}.${col.column_name}，建议在数据权限策略中配置脱敏或限制可见性。`,
            evidence_refs: [evId],
            lifecycle: { state: 'active' },
          });
        }
      }

      summaryTables.push({
        schema,
        table,
        comment: tableComment,
        column_count: cols.length,
        pii_columns: piiCols,
      });
    }

    const pkByTable = new Map<string, Set<string>>();
    for (const tbl of tableNames) {
      pkByTable.set(
        tbl,
        new Set((colsByTable.get(tbl) || []).filter((c) => c.is_primary_key).map((c) => c.column_name.toLowerCase()))
      );
    }
    for (const fk of fkRes.rows) {
      const srcId = objTermId(fk.source_table);
      const dstId = objTermId(fk.target_table);
      const srcPks = pkByTable.get(fk.source_table) || new Set<string>();
      const cardinality = srcPks.size === 1 && srcPks.has(fk.source_column.toLowerCase()) ? '1:1' : 'N:1';
      relations.push({
        id: `rel_pg_${slug(fk.constraint_name)}_${slug(fk.source_column)}`,
        source: srcId,
        relation_type: 'belongs_to',
        target: dstId,
        domain: 'entity',
        range: 'entity',
        cardinality,
        join_keys: [
          {
            source_table: `${schema}.${fk.source_table}`,
            source_column: fk.source_column,
            target_table: `${schema}.${fk.target_table}`,
            target_column: fk.target_column,
          },
        ],
        connection_condition: `${schema}.${fk.source_table}.${fk.source_column} = ${schema}.${fk.target_table}.${fk.target_column}`,
        description: `由 PostgreSQL 外键约束 ${fk.constraint_name} 自动提升为业务对象关系（映射键: ${fk.source_table}.${fk.source_column} -> ${fk.target_table}.${fk.target_column}）。`,
        source_kind: 'schema_fk',
        evidence_refs: [`ev_pg_${slug(schema)}_${slug(fk.source_table)}`],
        lifecycle: { state: 'active' },
      });
    }

    return {
      schema,
      tables_scanned: tableNames.length,
      columns_scanned: colsRes.rows.length,
      foreign_keys_found: fkRes.rows.length,
      terms,
      mappings,
      relations,
      constraints,
      evidence,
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
