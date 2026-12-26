import pg from 'pg';
import type { TablePolicy } from '../src/types/governance.ts';
import type { ServerUserRecord } from './store.ts';

const { Client } = pg;

const FORBIDDEN_SQL_RE =
  /\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|analyze|call|do|execute|prepare|deallocate|listen|notify|set|reset|pg_sleep|pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export)\b/i;

const TABLE_REF_RE = /\b(?:from|join)\s+(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?/gi;

export interface GuardedPgQueryResult {
  executed_sql: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  masked_columns: string[];
  referenced_tables: string[];
  truncated: boolean;
}

function stripCommentsAndStrings(sql: string): string {
  return sql
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/'(?:''|[^'])*'/g, "''");
}

function lookupPolicyForTable(user: ServerUserRecord, fullTable: string): TablePolicy | null {
  const low = fullTable.trim().toLowerCase();
  const short = low.includes('.') ? low.split('.').pop() || low : low;
  for (const [key, policy] of Object.entries(user.policies || {})) {
    const k = key.trim().toLowerCase();
    if (k === low || k === short) return policy;
  }
  return null;
}

function maskCellValue(colName: string, val: unknown): unknown {
  if (val === null || val === undefined) return val;
  const s = String(val);
  const low = colName.toLowerCase();
  if (low.includes('phone') || low.includes('mobile') || low.includes('tel')) {
    return s.length >= 7 ? `${s.slice(0, 3)}****${s.slice(-4)}` : '***';
  }
  if (low.includes('email') || low.includes('mail')) {
    const at = s.indexOf('@');
    return at > 1 ? `${s.slice(0, 2)}***${s.slice(at)}` : '***';
  }
  if (low.includes('id_card') || low.includes('idcard') || low.includes('ssn')) {
    return s.length >= 8 ? `${s.slice(0, 4)}********${s.slice(-4)}` : '***';
  }
  if (low.includes('salary') || low.includes('payroll') || low.includes('wage')) {
    return '***';
  }
  return s.length > 4 ? `${s.slice(0, 2)}***` : '***';
}

export async function executeGuardedPostgresQuery(
  rawSql: string,
  user: ServerUserRecord,
  options: { blockSelectStar: boolean; maxRows?: number }
): Promise<GuardedPgQueryResult> {
  const connUrl = (process.env.PG_ONTOLOGY_URL || '').trim();
  if (!connUrl) {
    const err = new Error('未配置 PG_ONTOLOGY_URL，无法执行 PostgreSQL 实时查询。') as Error & {
      status?: number;
    };
    err.status = 503;
    throw err;
  }

  let sql = String(rawSql || '').trim().replace(/;+\s*$/, '');
  if (!sql) {
    const err = new Error('SQL 语句不能为空。') as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const scrubbed = stripCommentsAndStrings(sql);
  if (scrubbed.includes(';')) {
    const err = new Error('安全拦截：仅允许执行单条只读 SQL 语句。') as Error & { status?: number };
    err.status = 403;
    throw err;
  }
  if (!/^\s*(select|with)\b/i.test(scrubbed)) {
    const err = new Error('安全拦截：仅允许 SELECT / WITH 只读查询。') as Error & { status?: number };
    err.status = 403;
    throw err;
  }
  if (FORBIDDEN_SQL_RE.test(scrubbed)) {
    const err = new Error('安全拦截：检测到禁止的写操作或危险函数关键字。') as Error & {
      status?: number;
    };
    err.status = 403;
    throw err;
  }
  if (options.blockSelectStar && /\bselect\s+(?:distinct\s+)?(?:[a-zA-Z_][\w]*\.)?\*/i.test(scrubbed)) {
    const err = new Error('安全拦截：已开启禁止 SELECT * 策略，请显式指定授权字段。') as Error & {
      status?: number;
    };
    err.status = 403;
    throw err;
  }

  const cteNames = new Set<string>();
  const cteRe = /\b(?:with|,)\s+"?([a-zA-Z_][a-zA-Z0-9_]*)"?\s+as\s*\(/gi;
  let cteMatch: RegExpExecArray | null;
  while ((cteMatch = cteRe.exec(scrubbed)) !== null) {
    cteNames.add(cteMatch[1].toLowerCase());
  }

  const referencedTables = new Set<string>();
  let match: RegExpExecArray | null;
  TABLE_REF_RE.lastIndex = 0;
  while ((match = TABLE_REF_RE.exec(scrubbed)) !== null) {
    const full = match[1] ? `${match[1]}.${match[2]}` : match[2];
    const low = full.toLowerCase();
    if (!match[1] && cteNames.has(low)) continue;
    referencedTables.add(low);
  }
  const tables = Array.from(referencedTables);

  if (tables.length === 0) {
    const err = new Error('无法从 SQL 中识别目标数据表。') as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const maskedCols = new Set<string>();
  if (user.role !== 'admin') {
    for (const tbl of tables) {
      const policy = lookupPolicyForTable(user, tbl);
      if (!policy || !policy.visible) {
        const err = new Error(`权限拒绝 (403)：当前用户无权访问表 ${tbl}。`) as Error & {
          status?: number;
        };
        err.status = 403;
        throw err;
      }
      for (const [col, access] of Object.entries(policy.columns || {})) {
        const colRe = new RegExp(`\\b${col.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
        if (access === 'deny' && colRe.test(scrubbed)) {
          const err = new Error(`权限拒绝 (403)：当前用户无权查询字段 ${tbl}.${col}。`) as Error & {
            status?: number;
          };
          err.status = 403;
          throw err;
        }
        if (access === 'mask') {
          maskedCols.add(col.toLowerCase());
        }
      }
    }
  }

  const maxRows = Math.max(1, Math.min(Number(options.maxRows || 100), 200));
  const boundedSql = `SELECT * FROM (${sql}) AS _evo_ro_q LIMIT ${maxRows + 1}`;

  const client = new Client({
    connectionString: connUrl,
    connectionTimeoutMillis: 6000,
    query_timeout: 8000,
    application_name: 'evoontology_query_runner',
  });
  await client.connect();
  try {
    await client.query('BEGIN READ ONLY');
    await client.query('SET LOCAL statement_timeout = 8000');
    const result = await client.query(boundedSql);
    await client.query('ROLLBACK');

    const columns = result.fields.map((f) => f.name);
    const truncated = result.rows.length > maxRows;
    const rawRows = truncated ? result.rows.slice(0, maxRows) : result.rows;
    const appliedMasks = new Set<string>();

    const rows = rawRows.map((row) => {
      const copy: Record<string, unknown> = {};
      for (const col of columns) {
        const low = col.toLowerCase();
        if (user.role !== 'admin' && maskedCols.has(low)) {
          copy[col] = maskCellValue(col, row[col]);
          appliedMasks.add(col);
        } else {
          copy[col] = row[col];
        }
      }
      return copy;
    });

    return {
      executed_sql: sql,
      columns,
      rows,
      row_count: rows.length,
      masked_columns: Array.from(appliedMasks),
      referenced_tables: tables,
      truncated,
    };
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore
    }
    throw err;
  } finally {
    await client.end().catch(() => {});
  }
}
