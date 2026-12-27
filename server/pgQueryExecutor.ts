import pg from 'pg';
import type { DomainConfig, TablePolicy } from '../src/types/governance.ts';
import { loadState, type ServerUserRecord } from './store.ts';
import { isValidSqlIdentifier, lookupTablePolicy } from './policyMatch.ts';
import { isDomainDenied, resolveTableDomain } from './semanticPolicy.ts';

const { Client } = pg;

const FORBIDDEN_SQL_RE =
  /\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|analyze|call|do|execute|prepare|deallocate|listen|notify|set|reset|pg_sleep|pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export)\b/i;

const SQL_KEYWORDS = new Set([
  'where', 'join', 'inner', 'left', 'right', 'full', 'outer', 'cross', 'natural',
  'on', 'using', 'group', 'order', 'having', 'limit', 'offset', 'union', 'intersect',
  'except', 'fetch', 'for', 'window', 'as', 'select', 'from', 'set', 'values',
]);

export interface GuardedPgQueryResult {
  executed_sql: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  masked_columns: string[];
  applied_row_filters: string[];
  referenced_tables: string[];
  truncated: boolean;
}

export interface PgGuardPlan {
  rewrittenSql: string;
  params: unknown[];
  displaySql: string;
  referencedTables: string[];
  maskedColumns: Set<string>;
  maskedByTable: Map<string, Set<string>>;
  appliedRowFilters: string[];
}

interface TableOccurrence {
  fullRaw: string;
  schema: string | null;
  table: string;
  lowFull: string;
  alias: string | null;
  matchStart: number;
  matchEnd: number;
  tableStart: number;
  tableEnd: number;
}

function createGuardError(message: string, status: number): Error & { status?: number } {
  const err = new Error(message) as Error & { status?: number };
  err.status = status;
  return err;
}

function quoteIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

/**
 * Replaces SQL comments and single-quoted string literals with spaces of the exact same length
 * so regex match offsets in `scrubbed` align 1-to-1 with character offsets in `sql`.
 */
function maskCommentsAndStringsPreserveOffsets(sql: string): string {
  const chars = sql.split('');
  let i = 0;
  const n = sql.length;

  while (i < n) {
    // Line comment --
    if (sql[i] === '-' && sql[i + 1] === '-') {
      while (i < n && sql[i] !== '\n') {
        chars[i] = ' ';
        i += 1;
      }
      continue;
    }
    // Block comment /* ... */
    if (sql[i] === '/' && sql[i + 1] === '*') {
      chars[i] = ' ';
      chars[i + 1] = ' ';
      i += 2;
      while (i < n && !(sql[i] === '*' && sql[i + 1] === '/')) {
        if (chars[i] !== '\n') chars[i] = ' ';
        i += 1;
      }
      if (i < n) {
        chars[i] = ' ';
        if (i + 1 < n) chars[i + 1] = ' ';
        i += 2;
      }
      continue;
    }
    // Single-quoted literal '...'
    if (sql[i] === "'") {
      chars[i] = ' ';
      i += 1;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          chars[i] = ' ';
          chars[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          chars[i] = ' ';
          i += 1;
          break;
        }
        if (chars[i] !== '\n') chars[i] = ' ';
        i += 1;
      }
      continue;
    }
    i += 1;
  }

  return chars.join('');
}

function parseTableOccurrences(scrubbed: string, cteNames: Set<string>): TableOccurrence[] {
  const re =
    /\b(?:from|join)\s+(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?)\.)?(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?)(?:\s+(?:as\s+)?(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?))?/gi;
  const out: TableOccurrence[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(scrubbed)) !== null) {
    const schema = m[1] || null;
    const table = m[2];
    const lowFull = schema ? `${schema}.${table}`.toLowerCase() : table.toLowerCase();
    if (!schema && cteNames.has(lowFull)) continue;

    // Ignore table-valued functions like FROM generate_series(1, 10)
    const afterTableIdx = m.index + m[0].length;
    const rest = scrubbed.slice(afterTableIdx);
    if (!m[3] && /^\s*\(/.test(rest)) continue;

    let alias: string | null = null;
    if (m[3] && !SQL_KEYWORDS.has(m[3].toLowerCase())) {
      alias = m[3];
    }

    const prefixMatch = m[0].match(/^\b(?:from|join)\s+/i);
    const tableStart = m.index + (prefixMatch ? prefixMatch[0].length : 0);
    const fullRaw = schema ? `${schema}.${table}` : table;
    const rawTablePattern = schema
      ? new RegExp(`"?${schema}"?\\."?${table}"?`, 'i')
      : new RegExp(`"?${table}"?`, 'i');
    const localMatch = scrubbed.slice(tableStart, m.index + m[0].length).match(rawTablePattern);
    const tableEnd = localMatch ? tableStart + localMatch[0].length : m.index + m[0].length;

    out.push({
      fullRaw,
      schema,
      table,
      lowFull,
      alias,
      matchStart: m.index,
      matchEnd: m.index + m[0].length,
      tableStart,
      tableEnd,
    });
  }
  return out;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isColumnReferencedForTable(
  scrubbed: string,
  col: string,
  qualifiersForTable: Set<string>,
  allKnownQualifiers: Set<string>,
  hasMultipleTables: boolean
): boolean {
  const colEsc = escapeRegExp(col);

  // 1. Explicitly qualified references like o.secret or public.orders.secret
  for (const q of qualifiersForTable) {
    const qRe = new RegExp(`\\b${escapeRegExp(q)}\\s*\\.\\s*"?${colEsc}"?\\b`, 'i');
    if (qRe.test(scrubbed)) return true;
  }

  // 2. Unqualified column references (not preceded by "." and not a pure output alias after AS)
  const bareRe = new RegExp(`(?<!\\.)\\b"?${colEsc}"?\\b`, 'gi');
  let bm: RegExpExecArray | null;
  while ((bm = bareRe.exec(scrubbed)) !== null) {
    const before = scrubbed.slice(Math.max(0, bm.index - 8), bm.index);
    if (/\bas\s+$/i.test(before) || /\.\s*$/.test(before)) continue;
    const after = scrubbed.slice(bm.index + bm[0].length, bm.index + bm[0].length + 4);
    if (/^\s*\./.test(after)) continue;
    // Skip if identifier right before was another table alias with dot handled above
    if (!hasMultipleTables || allKnownQualifiers.size === 0) {
      return true;
    }
    // In multi-table queries, an unqualified column could belong to this table — fail-closed
    return true;
  }
  return false;
}

/**
 * Pure, testable SQL policy guard + parameterized PostgreSQL RLS rewriter.
 */
export function buildGuardedPgQueryPlan(
  rawSql: string,
  user: ServerUserRecord,
  options: { blockSelectStar: boolean; maxRows?: number; domainConfig?: DomainConfig | null }
): PgGuardPlan {
  const sql = String(rawSql || '').trim().replace(/;+\s*$/, '');
  if (!sql) {
    throw createGuardError('SQL 语句不能为空。', 400);
  }

  const scrubbed = maskCommentsAndStringsPreserveOffsets(sql);
  if (scrubbed.includes(';')) {
    throw createGuardError('安全拦截：仅允许执行单条只读 SQL 语句。', 403);
  }
  if (!/^\s*(select|with)\b/i.test(scrubbed)) {
    throw createGuardError('安全拦截：仅允许 SELECT / WITH 只读查询。', 403);
  }
  if (FORBIDDEN_SQL_RE.test(scrubbed)) {
    throw createGuardError('安全拦截：检测到禁止的写操作或危险函数关键字。', 403);
  }

  const hasSelectStar = /\bselect\s+(?:distinct\s+)?(?:[a-zA-Z_][\w]*\.)?\*/i.test(scrubbed);
  if (options.blockSelectStar && hasSelectStar) {
    throw createGuardError('安全拦截：已开启禁止 SELECT * 策略，请显式指定授权字段。', 403);
  }

  const cteNames = new Set<string>();
  const cteRe = /\b(?:with(?:\s+recursive)?|,)\s+"?([a-zA-Z_][a-zA-Z0-9_]*)"?\s+as\s*\(/gi;
  let cteMatch: RegExpExecArray | null;
  while ((cteMatch = cteRe.exec(scrubbed)) !== null) {
    cteNames.add(cteMatch[1].toLowerCase());
  }

  const occurrences = parseTableOccurrences(scrubbed, cteNames);
  const referencedTables = Array.from(new Set(occurrences.map((o) => o.lowFull)));
  if (referencedTables.length === 0) {
    throw createGuardError('无法从 SQL 中识别目标数据表。', 400);
  }

  const maskedColumns = new Set<string>();
  const maskedByTable = new Map<string, Set<string>>();
  const appliedRowFilters: string[] = [];
  const params: unknown[] = [];

  if (user.role === 'admin') {
    const maxRows = Math.max(1, Math.min(Number(options.maxRows || 100), 200));
    return {
      rewrittenSql: `SELECT * FROM (${sql}) AS _evo_ro_q LIMIT ${maxRows + 1}`,
      params,
      displaySql: sql,
      referencedTables,
      maskedColumns,
      maskedByTable,
      appliedRowFilters,
    };
  }

  const allKnownQualifiers = new Set<string>();
  const qualifiersByTable = new Map<string, Set<string>>();
  for (const occ of occurrences) {
    const set = qualifiersByTable.get(occ.lowFull) || new Set<string>();
    set.add(occ.table.toLowerCase());
    set.add(occ.lowFull);
    if (occ.alias) {
      set.add(occ.alias.toLowerCase());
      allKnownQualifiers.add(occ.alias.toLowerCase());
    }
    allKnownQualifiers.add(occ.table.toLowerCase());
    qualifiersByTable.set(occ.lowFull, set);
  }

  const policyByTable = new Map<string, TablePolicy>();
  const hasMultipleTables = referencedTables.length > 1;

  const effectiveDomainConfig = options.domainConfig ?? loadState().domainConfig;
  for (const tbl of referencedTables) {
    const tblDomain = resolveTableDomain(tbl, effectiveDomainConfig).domain;
    if (tblDomain && isDomainDenied(user, tblDomain)) {
      throw createGuardError(
        `权限拒绝 (403)：当前用户被 L1 业务域策略禁止访问「${tblDomain}」（表 ${tbl}）。`,
        403
      );
    }
    const policy = lookupTablePolicy(user.policies, tbl);
    if (!policy || !policy.visible) {
      throw createGuardError(`权限拒绝 (403)：当前用户无权访问表 ${tbl}。`, 403);
    }
    policyByTable.set(tbl, policy);

    const deniedCols: string[] = [];
    const tableMasks = new Set<string>();
    const qualifiers = qualifiersByTable.get(tbl) || new Set<string>([tbl]);

    for (const [colRaw, access] of Object.entries(policy.columns || {})) {
      const col = colRaw.trim().toLowerCase();
      if (!isValidSqlIdentifier(col)) continue;
      if (access === 'deny') {
        deniedCols.push(col);
        if (isColumnReferencedForTable(scrubbed, col, qualifiers, allKnownQualifiers, hasMultipleTables)) {
          throw createGuardError(`权限拒绝 (403)：当前用户无权查询字段 ${tbl}.${col}。`, 403);
        }
      } else if (access === 'mask') {
        if (isColumnReferencedForTable(scrubbed, col, qualifiers, allKnownQualifiers, hasMultipleTables)) {
          tableMasks.add(col);
          maskedColumns.add(col);
        }
      }
    }

    // Even if blockSelectStar is off, fail-closed on SELECT * when the table contains denied columns
    if (hasSelectStar && deniedCols.length > 0) {
      throw createGuardError(
        `权限拒绝 (403)：表 ${tbl} 存在受限字段（${deniedCols.join('、')}），禁止使用 SELECT *，请显式指定授权字段。`,
        403
      );
    }

    if (tableMasks.size > 0) {
      maskedByTable.set(tbl, tableMasks);
    }
  }

  // Build parameterized RLS CTEs for every referenced table that has a rowRule
  const rlsCtes: string[] = [];
  const cteByTable = new Map<string, string>();
  let cteIdx = 0;

  for (const tbl of referencedTables) {
    const policy = policyByTable.get(tbl);
    const rule = policy?.rowRule;
    if (!rule || !Array.isArray(rule.values) || rule.values.length === 0) continue;

    const colName = String(rule.column || '').trim();
    if (!isValidSqlIdentifier(colName)) {
      throw createGuardError(`安全拦截：表 ${tbl} 的行级权限字段名非法。`, 403);
    }

    const occ = occurrences.find((o) => o.lowFull === tbl)!;
    const qualifiedSource = occ.schema
      ? `${quoteIdent(occ.schema)}.${quoteIdent(occ.table)}`
      : quoteIdent(occ.table);

    let predicateSql: string;
    let displayPredicate: string;
    const op = String(rule.operator || '=').toUpperCase();

    if (op === 'IN') {
      params.push(rule.values.map((v) => String(v)));
      predicateSql = `${quoteIdent(colName)}::text = ANY($${params.length}::text[])`;
      displayPredicate = `${colName} IN (${rule.values.map((v) => `'${String(v).replace(/'/g, "''")}'`).join(', ')})`;
    } else {
      params.push(String(rule.values[0]));
      predicateSql = `${quoteIdent(colName)}::text = $${params.length}`;
      displayPredicate = `${colName} = '${String(rule.values[0]).replace(/'/g, "''")}'`;
    }

    const cteName = `_evo_rls_${cteIdx++}`;
    cteByTable.set(tbl, cteName);
    rlsCtes.push(`${quoteIdent(cteName)} AS (SELECT * FROM ${qualifiedSource} WHERE ${predicateSql})`);
    appliedRowFilters.push(`${tbl}.${displayPredicate}`);
  }

  let bodySql = sql;
  if (rlsCtes.length > 0) {
    // Rewrite table occurrences from back-to-front so offsets stay valid
    const sorted = [...occurrences]
      .filter((o) => cteByTable.has(o.lowFull))
      .sort((a, b) => b.tableStart - a.tableStart);

    for (const occ of sorted) {
      const cteName = cteByTable.get(occ.lowFull)!;
      const replacement = occ.alias
        ? quoteIdent(cteName)
        : `${quoteIdent(cteName)} AS ${quoteIdent(occ.table)}`;
      bodySql = bodySql.slice(0, occ.tableStart) + replacement + bodySql.slice(occ.tableEnd);
    }

    // Also rewrite schema.table.col references for RLS-shadowed tables to alias.col (or table.col)
    for (const tbl of cteByTable.keys()) {
      if (!tbl.includes('.')) continue;
      const [schemaPart, tablePart] = tbl.split('.');
      const occ = occurrences.find((o) => o.lowFull === tbl);
      const targetQualifier = occ?.alias ? quoteIdent(occ.alias) : quoteIdent(tablePart);
      const qualColRe = new RegExp(
        `\\b"?${escapeRegExp(schemaPart)}"?\\s*\\.\\s*"?${escapeRegExp(tablePart)}"?\\s*\\.`,
        'gi'
      );
      bodySql = bodySql.replace(qualColRe, `${targetQualifier}.`);
    }

    const bodyScrubbed = maskCommentsAndStringsPreserveOffsets(bodySql);
    const withRecMatch = bodyScrubbed.match(/^\s*with\s+recursive\b/i);
    const withMatch = !withRecMatch ? bodyScrubbed.match(/^\s*with\b/i) : null;

    if (withRecMatch) {
      const insertAt = withRecMatch[0].length;
      bodySql = `${bodySql.slice(0, insertAt)} ${rlsCtes.join(', ')}, ${bodySql.slice(insertAt).trimStart()}`;
    } else if (withMatch) {
      const insertAt = withMatch[0].length;
      bodySql = `${bodySql.slice(0, insertAt)} ${rlsCtes.join(', ')}, ${bodySql.slice(insertAt).trimStart()}`;
    } else {
      bodySql = `WITH ${rlsCtes.join(', ')} ${bodySql}`;
    }
  }

  const maxRows = Math.max(1, Math.min(Number(options.maxRows || 100), 200));
  const rewrittenSql = `SELECT * FROM (${bodySql}) AS _evo_ro_q LIMIT ${maxRows + 1}`;
  const displaySql =
    appliedRowFilters.length > 0
      ? `${sql}\n/* 行级权限 (RLS) 已强制注入: ${appliedRowFilters.join(' AND ')} */`
      : sql;

  return {
    rewrittenSql,
    params,
    displaySql,
    referencedTables,
    maskedColumns,
    maskedByTable,
    appliedRowFilters,
  };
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
    throw createGuardError('未配置 PG_ONTOLOGY_URL，无法执行 PostgreSQL 实时查询。', 503);
  }

  const plan = buildGuardedPgQueryPlan(rawSql, user, options);
  const maxRows = Math.max(1, Math.min(Number(options.maxRows || 100), 200));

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
    const result = await client.query(plan.rewrittenSql, plan.params);
    await client.query('ROLLBACK');

    const columns = result.fields.map((f) => f.name);
    const truncated = result.rows.length > maxRows;
    const rawRows = truncated ? result.rows.slice(0, maxRows) : result.rows;
    const appliedMasks = new Set<string>();

    const rows = rawRows.map((row) => {
      const copy: Record<string, unknown> = {};
      for (const col of columns) {
        const low = col.toLowerCase();
        if (user.role !== 'admin' && plan.maskedColumns.has(low)) {
          copy[col] = maskCellValue(col, row[col]);
          appliedMasks.add(col);
        } else {
          copy[col] = row[col];
        }
      }
      return copy;
    });

    return {
      executed_sql: plan.displaySql,
      columns,
      rows,
      row_count: rows.length,
      masked_columns: Array.from(appliedMasks),
      applied_row_filters: plan.appliedRowFilters,
      referenced_tables: plan.referencedTables,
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
