import pg from 'pg';
import type {
  DomainConfig,
  ProjectionMaskTrace,
  TablePolicy,
  UnconfiguredColumnPolicy,
} from '../src/types/governance.ts';
import { loadState, type ServerUserRecord } from './store.ts';
import { isValidSqlIdentifier, lookupTablePolicy } from './policyMatch.ts';
import { isDomainDenied, resolveTableDomain } from './semanticPolicy.ts';
import { analyzeSqlLineage } from './sqlLineage.ts';

const { Client } = pg;

const FORBIDDEN_SQL_RE =
  /\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|vacuum|analyze|call|do|execute|prepare|deallocate|listen|notify|set|reset|pg_sleep|pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export)\b/i;

const SQL_KEYWORDS = new Set([
  'where', 'join', 'inner', 'left', 'right', 'full', 'outer', 'cross', 'natural',
  'on', 'using', 'group', 'order', 'having', 'limit', 'offset', 'union', 'intersect',
  'except', 'fetch', 'for', 'window', 'as', 'select', 'from', 'set', 'values',
]);

const MAX_SQL_LENGTH = 16_384;
const MAX_JOIN_COUNT = 6;
const MAX_SUBQUERY_DEPTH = 4;

export interface GuardedPgQueryResult {
  executed_sql: string;
  columns: string[];
  rows: Record<string, unknown>[];
  row_count: number;
  masked_columns: string[];
  projection_masks: ProjectionMaskTrace[];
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
  /** Maps output projection column name (lowercase) -> lineage mask metadata. */
  projectionMaskMap: Map<string, ProjectionMaskTrace>;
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
    if (sql[i] === '-' && sql[i + 1] === '-') {
      while (i < n && sql[i] !== '\n') {
        chars[i] = ' ';
        i += 1;
      }
      continue;
    }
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

function inferMaskStrategy(colName: string): string {
  const low = colName.toLowerCase();
  if (low.includes('phone') || low.includes('mobile') || low.includes('tel')) return 'phone';
  if (low.includes('email') || low.includes('mail')) return 'email';
  if (low.includes('id_card') || low.includes('idcard') || low.includes('ssn')) return 'id_card';
  if (low.includes('salary') || low.includes('payroll') || low.includes('wage')) return 'currency';
  return 'partial';
}

/**
 * Pure, testable SQL policy guard + projection-lineage masker + parameterized PostgreSQL RLS rewriter.
 */
export function buildGuardedPgQueryPlan(
  rawSql: string,
  user: ServerUserRecord,
  options: {
    blockSelectStar: boolean;
    maxRows?: number;
    domainConfig?: DomainConfig | null;
    enforceRlsPredicates?: boolean;
    defaultUnconfiguredColumnPolicy?: UnconfiguredColumnPolicy;
  }
): PgGuardPlan {
  const sql = String(rawSql || '').trim().replace(/;+\s*$/, '');
  if (!sql) {
    throw createGuardError('SQL 语句不能为空。', 400);
  }
  if (sql.length > MAX_SQL_LENGTH) {
    throw createGuardError(`安全拦截：SQL 长度超出限制（最大 ${MAX_SQL_LENGTH} 字符）。`, 400);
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

  const lineage = analyzeSqlLineage(sql);
  if (lineage.joinCount > MAX_JOIN_COUNT) {
    throw createGuardError(`安全拦截：JOIN 数量超出上限（最大 ${MAX_JOIN_COUNT}）。`, 403);
  }
  if (lineage.maxSubqueryDepth > MAX_SUBQUERY_DEPTH) {
    throw createGuardError(`安全拦截：子查询嵌套深度超出上限（最大 ${MAX_SUBQUERY_DEPTH}）。`, 403);
  }

  const hasSelectStar =
    lineage.hasSelectStar || /\bselect\s+(?:distinct\s+)?(?:[a-zA-Z_][\w]*\.)?\*/i.test(scrubbed);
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
  const projectionMaskMap = new Map<string, ProjectionMaskTrace>();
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
      projectionMaskMap,
      appliedRowFilters,
    };
  }

  const stateOpts = loadState().simulatorOptions;
  const defaultColPolicy: UnconfiguredColumnPolicy =
    options.defaultUnconfiguredColumnPolicy ||
    stateOpts?.defaultUnconfiguredColumnPolicy ||
    'deny';
  // RLS enforcement is decoupled from enableJdbcDelegation and defaults to true (fail-closed)
  const enforceRls = options.enforceRlsPredicates ?? stateOpts?.enforceRlsPredicates ?? true;

  const qualifierToTables = new Map<string, Set<string>>();
  const policyByTable = new Map<string, TablePolicy>();
  const effectiveDomainConfig = options.domainConfig ?? loadState().domainConfig;

  for (const occ of occurrences) {
    const qKeys = [occ.table.toLowerCase(), occ.lowFull];
    if (occ.alias) qKeys.push(occ.alias.toLowerCase());
    for (const qk of qKeys) {
      const set = qualifierToTables.get(qk) || new Set<string>();
      set.add(occ.lowFull);
      qualifierToTables.set(qk, set);
    }
  }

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

    const deniedCols = Object.entries(policy.columns || {})
      .filter(([, access]) => access === 'deny')
      .map(([col]) => col.trim().toLowerCase())
      .filter((col) => isValidSqlIdentifier(col));

    if (hasSelectStar && deniedCols.length > 0) {
      throw createGuardError(
        `权限拒绝 (403)：表 ${tbl} 存在受限字段（${deniedCols.join('、')}），禁止使用 SELECT *，请显式指定授权字段。`,
        403
      );
    }
    if (hasSelectStar && defaultColPolicy === 'deny') {
      throw createGuardError(
        `权限拒绝 (403)：已启用新字段默认拒绝策略，表 ${tbl} 禁止使用 SELECT *，请显式列出授权字段。`,
        403
      );
    }
  }

  // Helper: resolve access mode for a physical column on a specific table
  const resolveColAccess = (
    tbl: string,
    colName: string
  ): { mode: 'allow' | 'mask' | 'deny'; explicit: boolean } => {
    const pol = policyByTable.get(tbl);
    const cols = pol?.columns || {};
    const target = colName.toLowerCase();
    for (const [k, v] of Object.entries(cols)) {
      if (k.trim().toLowerCase() === target) {
        if (v === 'allow' || v === 'mask' || v === 'deny') {
          return { mode: v, explicit: true };
        }
      }
    }
    return { mode: defaultColPolicy, explicit: false };
  };

  // Helper: candidate tables for a column ref
  const targetTablesForRef = (qualifier: string | null): string[] => {
    if (qualifier) {
      const mapped = qualifierToTables.get(qualifier.toLowerCase());
      if (mapped && mapped.size > 0) return Array.from(mapped);
      // Could be a CTE alias; inspect all referenced physical tables (fail-closed)
      if (cteNames.has(qualifier.toLowerCase())) return referencedTables;
    }
    return referencedTables;
  };

  // 1) Check ALL column references across SELECT/WHERE/ON/GROUP BY/HAVING/ORDER BY
  for (const ref of lineage.allColumnRefs) {
    if (cteNames.has(ref.column.toLowerCase())) continue;
    const targets = targetTablesForRef(ref.qualifier);

    // For unqualified columns in multi-table JOINs, check if ANY table explicitly configures this column.
    // A column explicitly allowed on table A shouldn't fail simply because table B doesn't have that column.
    const explicitMatches = targets
      .map((tbl) => ({ tbl, ...resolveColAccess(tbl, ref.column) }))
      .filter((r) => r.explicit);

    if (explicitMatches.length > 0) {
      // Explicit deny ALWAYS wins across ambiguous unqualified matches
      for (const m of explicitMatches) {
        if (m.mode === 'deny') {
          throw createGuardError(
            `权限拒绝 (403)：当前用户无权查询字段 ${m.tbl}.${ref.column}。`,
            403
          );
        }
        if (m.mode === 'mask') {
          maskedColumns.add(ref.column);
          const set = maskedByTable.get(m.tbl) || new Set<string>();
          set.add(ref.column);
          maskedByTable.set(m.tbl, set);
        }
      }
    } else {
      // Unconfigured column anywhere in target tables -> apply defaultUnconfiguredColumnPolicy (default 'deny')
      if (defaultColPolicy === 'deny') {
        throw createGuardError(
          `权限拒绝 (403)：字段「${ref.column}」尚未在表权限策略中显式授权（默认拒绝）。`,
          403
        );
      }
      if (defaultColPolicy === 'mask') {
        maskedColumns.add(ref.column);
        for (const tbl of targets) {
          const set = maskedByTable.get(tbl) || new Set<string>();
          set.add(ref.column);
          maskedByTable.set(tbl, set);
        }
      }
    }
  }

  // 2) Build exact OUTPUT projection mask map (prevents `SELECT mobile AS contact`, `CONCAT(mobile, '') AS c`, `CASE WHEN ...`)
  for (const proj of lineage.projections) {
    if (!proj.outputName) continue;
    const outKey = proj.outputName.toLowerCase();
    for (const sc of proj.sourceCols) {
      const targets = targetTablesForRef(sc.qualifier);
      const explicitMatches = targets
        .map((tbl) => ({ tbl, ...resolveColAccess(tbl, sc.column) }))
        .filter((r) => r.explicit);

      const maskedMatch =
        explicitMatches.find((m) => m.mode === 'mask') ||
        (explicitMatches.length === 0 && defaultColPolicy === 'mask'
          ? { tbl: targets[0], mode: 'mask' as const, explicit: false }
          : undefined);

      if (maskedMatch) {
        const existing = projectionMaskMap.get(outKey);
        const isDerived = Boolean(proj.isDerived || existing?.derived);
        projectionMaskMap.set(outKey, {
          outputColumn: outKey,
          sourceColumn: sc.column,
          table: maskedMatch.tbl,
          derived: isDerived,
          strategy: isDerived ? 'redact_derived' : inferMaskStrategy(sc.column),
        });
        maskedColumns.add(sc.column);
        if (maskedMatch.tbl) {
          const set = maskedByTable.get(maskedMatch.tbl) || new Set<string>();
          set.add(sc.column);
          maskedByTable.set(maskedMatch.tbl, set);
        }
        if (isDerived) break; // Strictest protection already applied
      }
    }
  }

  // 3) Build parameterized RLS CTEs for every referenced table that has a rowRule (independent of JDBC delegation!)
  const rlsCtes: string[] = [];
  const cteByTable = new Map<string, string>();
  let cteIdx = 0;

  if (enforceRls) {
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
  }

  let bodySql = sql;
  if (rlsCtes.length > 0) {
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
    projectionMaskMap,
    appliedRowFilters,
  };
}

export function maskCellValue(colName: string, val: unknown, strategy?: string): unknown {
  if (val === null || val === undefined) return val;
  if (strategy === 'redact_derived') return '[MASKED_EXPR]';
  const s = String(val);
  const effectiveStrategy = strategy || inferMaskStrategy(colName);
  if (effectiveStrategy === 'phone') {
    return s.length >= 7 ? `${s.slice(0, 3)}****${s.slice(-4)}` : '***';
  }
  if (effectiveStrategy === 'email') {
    const at = s.indexOf('@');
    return at > 1 ? `${s.slice(0, 2)}***${s.slice(at)}` : '***';
  }
  if (effectiveStrategy === 'id_card') {
    return s.length >= 8 ? `${s.slice(0, 4)}********${s.slice(-4)}` : '***';
  }
  if (effectiveStrategy === 'currency') {
    return '***';
  }
  return s.length > 4 ? `${s.slice(0, 2)}***` : '***';
}

export function applyProjectionMasking(
  columns: string[],
  rows: Record<string, unknown>[],
  plan: Pick<PgGuardPlan, 'maskedColumns' | 'projectionMaskMap'>
): { rows: Record<string, unknown>[]; appliedMasks: string[] } {
  const appliedMasks = new Set<string>();
  const out = rows.map((row) => {
    const copy: Record<string, unknown> = {};
    for (const col of columns) {
      const low = col.toLowerCase();
      const projMask = plan.projectionMaskMap.get(low);
      if (projMask) {
        copy[col] = maskCellValue(projMask.sourceColumn, row[col], projMask.strategy);
        appliedMasks.add(col);
      } else if (plan.maskedColumns.has(low)) {
        copy[col] = maskCellValue(col, row[col]);
        appliedMasks.add(col);
      } else {
        copy[col] = row[col];
      }
    }
    return copy;
  });
  return { rows: out, appliedMasks: Array.from(appliedMasks) };
}

export async function executeGuardedPostgresQuery(
  rawSql: string,
  user: ServerUserRecord,
  options: {
    blockSelectStar: boolean;
    maxRows?: number;
    enforceRlsPredicates?: boolean;
    defaultUnconfiguredColumnPolicy?: UnconfiguredColumnPolicy;
  }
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

    const { rows, appliedMasks } =
      user.role !== 'admin'
        ? applyProjectionMasking(columns, rawRows, plan)
        : { rows: rawRows, appliedMasks: [] };

    return {
      executed_sql: plan.displaySql,
      columns,
      rows,
      row_count: rows.length,
      masked_columns: appliedMasks,
      projection_masks: Array.from(plan.projectionMaskMap.values()),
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
