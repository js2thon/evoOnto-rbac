import crypto from 'node:crypto';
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
import { evaluateUnifiedSemanticPolicy } from './policyDecisionEngine.ts';
import {
  compileFilterAst,
  resolveConstraintFilterAst,
  type FilterAstNode,
} from './filterAst.ts';
import { analyzeSqlLineage, tokenizeSql } from './sqlLineage.ts';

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

export type MaskStrategy =
  | 'none'
  | 'partial'
  | 'phone'
  | 'email'
  | 'id_card'
  | 'currency'
  | 'hash'
  | 'null'
  | 'redact_derived';

export interface MaskDecision {
  mode: 'allow' | 'mask' | 'deny';
  strategy: MaskStrategy;
  execution: 'none' | 'sql_pushdown' | 'post_query';
  sqlPushable: boolean;
  reason: string;
}

const ALLOWED_MASK_STRATEGIES = new Set<string>([
  'partial',
  'phone',
  'email',
  'id_card',
  'currency',
  'hash',
  'null',
  'redact_derived',
]);

export function inferMaskStrategy(colName: string): Exclude<MaskStrategy, 'none' | 'redact_derived'> {
  const low = String(colName || '').toLowerCase();
  if (low.includes('phone') || low.includes('mobile') || low.includes('tel')) return 'phone';
  if (low.includes('email') || low.includes('mail')) return 'email';
  if (low.includes('id_card') || low.includes('idcard') || low.includes('ssn') || low.includes('passport')) return 'id_card';
  if (low.includes('salary') || low.includes('payroll') || low.includes('wage')) return 'currency';
  return 'partial';
}

/**
 * Single unified masking decision function shared by SQL pushdown, lineage tracing, and post-query fallback.
 */
export function decideMaskingAction(
  mode: 'allow' | 'mask' | 'deny',
  colName: string,
  options: { isDerived?: boolean; explicitStrategy?: string } = {}
): MaskDecision {
  if (mode !== 'mask') {
    return {
      mode,
      strategy: 'none',
      execution: 'none',
      sqlPushable: false,
      reason: mode === 'allow' ? 'column_allowed' : 'column_denied',
    };
  }
  if (options.isDerived) {
    return {
      mode: 'mask',
      strategy: 'redact_derived',
      execution: 'post_query',
      sqlPushable: false,
      reason: 'derived_expression_redacted',
    };
  }
  const rawStrat = String(options.explicitStrategy || '').trim().toLowerCase();
  const strategy = (
    ALLOWED_MASK_STRATEGIES.has(rawStrat) && rawStrat !== 'partial'
      ? rawStrat
      : inferMaskStrategy(colName)
  ) as MaskStrategy;
  const sqlPushable = ['phone', 'email', 'id_card', 'currency', 'partial', 'null', 'hash'].includes(strategy);
  return {
    mode: 'mask',
    strategy,
    execution: sqlPushable ? 'sql_pushdown' : 'post_query',
    sqlPushable,
    reason: `strategy=${strategy}`,
  };
}

export function isAlreadyMaskedValue(val: unknown, strategy: string): boolean {
  if (val === null || val === undefined) return true;
  const s = String(val);
  if (s === '***' || s === '[MASKED_EXPR]') return true;
  if (strategy === 'hash' && /^sha256:[0-9a-f]{12}$/.test(s)) return true;
  if (strategy === 'phone' && /^.{1,3}\*{4}.{0,4}$/.test(s)) return true;
  if (strategy === 'email' && /^.{1,2}\*{3}@.+$/.test(s)) return true;
  if (strategy === 'id_card' && /^.{1,4}\*{8}.{0,4}$/.test(s)) return true;
  if (strategy === 'partial' && /^.{1,2}\*{3}.{0,2}$/.test(s)) return true;
  return false;
}

export function buildSqlMaskExpr(colSql: string, strategy: MaskStrategy): string | null {
  switch (strategy) {
    case 'null':
      return 'NULL';
    case 'currency':
      return `CASE WHEN ${colSql} IS NULL THEN NULL ELSE '***' END`;
    case 'hash':
      return `CASE WHEN ${colSql} IS NULL THEN NULL ELSE CONCAT('sha256:', LEFT(ENCODE(SHA256(CAST(${colSql} AS BYTEA)), 'hex'), 12)) END`;
    case 'phone':
      return `CASE WHEN ${colSql} IS NULL THEN NULL WHEN LENGTH(CAST(${colSql} AS TEXT)) >= 7 THEN CONCAT(SUBSTR(CAST(${colSql} AS TEXT), 1, 3), '****', SUBSTR(CAST(${colSql} AS TEXT), LENGTH(CAST(${colSql} AS TEXT)) - 3, 4)) ELSE '***' END`;
    case 'id_card':
      return `CASE WHEN ${colSql} IS NULL THEN NULL WHEN LENGTH(CAST(${colSql} AS TEXT)) >= 8 THEN CONCAT(SUBSTR(CAST(${colSql} AS TEXT), 1, 4), '********', SUBSTR(CAST(${colSql} AS TEXT), LENGTH(CAST(${colSql} AS TEXT)) - 3, 4)) ELSE '***' END`;
    case 'email':
      return `CASE WHEN ${colSql} IS NULL THEN NULL WHEN STRPOS(CAST(${colSql} AS TEXT), '@') > 2 THEN CONCAT(LEFT(CAST(${colSql} AS TEXT), 2), '***', SUBSTR(CAST(${colSql} AS TEXT), STRPOS(CAST(${colSql} AS TEXT), '@'))) ELSE '***' END`;
    case 'partial':
      return `CASE WHEN ${colSql} IS NULL THEN NULL WHEN LENGTH(CAST(${colSql} AS TEXT)) >= 5 THEN CONCAT(SUBSTR(CAST(${colSql} AS TEXT), 1, 2), '***', SUBSTR(CAST(${colSql} AS TEXT), LENGTH(CAST(${colSql} AS TEXT)) - 1, 2)) ELSE '***' END`;
    default:
      return null;
  }
}

/**
 * Push simple masked column projections directly into the outermost SELECT list
 * so raw PII never leaves PostgreSQL. Skips set operations (UNION/INTERSECT/EXCEPT),
 * derived expressions, and aliases referenced in GROUP BY / HAVING / ORDER BY.
 */
function pushdownSimpleMasksInSelect(
  bodySql: string,
  projectionMaskMap: Map<string, ProjectionMaskTrace>
): { sql: string; pushedOutputs: Set<string> } {
  const pushedOutputs = new Set<string>();
  const tokens = tokenizeSql(bodySql);
  let depth = 0;
  let selectIdx = -1;
  let fromIdx = -1;
  let hasSetOp = false;
  const blockedClauseCols = new Set<string>();
  let inBlockingClause = false;

  for (let i = 0; i < tokens.length; i++) {
    const tk = tokens[i];
    if (tk.type === 'lparen') {
      depth += 1;
      continue;
    }
    if (tk.type === 'rparen') {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0 || tk.type !== 'ident') continue;
    const low = tk.value.toLowerCase();
    if (selectIdx === -1 && low === 'select') {
      selectIdx = i;
      continue;
    }
    if (selectIdx !== -1 && fromIdx === -1 && low === 'from') {
      fromIdx = i;
      continue;
    }
    if (fromIdx !== -1) {
      if (low === 'union' || low === 'intersect' || low === 'except') {
        hasSetOp = true;
      } else if (low === 'group' || low === 'having' || low === 'order') {
        inBlockingClause = true;
      } else if (low === 'limit' || low === 'offset' || low === 'fetch') {
        inBlockingClause = false;
      } else if (inBlockingClause && low !== 'by' && low !== 'asc' && low !== 'desc' && low !== 'nulls' && low !== 'first' && low !== 'last') {
        blockedClauseCols.add(low.replace(/^"|"$/g, ''));
      }
    }
  }

  if (selectIdx === -1 || fromIdx === -1 || hasSetOp) {
    return { sql: bodySql, pushedOutputs };
  }

  // Skip leading DISTINCT / ALL
  let projStartTok = selectIdx + 1;
  while (
    projStartTok < fromIdx &&
    tokens[projStartTok].type === 'ident' &&
    (tokens[projStartTok].value.toLowerCase() === 'distinct' ||
      tokens[projStartTok].value.toLowerCase() === 'all')
  ) {
    projStartTok += 1;
  }

  // Group top-level projection token spans separated by commas
  const spans: { startTok: number; endTok: number }[] = [];
  let curStart = projStartTok;
  let pDepth = 0;
  for (let i = projStartTok; i < fromIdx; i++) {
    const tk = tokens[i];
    if (tk.type === 'lparen') pDepth += 1;
    else if (tk.type === 'rparen') pDepth = Math.max(0, pDepth - 1);
    else if (tk.type === 'comma' && pDepth === 0) {
      if (i > curStart) spans.push({ startTok: curStart, endTok: i - 1 });
      curStart = i + 1;
    }
  }
  if (fromIdx > curStart) spans.push({ startTok: curStart, endTok: fromIdx - 1 });

  const replacements: { start: number; end: number; text: string; outKey: string }[] = [];
  for (const sp of spans) {
    const slice = tokens.slice(sp.startTok, sp.endTok + 1);
    // Match optional AS <alias> at the end
    let aliasName: string | null = null;
    let exprSlice = slice;
    if (
      slice.length >= 3 &&
      slice[slice.length - 2].type === 'ident' &&
      slice[slice.length - 2].value.toLowerCase() === 'as' &&
      slice[slice.length - 1].type === 'ident'
    ) {
      aliasName = slice[slice.length - 1].value.replace(/^"|"$/g, '');
      exprSlice = slice.slice(0, slice.length - 2);
    }

    // Only push down pure simple column references: col OR qual.col
    const isBareCol = exprSlice.length === 1 && exprSlice[0].type === 'ident';
    const isQualCol =
      exprSlice.length === 3 &&
      exprSlice[0].type === 'ident' &&
      exprSlice[1].type === 'dot' &&
      exprSlice[2].type === 'ident';
    if (!isBareCol && !isQualCol) continue;

    const bareCol = (isQualCol ? exprSlice[2].value : exprSlice[0].value).replace(/^"|"$/g, '');
    const outName = aliasName || bareCol;
    const outKey = outName.toLowerCase();
    const trace = projectionMaskMap.get(outKey);
    if (!trace || !trace.sqlPushable || trace.derived || blockedClauseCols.has(outKey)) continue;

    const colSql = bodySql.slice(exprSlice[0].start, exprSlice[exprSlice.length - 1].end);
    const expr = buildSqlMaskExpr(colSql, trace.strategy as MaskStrategy);
    if (!expr) continue;

    replacements.push({
      start: slice[0].start,
      end: slice[slice.length - 1].end,
      text: `${expr} AS ${quoteIdent(outName)}`,
      outKey,
    });
  }

  let nextSql = bodySql;
  for (const rep of replacements.sort((a, b) => b.start - a.start)) {
    nextSql = nextSql.slice(0, rep.start) + rep.text + nextSql.slice(rep.end);
    pushedOutputs.add(rep.outKey);
  }
  return { sql: nextSql, pushedOutputs };
}

/**
 * Pure, testable SQL policy guard + projection-lineage masker + SQL pushdown + parameterized PostgreSQL RLS rewriter.
 */
export function buildGuardedPgQueryPlan(
  rawSql: string,
  user: ServerUserRecord,
  options: {
    blockSelectStar: boolean;
    maxRows?: number;
    domainConfig?: DomainConfig | null;
    enforceRlsPredicates?: boolean;
    pushdownMasking?: boolean;
    defaultUnconfiguredColumnPolicy?: UnconfiguredColumnPolicy;
    baseParams?: unknown[];
    trustedConstraints?: { id: string; table?: string; sql_filter?: string; filter_ast?: FilterAstNode }[];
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
  const params: unknown[] = Array.isArray(options.baseParams) ? [...options.baseParams] : [];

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
    if (tblDomain) {
      const pdpTrace = evaluateUnifiedSemanticPolicy({
        user,
        action: 'execute_sql',
        domain: tblDomain,
        table: tbl,
        policyVersion: loadState().policyVersion || 'p0',
      });
      if (pdpTrace.reasonCode === 'EXPLICIT_DENY' || isDomainDenied(user, tblDomain)) {
        throw createGuardError(
          `权限拒绝 (403)：当前用户被 L1 业务域策略禁止访问「${tblDomain}」（表 ${tbl}）。`,
          403
        );
      }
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
        const decision = decideMaskingAction('mask', sc.column, { isDerived });
        projectionMaskMap.set(outKey, {
          outputColumn: outKey,
          sourceColumn: sc.column,
          table: maskedMatch.tbl,
          derived: isDerived,
          strategy: decision.strategy,
          execution: 'post_query',
          sqlPushable: decision.sqlPushable,
          pushedToSql: false,
          reason: decision.reason,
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

  // 3) Build parameterized RLS + trusted TBox constraint CTEs for referenced tables
  const rlsCtes: string[] = [];
  const cteByTable = new Map<string, string>();
  const trustedByTable = new Map<string, { id: string; ast: FilterAstNode }[]>();
  for (const tc of options.trustedConstraints || []) {
    let ast: FilterAstNode | null = null;
    try {
      ast = resolveConstraintFilterAst(tc as Record<string, unknown>);
    } catch (parseErr) {
      throw createGuardError(
        `安全拦截：TBox 强制约束 (${String(tc.id || 'tbox_constraint')}) 未通过 AST 白名单校验：${(parseErr as Error).message}`,
        400
      );
    }
    if (!ast) continue;
    const rawTbl = String(tc.table || '').trim().toLowerCase();
    const matchedTbl = rawTbl
      ? referencedTables.find((rt) => rt === rawTbl || rt.endsWith(`.${rawTbl}`) || rawTbl.endsWith(`.${rt}`))
      : referencedTables[0];
    if (!matchedTbl) continue;
    const arr = trustedByTable.get(matchedTbl) || [];
    arr.push({ id: String(tc.id || 'tbox_constraint'), ast });
    trustedByTable.set(matchedTbl, arr);
  }
  let cteIdx = 0;

  for (const tbl of referencedTables) {
    const predicates: string[] = [];
    const displayPredicates: string[] = [];

    if (enforceRls) {
      const policy = policyByTable.get(tbl);
      const rule = policy?.rowRule;
      if (rule && Array.isArray(rule.values) && rule.values.length > 0) {
        const colName = String(rule.column || '').trim();
        if (!isValidSqlIdentifier(colName)) {
          throw createGuardError(`安全拦截：表 ${tbl} 的行级权限字段名非法。`, 403);
        }
        const op = String(rule.operator || '=').toUpperCase();
        if (op === 'IN') {
          params.push(rule.values.map((v) => String(v)));
          predicates.push(`${quoteIdent(colName)}::text = ANY($${params.length}::text[])`);
          displayPredicates.push(`${colName} IN (${rule.values.map((v) => `'${String(v).replace(/'/g, "''")}'`).join(', ')})`);
        } else {
          params.push(String(rule.values[0]));
          predicates.push(`${quoteIdent(colName)}::text = $${params.length}`);
          displayPredicates.push(`${colName} = '${String(rule.values[0]).replace(/'/g, "''")}'`);
        }
      }
    }

    const tcList = trustedByTable.get(tbl) || [];
    for (const tc of tcList) {
      const compiledTc = compileFilterAst(tc.ast, {
        dialect: 'postgres',
        paramOffset: params.length,
        stripTableQualifier: true,
      });
      params.push(...compiledTc.params);
      predicates.push(`(${compiledTc.sql})`);
      appliedRowFilters.push(`${tbl}[TBox:${tc.id}]`);
    }

    if (predicates.length === 0) continue;

    const occ = occurrences.find((o) => o.lowFull === tbl)!;
    const qualifiedSource = occ.schema
      ? `${quoteIdent(occ.schema)}.${quoteIdent(occ.table)}`
      : quoteIdent(occ.table);
    const cteName = `_evo_rls_${cteIdx++}`;
    cteByTable.set(tbl, cteName);
    rlsCtes.push(`${quoteIdent(cteName)} AS (SELECT * FROM ${qualifiedSource} WHERE ${predicates.join(' AND ')})`);
    for (const dp of displayPredicates) {
      appliedRowFilters.push(`${tbl}.${dp}`);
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

  const shouldPushdown = options.pushdownMasking !== false;
  const pushedLabels: string[] = [];
  if (shouldPushdown && projectionMaskMap.size > 0) {
    const pushed = pushdownSimpleMasksInSelect(bodySql, projectionMaskMap);
    bodySql = pushed.sql;
    for (const outKey of pushed.pushedOutputs) {
      const trace = projectionMaskMap.get(outKey);
      if (trace) {
        trace.execution = 'sql_pushdown';
        trace.pushedToSql = true;
        pushedLabels.push(`${trace.outputColumn}(${trace.strategy})`);
      }
    }
  }

  const maxRows = Math.max(1, Math.min(Number(options.maxRows || 100), 200));
  const rewrittenSql = `SELECT * FROM (${bodySql}) AS _evo_ro_q LIMIT ${maxRows + 1}`;
  const notes: string[] = [];
  if (appliedRowFilters.length > 0) {
    notes.push(`/* 行级权限 (RLS) 已强制注入: ${appliedRowFilters.join(' AND ')} */`);
  }
  if (pushedLabels.length > 0) {
    notes.push(`/* SQL 下推简单脱敏: ${pushedLabels.join(', ')} */`);
  }
  const displaySql = notes.length > 0 ? `${sql}\n${notes.join('\n')}` : sql;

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
  if (strategy === 'null') return null;
  if (strategy === 'redact_derived') return '[MASKED_EXPR]';
  const effectiveStrategy = strategy || inferMaskStrategy(colName);
  if (isAlreadyMaskedValue(val, effectiveStrategy)) return val;
  const s = String(val);
  if (effectiveStrategy === 'hash') {
    return `sha256:${crypto.createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 12)}`;
  }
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
  return s.length >= 5 ? `${s.slice(0, 2)}***${s.slice(-2)}` : '***';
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
    pushdownMasking?: boolean;
    defaultUnconfiguredColumnPolicy?: UnconfiguredColumnPolicy;
    baseParams?: unknown[];
    trustedConstraints?: { id: string; table?: string; sql_filter?: string; filter_ast?: FilterAstNode }[];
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
