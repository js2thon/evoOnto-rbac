import {
  compileObjectProjection,
  type AboxAggFn,
  type AboxFilterInput,
  type AboxGroupByInput,
  type AboxSqlDialect,
  type AboxTraverseInput,
  type CompiledAboxProjection,
} from './aboxProjector.ts';
import { exportRawVersion, getLocalWorkspaceSnapshot } from './evoWorkspace.ts';
import { compileOntologyGraph } from './ontologyKernel.ts';
import { isPgEnvConfigured } from './pgIntrospector.ts';
import { executeGuardedPostgresQuery } from './pgQueryExecutor.ts';
import { isValidSqlIdentifier } from './policyMatch.ts';
import { loadState, saveState, type ServerUserRecord } from './store.ts';
import { ONTOLOGY_TABLES } from '../src/data/seed.ts';
import { evaluateMcpRequest } from '../src/engine/policyEngine.ts';
import type { AuditLogEntry, AuthMethod } from '../src/types/governance.ts';

export type MetricFilterOperator = '=' | '!=' | 'IN' | '>=' | '<=' | '>' | '<';

export interface MetricFilterInput {
  column: string;
  operator: MetricFilterOperator;
  value: string | number | (string | number)[];
}

export type MetricTimeGrain = 'day' | 'week' | 'month' | 'quarter' | 'year';

export interface MetricQueryInput {
  metric_id: string;
  group_by?: string[];
  filters?: MetricFilterInput[];
  time_grain?: MetricTimeGrain;
  limit?: number;
  question?: string;
}

export interface AuthorizedMetricDef {
  id: string;
  name: string;
  definition: string;
  aliases: string[];
  table: string;
  column: string;
  aggregation: string;
  derived_formula?: string;
  time_column?: string;
  bound_constraints: string[];
  default_filters: string[];
  grain: string;
  dimensions: string[];
}

const SAFE_AGG_RE = /^(SUM|AVG|COUNT|MIN|MAX)\(\s*(DISTINCT\s+)?([a-zA-Z_][a-zA-Z0-9_]*|\*)\s*\)$/i;
const ALLOWED_OPS = new Set<MetricFilterOperator>(['=', '!=', 'IN', '>=', '<=', '>', '<']);
const ALLOWED_TIME_GRAINS = new Set<MetricTimeGrain>(['day', 'week', 'month', 'quarter', 'year']);
const SAFE_SIMPLE_FILTER_RE =
  /^[a-zA-Z_][a-zA-Z0-9_]*\s*(=|!=|<>|>=|<=|>|<)\s*(?:'[^';\\]{0,60}'|-?\d+(?:\.\d+)?)$/;
const SAFE_FORMULA_FUNCS = new Set(['SUM', 'AVG', 'COUNT', 'MIN', 'MAX', 'NULLIF', 'COALESCE', 'ABS', 'ROUND', 'DISTINCT']);

function validateDerivedFormula(rawFormula: string, allowedCols: Set<string>): string | null {
  const cleaned = String(rawFormula || '').trim();
  if (!cleaned || cleaned.length > 240) return null;
  // Block comments, semicolons, quotes, subqueries
  if (/[;"'`\\]/.test(cleaned) || /--|\/\*/.test(cleaned)) return null;
  if (!/^[a-zA-Z0-9_+\-*/(),.\s]+$/.test(cleaned)) return null;
  const idents = cleaned.match(/[a-zA-Z_][a-zA-Z0-9_]*/g) || [];
  const lowerAllowed = new Set(Array.from(allowedCols).map((c) => c.toLowerCase()));
  for (const ident of idents) {
    if (SAFE_FORMULA_FUNCS.has(ident.toUpperCase())) continue;
    if (!lowerAllowed.has(ident.toLowerCase())) return null;
  }
  return cleaned;
}

function isSafeTableRef(tableName: string): boolean {
  const parts = tableName.trim().split('.');
  if (parts.length === 1) return isValidSqlIdentifier(parts[0]);
  if (parts.length === 2) return isValidSqlIdentifier(parts[0]) && isValidSqlIdentifier(parts[1]);
  return false;
}

function normalizeAggregation(raw: unknown, fallbackColumn: string): string {
  const cleaned = String(raw || '').trim();
  if (cleaned && SAFE_AGG_RE.test(cleaned)) {
    return cleaned;
  }
  return `SUM(${fallbackColumn})`;
}

function formatSqlLiteral(val: string | number): string {
  if (typeof val === 'number' && Number.isFinite(val)) {
    return String(val);
  }
  const str = String(val);
  if (/^-?\d+(\.\d+)?$/.test(str.trim()) && str.trim().length <= 18) {
    return str.trim();
  }
  return `'${str.replace(/'/g, "''")}'`;
}

function isBaselineTable(tableFullName: string): boolean {
  const low = tableFullName.trim().toLowerCase();
  return ONTOLOGY_TABLES.some(
    (t) => t.fullName.toLowerCase() === low || t.tableName.toLowerCase() === low
  );
}

export function listAuthorizedMetrics(
  caller: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean }
): { version: string; metrics: AuthorizedMetricDef[]; hidden_items_for_caller: number } {
  const snap = getLocalWorkspaceSnapshot(caller, options);
  const termsById = new Map<string, Record<string, unknown>>();
  for (const t of snap.terms) {
    const id = String(t.id || '').trim();
    if (id) termsById.set(id, t);
  }

  // Collect authorized columns (for user group_by/filters) AND raw schema columns (for mandatory default_filters)
  const colsByTable = new Map<string, Set<string>>();
  const rawColsByTable = new Map<string, Set<string>>();
  for (const m of snap.mappings) {
    const tbl = String(m.table || '').trim();
    const col = String(m.column || '').trim();
    if (!tbl || !col || !isSafeTableRef(tbl) || !isValidSqlIdentifier(col)) continue;
    const set = colsByTable.get(tbl.toLowerCase()) || new Set<string>();
    set.add(col);
    colsByTable.set(tbl.toLowerCase(), set);
    const rset = rawColsByTable.get(tbl.toLowerCase()) || new Set<string>();
    rset.add(col);
    rawColsByTable.set(tbl.toLowerCase(), rset);
  }
  const rawSnap = exportRawVersion(snap.version);
  for (const m of rawSnap.mappings || []) {
    const tbl = String(m.table || '').trim();
    const col = String(m.column || '').trim();
    if (!tbl || !col || !isSafeTableRef(tbl) || !isValidSqlIdentifier(col)) continue;
    const rset = rawColsByTable.get(tbl.toLowerCase()) || new Set<string>();
    rset.add(col);
    rawColsByTable.set(tbl.toLowerCase(), rset);
  }
  for (const tblDef of ONTOLOGY_TABLES) {
    const key = tblDef.fullName.toLowerCase();
    const rset = rawColsByTable.get(key) || new Set<string>();
    for (const c of tblDef.columns) {
      if (isValidSqlIdentifier(c.name)) rset.add(c.name);
    }
    rawColsByTable.set(key, rset);

    const pol = caller.policies?.[tblDef.id];
    const allowedByPolicy = caller.role === 'admin' || Boolean(pol?.visible);
    if (!allowedByPolicy) continue;
    const set = colsByTable.get(key) || new Set<string>();
    for (const c of tblDef.columns) {
      const access = caller.role === 'admin' ? 'allow' : pol?.columns?.[c.name] || 'deny';
      if (access !== 'deny' && isValidSqlIdentifier(c.name)) {
        set.add(c.name);
      }
    }
    colsByTable.set(key, set);
  }

  const seenMetricIds = new Set<string>();
  const metrics: AuthorizedMetricDef[] = [];

  for (const m of snap.mappings) {
    const termId = String(m.term_id || m.target_term || '').trim();
    if (!termId || seenMetricIds.has(termId)) continue;
    const term = termsById.get(termId);
    const hasAgg = Boolean(String(m.aggregation_semantics || '').trim());
    const isMetricType = String(term?.type || '').toLowerCase() === 'metric';
    if (!isMetricType && !hasAgg) continue;

    const tbl = String(m.table || '').trim();
    const col = String(m.column || '').trim();
    if (!isSafeTableRef(tbl) || !isValidSqlIdentifier(col)) continue;

    const agg = normalizeAggregation(m.aggregation_semantics, col);
    const tblCols = colsByTable.get(tbl.toLowerCase()) || new Set<string>();
    const dims = Array.from(tblCols).sort();
    const rawFormula = String(term?.formula || m.derived_formula || m.formula || '').trim();
    const derivedFormula = rawFormula ? validateDerivedFormula(rawFormula, tblCols) : null;
    const rawTimeCol = String(m.time_column || term?.time_column || '').trim();
    const timeCol =
      rawTimeCol && dims.some((d) => d.toLowerCase() === rawTimeCol.toLowerCase())
        ? dims.find((d) => d.toLowerCase() === rawTimeCol.toLowerCase())
        : undefined;

    const boundConstraints: string[] = [];
    const defaultFilters: string[] = [];
    const rawCols = rawColsByTable.get(tbl.toLowerCase()) || tblCols;
    const rawColsLower = new Set(Array.from(rawCols).map((c) => c.toLowerCase()));
    for (const c of snap.constraints) {
      const tgt = String(c.target || '').trim();
      if (tgt !== termId) continue;
      boundConstraints.push(String(c.id || c.description || ''));
      const sqlFlt = String(c.sql_filter || c.default_where || '').trim();
      if (sqlFlt && SAFE_SIMPLE_FILTER_RE.test(sqlFlt)) {
        // Validate against raw schema columns so mandatory business filters are NEVER
        // silently dropped when a non-admin role hides the filter column.
        const fltCol = sqlFlt.split(/\s+/)[0].toLowerCase();
        if (rawColsLower.has(fltCol)) {
          defaultFilters.push(sqlFlt);
        }
      }
    }

    seenMetricIds.add(termId);
    metrics.push({
      id: termId,
      name: String(term?.name || termId),
      definition: String(term?.definition || ''),
      aliases: Array.isArray(term?.aliases) ? term!.aliases.map(String) : [],
      table: tbl,
      column: col,
      aggregation: derivedFormula || agg,
      derived_formula: derivedFormula || undefined,
      time_column: timeCol,
      bound_constraints: boundConstraints.filter(Boolean),
      default_filters: defaultFilters,
      grain: String(m.grain || ''),
      dimensions: dims,
    });
  }

  metrics.sort((a, b) => a.id.localeCompare(b.id));
  return {
    version: snap.version,
    metrics,
    hidden_items_for_caller: snap.hidden_items_for_caller,
  };
}

function appendMetricAuditLog(entry: {
  caller: ServerUserRecord;
  authMethod: AuthMethod;
  question: string;
  sql: string;
  targetTables: string[];
  delegationEnabled: boolean;
  decision: 'allow' | 'filtered' | 'deny';
  httpStatus: 200 | 403;
  returnedRows: number;
  summary: string;
}) {
  try {
    const state = loadState();
    const rec: AuditLogEntry = {
      id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
      userName: entry.caller.name,
      delegationUid: entry.caller.delegationUid,
      role: entry.caller.role,
      authMethod: entry.authMethod,
      targetTables: entry.targetTables,
      question: entry.question,
      sql: entry.sql,
      delegationEnabled: entry.delegationEnabled,
      decision: entry.decision,
      httpStatus: entry.httpStatus,
      returnedRows: entry.returnedRows,
      summary: entry.summary,
      isBaseline: false,
    };
    state.auditLogs = [rec, ...state.auditLogs].slice(0, 200);
    saveState(state);
  } catch {
    // Do not block query result if audit persistence fails
  }
}

function formatTimeBucket(rawVal: unknown, grain: MetricTimeGrain): string {
  const s = String(rawVal ?? '').trim();
  if (!s) return 'unknown';
  const d = new Date(s.replace(' ', 'T'));
  if (Number.isNaN(d.getTime())) return s;
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  if (grain === 'year') return `${y}-01-01`;
  if (grain === 'quarter') {
    const qm = String(Math.floor(d.getUTCMonth() / 3) * 3 + 1).padStart(2, '0');
    return `${y}-${qm}-01`;
  }
  if (grain === 'month') return `${y}-${m}-01`;
  if (grain === 'week') {
    const tmp = new Date(Date.UTC(y, d.getUTCMonth(), d.getUTCDate()));
    const dow = tmp.getUTCDay() || 7;
    tmp.setUTCDate(tmp.getUTCDate() - dow + 1);
    return tmp.toISOString().slice(0, 10);
  }
  return `${y}-${m}-${day}`;
}

function evalSimplePredicate(row: Record<string, unknown>, expr: string): boolean {
  const cleaned = expr.trim().replace(/^\(|\)$/g, '').trim();
  if (!cleaned) return true;
  const inMatch = cleaned.match(/^([a-zA-Z_][a-zA-Z0-9_]*)\s+IN\s*\((.+)\)$/i);
  if (inMatch) {
    const key = Object.keys(row).find((k) => k.toLowerCase() === inMatch[1].toLowerCase());
    if (!key) return false;
    const rawVal = row[key];
    const items = inMatch[2]
      .split(',')
      .map((s) => s.trim().replace(/^'|'$/g, '').replace(/''/g, "'"));
    return items.some((it) => String(rawVal ?? '') === it);
  }
  const m = cleaned.match(/^([a-zA-Z_][a-zA-Z0-9_]*)\s*(=|!=|<>|>=|<=|>|<)\s*(.+)$/);
  if (!m) return true;
  const key = Object.keys(row).find((k) => k.toLowerCase() === m[1].toLowerCase());
  if (!key) return false;
  const op = m[2];
  const rawRhs = m[3].trim().replace(/^'|'$/g, '').replace(/''/g, "'");
  const lhsVal = row[key];
  const lNum = Number(lhsVal);
  const rNum = Number(rawRhs);
  const numeric = Number.isFinite(lNum) && Number.isFinite(rNum) && rawRhs !== '';
  if (op === '=') return numeric ? lNum === rNum : String(lhsVal ?? '') === rawRhs;
  if (op === '!=' || op === '<>') return numeric ? lNum !== rNum : String(lhsVal ?? '') !== rawRhs;
  if (op === '>') return numeric ? lNum > rNum : String(lhsVal ?? '') > rawRhs;
  if (op === '>=') return numeric ? lNum >= rNum : String(lhsVal ?? '') >= rawRhs;
  if (op === '<') return numeric ? lNum < rNum : String(lhsVal ?? '') < rawRhs;
  if (op === '<=') return numeric ? lNum <= rNum : String(lhsVal ?? '') <= rawRhs;
  return true;
}

function evalAggregateCall(fn: string, argRaw: string, rows: Record<string, unknown>[]): number {
  const upperFn = fn.toUpperCase();
  const isDistinct = /^\s*DISTINCT\s+/i.test(argRaw);
  const colExpr = argRaw.replace(/^\s*DISTINCT\s+/i, '').trim();
  if (upperFn === 'COUNT') {
    if (colExpr === '*') return rows.length;
    const vals = rows
      .map((r) => {
        const k = Object.keys(r).find((x) => x.toLowerCase() === colExpr.toLowerCase());
        return k ? r[k] : undefined;
      })
      .filter((v) => v !== undefined && v !== null && v !== '');
    return isDistinct ? new Set(vals.map(String)).size : vals.length;
  }
  const nums = rows
    .map((r) => {
      const k = Object.keys(r).find((x) => x.toLowerCase() === colExpr.toLowerCase());
      const v = k ? Number(r[k]) : NaN;
      return Number.isFinite(v) ? v : null;
    })
    .filter((v): v is number => v !== null);
  if (nums.length === 0) return 0;
  const effective = isDistinct ? Array.from(new Set(nums)) : nums;
  if (upperFn === 'SUM') return effective.reduce((a, b) => a + b, 0);
  if (upperFn === 'AVG') return effective.reduce((a, b) => a + b, 0) / effective.length;
  if (upperFn === 'MIN') return Math.min(...effective);
  if (upperFn === 'MAX') return Math.max(...effective);
  return 0;
}

/**
 * Safe recursive-descent arithmetic evaluator for pre-validated derived metric expressions.
 * Zero eval() / new Function().
 */
function evalSafeMetricFormula(expr: string, rows: Record<string, unknown>[]): number | null {
  // Replace aggregate calls with numeric literals computed from rows
  const replaced = expr.replace(
    /\b(SUM|AVG|COUNT|MIN|MAX)\s*\(\s*([^()]+?)\s*\)/gi,
    (_m, fn: string, arg: string) => String(evalAggregateCall(fn, arg, rows))
  );
  // Tokenize numbers, operators, parens, commas, NULLIF, COALESCE, ABS, ROUND
  const tokens: string[] = [];
  const tokRe = /\s*([A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|[+\-*/(),])\s*/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  while ((match = tokRe.exec(replaced)) !== null) {
    if (match.index !== lastIdx) return null;
    tokens.push(match[1]);
    lastIdx = tokRe.lastIndex;
  }
  if (lastIdx !== replaced.length) return null;

  let pos = 0;
  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];

  const parseExpr = (): number | null => {
    let left = parseTerm();
    if (left === null) return null;
    while (peek() === '+' || peek() === '-') {
      const op = consume();
      const right = parseTerm();
      if (right === null) return null;
      left = op === '+' ? left + right : left - right;
    }
    return left;
  };
  const parseTerm = (): number | null => {
    let left = parseFactor();
    if (left === null) return null;
    while (peek() === '*' || peek() === '/') {
      const op = consume();
      const right = parseFactor();
      if (right === null) return null;
      if (op === '/') left = right === 0 || !Number.isFinite(right) ? NaN : left / right;
      else left = left * right;
    }
    return left;
  };
  const parseFactor = (): number | null => {
    const tk = peek();
    if (!tk) return null;
    if (tk === '-') {
      consume();
      const v = parseFactor();
      return v === null ? null : -v;
    }
    if (tk === '(') {
      consume();
      const v = parseExpr();
      if (consume() !== ')') return null;
      return v;
    }
    if (/^\d+(?:\.\d+)?$/.test(tk)) {
      consume();
      return Number(tk);
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(tk)) {
      const fn = consume().toUpperCase();
      if (consume() !== '(') return null;
      const args: (number | null)[] = [];
      if (peek() !== ')') {
        while (true) {
          args.push(parseExpr());
          if (peek() === ',') consume();
          else break;
        }
      }
      if (consume() !== ')') return null;
      if (fn === 'NULLIF' && args.length === 2) {
        if (args[0] === null || args[1] === null) return null;
        return args[0] === args[1] ? NaN : args[0];
      }
      if (fn === 'COALESCE' && args.length >= 1) {
        for (const a of args) {
          if (a !== null && Number.isFinite(a)) return a;
        }
        return 0;
      }
      if (fn === 'ABS' && args.length === 1 && args[0] !== null) return Math.abs(args[0]);
      if (fn === 'ROUND' && args.length >= 1 && args[0] !== null) {
        const digits = args[1] !== undefined && args[1] !== null && Number.isFinite(args[1]) ? Math.round(args[1]) : 0;
        const p = 10 ** Math.max(0, Math.min(digits, 6));
        return Math.round(args[0] * p) / p;
      }
      return null;
    }
    return null;
  };
  const out = parseExpr();
  if (pos !== tokens.length || out === null) return null;
  return Number.isFinite(out) ? Number(out.toFixed(4)) : null;
}

export function evaluateLocalMetricOnBaseline(params: {
  metric: AuthorizedMetricDef;
  caller: ServerUserRecord;
  groupCols: string[];
  timeGrain: MetricTimeGrain | null;
  whereClauses: string[];
  limit: number;
  baselineRows?: Record<string, unknown>[];
}): {
  columns: string[];
  rows: Record<string, unknown>[];
  appliedRowFilters: string[];
} | null {
  const tblDef = ONTOLOGY_TABLES.find(
    (t) =>
      t.fullName.toLowerCase() === params.metric.table.toLowerCase() ||
      t.tableName.toLowerCase() === params.metric.table.toLowerCase()
  );
  const sourceRows = params.baselineRows ?? tblDef?.rows;
  if (!sourceRows) return null;

  const polKey = tblDef?.id || params.metric.table.toLowerCase().replace(/[^a-z0-9_]+/g, '_');
  const pol = params.caller.policies?.[polKey] || params.caller.policies?.[params.metric.table];
  const appliedRowFilters: string[] = [];
  let filteredRows: Record<string, unknown>[] = [...sourceRows];
  if (params.caller.role !== 'admin' && pol?.rowRule && pol.rowRule.values.length > 0) {
    const { column, operator, values } = pol.rowRule;
    const escaped = values.map((v) => `'${String(v).replace(/'/g, "''")}'`);
    const pred =
      operator === 'IN' ? `${column} IN (${escaped.join(', ')})` : `${column} = ${escaped[0]}`;
    appliedRowFilters.push(pred);
    filteredRows = filteredRows.filter((r) => evalSimplePredicate(r, pred));
  }
  for (const wc of params.whereClauses) {
    filteredRows = filteredRows.filter((r) => evalSimplePredicate(r, wc));
  }

  const buckets = new Map<string, { dims: Record<string, unknown>; rows: Record<string, unknown>[] }>();
  for (const row of filteredRows) {
    const dims: Record<string, unknown> = {};
    if (params.timeGrain && params.metric.time_column) {
      const tk = Object.keys(row).find(
        (k) => k.toLowerCase() === params.metric.time_column!.toLowerCase()
      );
      dims.time_bucket = formatTimeBucket(tk ? row[tk] : '', params.timeGrain);
    }
    for (const gc of params.groupCols) {
      const k = Object.keys(row).find((x) => x.toLowerCase() === gc.toLowerCase());
      dims[gc] = k ? row[k] : null;
    }
    const key = JSON.stringify(dims);
    const cur = buckets.get(key) || { dims, rows: [] };
    cur.rows.push(row);
    buckets.set(key, cur);
  }
  if (buckets.size === 0 && params.groupCols.length === 0 && !params.timeGrain) {
    buckets.set('{}', { dims: {}, rows: [] });
  }

  const valueAlias = `${params.metric.column}_value`;
  const columns = [
    ...(params.timeGrain && params.metric.time_column ? ['time_bucket'] : []),
    ...params.groupCols,
    valueAlias,
  ];
  const outRows: Record<string, unknown>[] = [];
  for (const bucket of buckets.values()) {
    const val = evalSafeMetricFormula(params.metric.aggregation, bucket.rows);
    outRows.push({ ...bucket.dims, [valueAlias]: val });
  }
  if (params.groupCols.length > 0 || params.timeGrain) {
    outRows.sort((a, b) => Number(b[valueAlias] ?? 0) - Number(a[valueAlias] ?? 0));
  }
  return {
    columns,
    rows: outRows.slice(0, params.limit),
    appliedRowFilters,
  };
}

export async function executeDeterministicMetricQuery(
  input: MetricQueryInput,
  caller: ServerUserRecord,
  options: {
    hideDeniedColumns: boolean;
    disableSensitiveSamples: boolean;
    blockSelectStar: boolean;
    authMethod?: AuthMethod;
    enableJdbcDelegation?: boolean;
  }
) {
  const { version, metrics } = listAuthorizedMetrics(caller, options);
  const metricKey = String(input.metric_id || '').trim().toLowerCase();
  if (!metricKey) {
    const err = new Error('缺少 metric_id 参数。') as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const metric = metrics.find(
    (m) =>
      m.id.toLowerCase() === metricKey ||
      m.name.toLowerCase() === metricKey ||
      m.aliases.some((a) => a.toLowerCase() === metricKey)
  );
  if (!metric) {
    const err = new Error(
      `未找到当前账号有权限访问的指标 "${input.metric_id}"。请先调用 list_metrics 查看可用指标。`
    ) as Error & { status?: number };
    err.status = 404;
    throw err;
  }

  const allowedDims = new Map(metric.dimensions.map((d) => [d.toLowerCase(), d]));
  const groupCols: string[] = [];
  for (const rawDim of input.group_by || []) {
    const dKey = String(rawDim || '').trim().toLowerCase();
    if (!dKey) continue;
    const matched = allowedDims.get(dKey);
    if (!matched || !isValidSqlIdentifier(matched)) {
      const err = new Error(
        `分组字段 "${rawDim}" 未授权或不存在于表 ${metric.table} 中。`
      ) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    if (!groupCols.includes(matched)) groupCols.push(matched);
  }

  const whereClauses: string[] = [];
  for (const flt of input.filters || []) {
    const cKey = String(flt?.column || '').trim().toLowerCase();
    const matchedCol = allowedDims.get(cKey);
    if (!matchedCol || !isValidSqlIdentifier(matchedCol)) {
      const err = new Error(
        `过滤字段 "${flt?.column}" 未授权或不存在于表 ${metric.table} 中。`
      ) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const op = String(flt?.operator || '=').trim().toUpperCase() as MetricFilterOperator;
    if (!ALLOWED_OPS.has(op)) {
      const err = new Error(`不支持的过滤操作符: ${op}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }
    if (op === 'IN') {
      const vals = Array.isArray(flt.value) ? flt.value : [flt.value];
      const cleaned = vals
        .map((v) => String(v ?? '').trim())
        .filter((v) => v.length > 0)
        .slice(0, 50);
      if (cleaned.length === 0) continue;
      whereClauses.push(`${matchedCol} IN (${cleaned.map(formatSqlLiteral).join(', ')})`);
    } else {
      const scalar = Array.isArray(flt.value) ? flt.value[0] : flt.value;
      if (scalar === undefined || scalar === null || String(scalar).trim() === '') continue;
      whereClauses.push(`${matchedCol} ${op} ${formatSqlLiteral(scalar)}`);
    }
  }

  // Automatically inject validated default constraint filters bound to this metric
  for (const df of metric.default_filters) {
    if (!whereClauses.includes(df)) {
      whereClauses.push(df);
    }
  }

  const timeGrain =
    input.time_grain && ALLOWED_TIME_GRAINS.has(input.time_grain) ? input.time_grain : null;
  const selectExprs: string[] = [];
  const groupExprs: string[] = [];
  if (timeGrain && metric.time_column) {
    const bucketExpr = `DATE_TRUNC('${timeGrain}', ${metric.time_column})`;
    selectExprs.push(`${bucketExpr} AS time_bucket`);
    groupExprs.push(bucketExpr);
  }
  for (const gc of groupCols) {
    selectExprs.push(gc);
    groupExprs.push(gc);
  }
  const valueAlias = `${metric.column}_value`;
  selectExprs.push(`${metric.aggregation} AS ${valueAlias}`);

  const limit = Math.max(1, Math.min(Number(input.limit || 50), 100));
  const parts = [`SELECT ${selectExprs.join(', ')}`, `FROM ${metric.table}`];
  if (whereClauses.length > 0) {
    parts.push(`WHERE ${whereClauses.join(' AND ')}`);
  }
  if (groupExprs.length > 0) {
    parts.push(`GROUP BY ${groupExprs.join(', ')}`);
    parts.push(`ORDER BY ${valueAlias} DESC`);
  }
  parts.push(`LIMIT ${limit}`);
  const compiledSql = parts.join(' ');

  const authMethod: AuthMethod = options.authMethod || 'mcp_oauth_bearer';
  const delegationEnabled = options.enableJdbcDelegation !== false;
  const question =
    String(input.question || '').trim() ||
    `指标查询: ${metric.name}${groupCols.length ? `（按 ${groupCols.join(', ')} 分组）` : ''}`;

  if (isBaselineTable(metric.table)) {
    const state = loadState();
    const trace = evaluateMcpRequest({
      user: caller,
      authMethod,
      question,
      sql: compiledSql,
      tables: ONTOLOGY_TABLES,
      options: {
        ...state.simulatorOptions,
        enableMetadataPrefilter: options.hideDeniedColumns,
        disableSensitiveSamples: options.disableSensitiveSamples,
        blockSelectStar: options.blockSelectStar,
        enableJdbcDelegation: delegationEnabled,
      },
    });
    appendMetricAuditLog({
      caller,
      authMethod,
      question,
      sql: trace.effectiveSql || compiledSql,
      targetTables: trace.referencedTables,
      delegationEnabled: trace.delegationEnabled,
      decision: trace.decision,
      httpStatus: trace.httpStatus,
      returnedRows: trace.resultRows.length,
      summary: `query_metric (${metric.id} · local_policy_engine) · ${trace.decisionReason}`,
    });
    if (trace.decision === 'deny') {
      const err = new Error(trace.decisionReason) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const localComputed = evaluateLocalMetricOnBaseline({
      metric,
      caller,
      groupCols,
      timeGrain,
      whereClauses,
      limit,
    });
    const outCols = localComputed ? localComputed.columns : trace.resultColumns;
    const outRows = localComputed ? localComputed.rows : trace.resultRows;
    const rowFilters = localComputed
      ? Array.from(new Set([...trace.appliedRowFilters, ...localComputed.appliedRowFilters]))
      : trace.appliedRowFilters;
    return {
      metric: { id: metric.id, name: metric.name, aggregation: metric.aggregation, table: metric.table },
      compiled_sql: compiledSql,
      executed_sql: trace.effectiveSql,
      columns: outCols,
      rows: outRows,
      row_count: outRows.length,
      masked_columns: trace.maskedColumns,
      applied_row_filters: rowFilters,
      applied_default_filters: metric.default_filters,
      referenced_tables: trace.referencedTables,
      truncated: false,
      provenance: {
        ontology_version: version,
        execution_backend: 'local_policy_engine',
        metric_id: metric.id,
        aggregation: metric.aggregation,
        row_count: outRows.length,
        truncated: false,
        masked_columns: trace.maskedColumns,
        applied_row_filters: rowFilters,
        applied_default_filters: metric.default_filters,
        referenced_tables: trace.referencedTables,
      },
    };
  }

  if (!isPgEnvConfigured()) {
    appendMetricAuditLog({
      caller,
      authMethod,
      question,
      sql: compiledSql,
      targetTables: [metric.table],
      delegationEnabled,
      decision: 'filtered',
      httpStatus: 200,
      returnedRows: 0,
      summary: `query_metric (${metric.id} · sql_only) · 已生成确定性 SQL，待配置 PG_ONTOLOGY_URL`,
    });
    return {
      metric: { id: metric.id, name: metric.name, aggregation: metric.aggregation, table: metric.table },
      compiled_sql: compiledSql,
      executed_sql: compiledSql,
      columns: [],
      rows: [],
      row_count: 0,
      masked_columns: [],
      applied_row_filters: [],
      referenced_tables: [metric.table],
      truncated: false,
      provenance: {
        ontology_version: version,
        execution_backend: 'sql_only',
        metric_id: metric.id,
        aggregation: metric.aggregation,
        row_count: 0,
        truncated: false,
        masked_columns: [],
        applied_row_filters: [],
        referenced_tables: [metric.table],
      },
    };
  }

  const pgRes = await executeGuardedPostgresQuery(compiledSql, caller, {
    blockSelectStar: options.blockSelectStar,
    maxRows: limit,
  });
  const isFiltered =
    pgRes.masked_columns.length > 0 || pgRes.applied_row_filters.length > 0;
  appendMetricAuditLog({
    caller,
    authMethod,
    question,
    sql: pgRes.executed_sql || compiledSql,
    targetTables: pgRes.referenced_tables,
    delegationEnabled,
    decision: isFiltered ? 'filtered' : 'allow',
    httpStatus: 200,
    returnedRows: pgRes.row_count,
    summary: `query_metric (${metric.id} · postgres_live) · 返回 ${pgRes.row_count} 行`,
  });
  return {
    metric: { id: metric.id, name: metric.name, aggregation: metric.aggregation, table: metric.table },
    compiled_sql: compiledSql,
    ...pgRes,
    provenance: {
      ontology_version: version,
      execution_backend: 'postgres_live',
      metric_id: metric.id,
      aggregation: metric.aggregation,
      row_count: pgRes.row_count,
      truncated: pgRes.truncated,
      masked_columns: pgRes.masked_columns,
      applied_row_filters: pgRes.applied_row_filters,
      referenced_tables: pgRes.referenced_tables,
    },
  };
}

export interface MetricProjectionInput {
  metric_id: string;
  traverse?: AboxTraverseInput[];
  group_by?: AboxGroupByInput[];
  filters?: AboxFilterInput[];
  limit?: number;
  dialect?: AboxSqlDialect;
  applyLifecycleFilter?: boolean;
}

/**
 * Compile an authorized metric definition through the unified ABox Projection engine.
 * Supports cross-object traversals (including inferred inverse_of/property_chain relations),
 * mandatory TBox sql_filter injection, optional lifecycle filtering, and 1:N fan-out warnings.
 */
export function compileMetricProjection(
  caller: ServerUserRecord,
  input: MetricProjectionInput,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean }
): { metric: AuthorizedMetricDef; projection: CompiledAboxProjection; version: string } {
  const { version, metrics } = listAuthorizedMetrics(caller, options);
  const metricKey = String(input.metric_id || '').trim().toLowerCase();
  const metric = metrics.find(
    (m) =>
      m.id.toLowerCase() === metricKey ||
      m.name.toLowerCase() === metricKey ||
      m.aliases.some((a) => a.toLowerCase() === metricKey)
  );
  if (!metric) {
    const err = new Error(`未找到或无权访问指标: ${input.metric_id}`) as Error & { status?: number };
    err.status = 404;
    throw err;
  }

  const snap = getLocalWorkspaceSnapshot(caller, options);
  const rawSnap = exportRawVersion(snap.version);
  const graph = compileOntologyGraph({
    terms: snap.terms,
    mappings: snap.mappings,
    relations: snap.relations,
    constraints: snap.constraints,
  });

  // Resolve owning ObjectType for the metric's physical table
  const metricTableLow = metric.table.toLowerCase();
  let ownerObjId = '';
  for (const obj of graph.objectTypes.values()) {
    if (
      obj.canonicalTable.toLowerCase() === metricTableLow ||
      obj.sourceTables.some((t) => t.toLowerCase() === metricTableLow)
    ) {
      ownerObjId = obj.id;
      break;
    }
  }
  if (!ownerObjId) {
    const err = new Error(`指标 ${metric.id} 所在表 ${metric.table} 尚未关联到任何业务对象`) as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const aggMatch = metric.aggregation.match(SAFE_AGG_RE);
  const aggFn = (aggMatch ? aggMatch[1].toUpperCase() : 'SUM') as AboxAggFn;
  const aggCol = aggMatch ? aggMatch[3] : metric.column;

  const projection = compileObjectProjection(
    {
      terms: snap.terms,
      mappings: snap.mappings,
      relations: snap.relations,
      constraints: snap.constraints,
    },
    {
      objectId: ownerObjId,
      traverse: input.traverse,
      groupBy: input.group_by,
      filters: input.filters,
      aggregates: [
        {
          function: aggFn,
          property: aggCol,
          objectId: ownerObjId,
          alias: `${metric.column}_value`,
        },
      ],
      limit: input.limit ?? 50,
      dialect: input.dialect ?? 'postgres',
      applyLifecycleFilter: input.applyLifecycleFilter,
    },
    { rawConstraints: rawSnap.constraints || [] }
  );

  return { metric, projection, version };
}

