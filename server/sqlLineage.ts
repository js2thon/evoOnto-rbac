/**
 * Pure, dependency-free SQL tokenizer, complexity guard, and projection-lineage analyzer.
 * Prevents masking/ACL bypasses via column aliases (e.g. `SELECT mobile AS contact`),
 * expressions (`CONCAT(mobile, '')`, `CASE WHEN ... END`, `COALESCE(...)`, `CAST(...)`),
 * aggregates (`MIN(mobile)`), subqueries, and multi-table JOINs.
 */

export interface SqlColumnRef {
  qualifier: string | null;
  column: string;
}

export interface SqlProjection {
  /** Normalized lowercase output column name (explicit alias, implicit alias, or bare column name). */
  outputName: string;
  /** Original raw expression text before alias. */
  rawExpr: string;
  /** All source column references appearing inside this projection expression. */
  sourceCols: SqlColumnRef[];
  /** True when the projection wraps source columns in functions, operators, CASE, casts, or aggregates. */
  isDerived: boolean;
}

export interface SqlLineageAnalysis {
  projections: SqlProjection[];
  /** All column references appearing anywhere in the SQL (SELECT, WHERE, ON, GROUP BY, HAVING, ORDER BY). */
  allColumnRefs: SqlColumnRef[];
  /** Explicit output aliases (lowercase) that are NOT source columns. */
  outputAliases: Set<string>;
  /** Complexity metrics for DoS / expensive-query protection. */
  joinCount: number;
  maxSubqueryDepth: number;
  selectClauseCount: number;
  /** True if any non-COUNT(*) star projection was found. */
  hasSelectStar: boolean;
}

const SQL_KEYWORDS_AND_FUNCTIONS = new Set([
  'select', 'distinct', 'all', 'from', 'where', 'group', 'by', 'having', 'order', 'asc', 'desc',
  'nulls', 'first', 'last', 'limit', 'offset', 'fetch', 'next', 'rows', 'only', 'join', 'inner',
  'left', 'right', 'full', 'outer', 'cross', 'natural', 'on', 'using', 'union', 'intersect',
  'except', 'with', 'recursive', 'as', 'and', 'or', 'not', 'is', 'null', 'true', 'false', 'in',
  'exists', 'between', 'like', 'ilike', 'similar', 'to', 'case', 'when', 'then', 'else', 'end',
  'cast', 'extract', 'substring', 'position', 'overlay', 'trim', 'both', 'leading', 'trailing',
  'over', 'partition', 'window', 'range', 'preceding', 'following', 'current', 'row', 'unbounded',
  'filter', 'within', 'lateral', 'values', 'default', 'distinct', 'collate', 'at', 'time', 'zone',
  'interval', 'day', 'month', 'year', 'hour', 'minute', 'second', 'epoch', 'boolean', 'bool',
  'text', 'varchar', 'char', 'character', 'varying', 'int', 'int2', 'int4', 'int8', 'integer',
  'bigint', 'smallint', 'numeric', 'decimal', 'real', 'double', 'precision', 'float', 'date',
  'timestamp', 'timestamptz', 'json', 'jsonb', 'uuid', 'bytea',
  // Common scalar/aggregate functions
  'count', 'sum', 'avg', 'min', 'max', 'coalesce', 'nullif', 'greatest', 'least', 'concat',
  'concat_ws', 'lower', 'upper', 'initcap', 'length', 'char_length', 'octet_length', 'substr',
  'replace', 'regexp_replace', 'split_part', 'btrim', 'ltrim', 'rtrim', 'lpad', 'rpad', 'left',
  'right', 'round', 'floor', 'ceil', 'ceiling', 'abs', 'mod', 'power', 'sqrt', 'now',
  'current_date', 'current_timestamp', 'current_time', 'date_trunc', 'date_part', 'age',
  'to_char', 'to_date', 'to_number', 'to_timestamp', 'md5', 'sha256', 'digest', 'encode',
  'row_number', 'rank', 'dense_rank', 'ntile', 'lag', 'lead', 'first_value', 'last_value',
  'array_agg', 'string_agg', 'json_agg', 'jsonb_agg', 'json_build_object', 'jsonb_build_object',
  'ifnull', 'nvl', 'iff', 'generate_series',
]);

interface Token {
  type: 'ident' | 'dot' | 'comma' | 'lparen' | 'rparen' | 'star' | 'op' | 'string' | 'number' | 'semi';
  value: string;
  start: number;
  end: number;
  quoted?: boolean;
}

export function tokenizeSql(sql: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = sql.length;

  while (i < n) {
    const ch = sql[i];

    // Whitespace
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Line comment --
    if (ch === '-' && sql[i + 1] === '-') {
      i += 2;
      while (i < n && sql[i] !== '\n') i += 1;
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && sql[i + 1] === '*') {
      i += 2;
      while (i < n && !(sql[i] === '*' && sql[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }

    // Single-quoted string literal
    if (ch === "'") {
      const start = i;
      i += 1;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ type: 'string', value: sql.slice(start, i), start, end: i });
      continue;
    }

    // Double-quoted or backtick-quoted identifier
    if (ch === '"' || ch === '`') {
      const quote = ch;
      const start = i;
      i += 1;
      let val = '';
      while (i < n) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          val += quote;
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          i += 1;
          break;
        }
        val += sql[i];
        i += 1;
      }
      tokens.push({ type: 'ident', value: val, start, end: i, quoted: true });
      continue;
    }

    // Punctuation
    if (ch === '.') {
      tokens.push({ type: 'dot', value: '.', start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === ',') {
      tokens.push({ type: 'comma', value: ',', start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'lparen', value: '(', start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'rparen', value: ')', start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === '*') {
      tokens.push({ type: 'star', value: '*', start: i, end: i + 1 });
      i += 1;
      continue;
    }
    if (ch === ';') {
      tokens.push({ type: 'semi', value: ';', start: i, end: i + 1 });
      i += 1;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < n && /[0-9._]/.test(sql[i])) i += 1;
      tokens.push({ type: 'number', value: sql.slice(start, i), start, end: i });
      continue;
    }

    // Unquoted identifier / keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_$]/.test(sql[i])) i += 1;
      tokens.push({ type: 'ident', value: sql.slice(start, i), start, end: i, quoted: false });
      continue;
    }

    // Operators (multi-char like ::, ||, <>, !=, <=, >=)
    const two = sql.slice(i, i + 2);
    if (['::', '||', '<>', '!=', '<=', '>=', '->'].includes(two)) {
      tokens.push({ type: 'op', value: two, start: i, end: i + 2 });
      i += 2;
      continue;
    }
    tokens.push({ type: 'op', value: ch, start: i, end: i + 1 });
    i += 1;
  }

  return tokens;
}

function isKeyword(tok: Token | undefined, kw: string): boolean {
  return Boolean(tok && tok.type === 'ident' && !tok.quoted && tok.value.toLowerCase() === kw);
}

function extractColumnRefsFromTokens(tokens: Token[], startIdx: number, endIdx: number): SqlColumnRef[] {
  const refs: SqlColumnRef[] = [];
  let i = startIdx;

  while (i < endIdx) {
    const tok = tokens[i];
    if (tok.type === 'ident') {
      const low = tok.value.toLowerCase();

      // Skip Postgres type cast RHS after `::` (e.g. `::text`, `::varchar`)
      if (i > startIdx && tokens[i - 1].type === 'op' && tokens[i - 1].value === '::') {
        i += 1;
        continue;
      }

      // Handle qualified reference: a.b or schema.table.col
      if (tokens[i + 1]?.type === 'dot') {
        const parts: string[] = [low];
        let j = i + 1;
        while (j < endIdx && tokens[j].type === 'dot') {
          const next = tokens[j + 1];
          if (next && next.type === 'ident') {
            parts.push(next.value.toLowerCase());
            j += 2;
          } else if (next && next.type === 'star') {
            parts.push('*');
            j += 2;
            break;
          } else {
            j += 1;
            break;
          }
        }
        const col = parts[parts.length - 1];
        if (col && col !== '*' && !(tokens[j]?.type === 'lparen')) {
          const qualifier = parts.length >= 2 ? parts[parts.length - 2] : null;
          refs.push({ qualifier, column: col });
        }
        i = j;
        continue;
      }

      // Skip function calls: ident followed by `(`
      if (tokens[i + 1]?.type === 'lparen') {
        i += 1;
        continue;
      }

      // Skip explicit SQL keywords/functions unless quoted identifier
      if (!tok.quoted && SQL_KEYWORDS_AND_FUNCTIONS.has(low)) {
        i += 1;
        continue;
      }

      // Skip explicit alias target right after AS
      if (i > startIdx && isKeyword(tokens[i - 1], 'as')) {
        i += 1;
        continue;
      }

      refs.push({ qualifier: null, column: low });
    }
    i += 1;
  }

  return refs;
}

function splitTopLevelCommas(tokens: Token[], startIdx: number, endIdx: number): Array<[number, number]> {
  const items: Array<[number, number]> = [];
  let depth = 0;
  let itemStart = startIdx;

  for (let i = startIdx; i < endIdx; i += 1) {
    const t = tokens[i];
    if (t.type === 'lparen') depth += 1;
    else if (t.type === 'rparen') depth = Math.max(0, depth - 1);
    else if (t.type === 'comma' && depth === 0) {
      if (i > itemStart) items.push([itemStart, i]);
      itemStart = i + 1;
    }
  }
  if (endIdx > itemStart) items.push([itemStart, endIdx]);
  return items;
}

function parseSingleProjection(sql: string, tokens: Token[], startIdx: number, endIdx: number): SqlProjection | null {
  if (startIdx >= endIdx) return null;

  // Strip optional leading DISTINCT / ALL
  let exprStart = startIdx;
  if (isKeyword(tokens[exprStart], 'distinct') || isKeyword(tokens[exprStart], 'all')) {
    exprStart += 1;
  }
  if (exprStart >= endIdx) return null;

  // Detect explicit `AS alias` or implicit trailing `ident` alias at depth 0
  let exprEnd = endIdx;
  let alias: string | null = null;

  let depth = 0;
  let lastAsIdx = -1;
  for (let i = exprStart; i < endIdx; i += 1) {
    const t = tokens[i];
    if (t.type === 'lparen') depth += 1;
    else if (t.type === 'rparen') depth = Math.max(0, depth - 1);
    else if (depth === 0 && isKeyword(t, 'as')) {
      lastAsIdx = i;
    }
  }

  if (lastAsIdx !== -1 && lastAsIdx + 1 === endIdx - 1 && tokens[endIdx - 1].type === 'ident') {
    alias = tokens[endIdx - 1].value.toLowerCase();
    exprEnd = lastAsIdx;
  } else if (endIdx - exprStart >= 2) {
    const lastTok = tokens[endIdx - 1];
    const prevTok = tokens[endIdx - 2];
    const prevIsEndable =
      prevTok.type === 'rparen' ||
      prevTok.type === 'string' ||
      prevTok.type === 'number' ||
      (prevTok.type === 'ident' && !SQL_KEYWORDS_AND_FUNCTIONS.has(prevTok.value.toLowerCase())) ||
      isKeyword(prevTok, 'end') ||
      isKeyword(prevTok, 'null') ||
      isKeyword(prevTok, 'true') ||
      isKeyword(prevTok, 'false');
    if (
      lastTok.type === 'ident' &&
      !SQL_KEYWORDS_AND_FUNCTIONS.has(lastTok.value.toLowerCase()) &&
      prevIsEndable &&
      prevTok.type !== 'dot'
    ) {
      alias = lastTok.value.toLowerCase();
      exprEnd = endIdx - 1;
    }
  }

  const exprTokens = tokens.slice(exprStart, exprEnd);
  const rawExpr = sql.slice(tokens[exprStart].start, tokens[exprEnd - 1].end).trim();
  const sourceCols = extractColumnRefsFromTokens(tokens, exprStart, exprEnd);

  // Determine whether this is a direct column pass-through (`col` or `tbl.col`) or derived expression
  const isSimpleCol =
    (exprTokens.length === 1 && exprTokens[0].type === 'ident') ||
    (exprTokens.length === 3 &&
      exprTokens[0].type === 'ident' &&
      exprTokens[1].type === 'dot' &&
      exprTokens[2].type === 'ident') ||
    (exprTokens.length === 5 &&
      exprTokens[0].type === 'ident' &&
      exprTokens[1].type === 'dot' &&
      exprTokens[2].type === 'ident' &&
      exprTokens[3].type === 'dot' &&
      exprTokens[4].type === 'ident');

  let outputName = alias || '';
  if (!outputName) {
    if (isSimpleCol && sourceCols.length === 1) {
      outputName = sourceCols[0].column;
    } else if (exprTokens.length >= 2 && exprTokens[0].type === 'ident' && exprTokens[1].type === 'lparen') {
      // Postgres default column name for simple aggregate/function calls (e.g., min(mobile) -> min)
      outputName = exprTokens[0].value.toLowerCase();
    } else {
      outputName = rawExpr.toLowerCase();
    }
  }

  return {
    outputName,
    rawExpr,
    sourceCols,
    isDerived: !isSimpleCol,
  };
}

function findClauseEnd(tokens: Token[], startIdx: number): number {
  let depth = 0;
  for (let i = startIdx; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === 'lparen') depth += 1;
    else if (t.type === 'rparen') {
      if (depth === 0) return i;
      depth -= 1;
    } else if (depth === 0) {
      if (
        isKeyword(t, 'from') ||
        isKeyword(t, 'where') ||
        isKeyword(t, 'group') ||
        isKeyword(t, 'having') ||
        isKeyword(t, 'order') ||
        isKeyword(t, 'limit') ||
        isKeyword(t, 'union') ||
        isKeyword(t, 'intersect') ||
        isKeyword(t, 'except') ||
        t.type === 'semi'
      ) {
        return i;
      }
    }
  }
  return tokens.length;
}

/**
 * Finds the outermost main SELECT (after any WITH CTE definitions) for projection lineage mapping.
 */
function findMainSelectRange(tokens: Token[]): [number, number] | null {
  let depth = 0;
  let i = 0;
  // Walk at depth 0; after WITH cte AS (...), the first depth-0 SELECT is the main query projection
  while (i < tokens.length) {
    const t = tokens[i];
    if (t.type === 'lparen') depth += 1;
    else if (t.type === 'rparen') depth = Math.max(0, depth - 1);
    else if (depth === 0 && isKeyword(t, 'select')) {
      const end = findClauseEnd(tokens, i + 1);
      return [i + 1, end];
    }
    i += 1;
  }
  return null;
}

export function analyzeSqlLineage(sql: string): SqlLineageAnalysis {
  const tokens = tokenizeSql(sql);

  let joinCount = 0;
  let selectClauseCount = 0;
  let maxSubqueryDepth = 0;
  let parenDepth = 0;
  const selectDepthStack: number[] = [];
  let hasSelectStar = false;

  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === 'lparen') {
      parenDepth += 1;
      if (isKeyword(tokens[i + 1], 'select') || isKeyword(tokens[i + 1], 'with')) {
        selectDepthStack.push(parenDepth);
        if (selectDepthStack.length > maxSubqueryDepth) {
          maxSubqueryDepth = selectDepthStack.length;
        }
      }
    } else if (t.type === 'rparen') {
      if (selectDepthStack.length > 0 && selectDepthStack[selectDepthStack.length - 1] === parenDepth) {
        selectDepthStack.pop();
      }
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (isKeyword(t, 'join')) {
      joinCount += 1;
    } else if (isKeyword(t, 'select')) {
      selectClauseCount += 1;
      // Check for SELECT * / SELECT t.* (excluding COUNT(*))
      const clauseEnd = findClauseEnd(tokens, i + 1);
      let d = 0;
      for (let j = i + 1; j < clauseEnd; j += 1) {
        const jt = tokens[j];
        if (jt.type === 'lparen') d += 1;
        else if (jt.type === 'rparen') d = Math.max(0, d - 1);
        else if (jt.type === 'star' && d === 0) {
          const prev = tokens[j - 1];
          const next = tokens[j + 1];
          const isMul =
            prev &&
            next &&
            (prev.type === 'number' || prev.type === 'ident' || prev.type === 'rparen') &&
            (next.type === 'number' || next.type === 'ident' || next.type === 'lparen') &&
            !isKeyword(prev, 'select') &&
            !isKeyword(prev, 'distinct');
          if (!isMul) {
            hasSelectStar = true;
          }
        }
      }
    }
  }

  // Extract main query projections for output masking lineage
  const projections: SqlProjection[] = [];
  const outputAliases = new Set<string>();
  const mainRange = findMainSelectRange(tokens);
  if (mainRange) {
    const items = splitTopLevelCommas(tokens, mainRange[0], mainRange[1]);
    for (const [s, e] of items) {
      const proj = parseSingleProjection(sql, tokens, s, e);
      if (proj) {
        projections.push(proj);
        if (proj.outputName && proj.sourceCols.every((sc) => sc.column !== proj.outputName)) {
          outputAliases.add(proj.outputName);
        }
      }
    }
  }

  // Also extract projections from ALL inner SELECTs (e.g. CTEs/subqueries) so aliases inside CTEs resolve accurately!
  const cteProjectionsByCol = new Map<string, SqlColumnRef[]>();
  for (let i = 0; i < tokens.length; i += 1) {
    if (!isKeyword(tokens[i], 'select')) continue;
    if (mainRange && i + 1 === mainRange[0]) continue;
    const end = findClauseEnd(tokens, i + 1);
    const items = splitTopLevelCommas(tokens, i + 1, end);
    for (const [s, e] of items) {
      const proj = parseSingleProjection(sql, tokens, s, e);
      if (proj && proj.outputName && proj.sourceCols.length > 0) {
        const prev = cteProjectionsByCol.get(proj.outputName) || [];
        prev.push(...proj.sourceCols);
        cteProjectionsByCol.set(proj.outputName, prev);
      }
    }
  }

  // Propagate CTE/subquery column lineage transitively up into main query projections!
  for (const proj of projections) {
    const expanded: SqlColumnRef[] = [...proj.sourceCols];
    const seen = new Set(expanded.map((r) => `${r.qualifier || ''}.${r.column}`));
    const queue = [...proj.sourceCols];
    let guard = 0;
    while (queue.length > 0 && guard < 32) {
      guard += 1;
      const cur = queue.shift()!;
      const upstream = cteProjectionsByCol.get(cur.column);
      if (!upstream) continue;
      for (const up of upstream) {
        const key = `${up.qualifier || ''}.${up.column}`;
        if (!seen.has(key)) {
          seen.add(key);
          expanded.push(up);
          queue.push(up);
          proj.isDerived = proj.isDerived || up.column !== proj.outputName;
        }
      }
    }
    proj.sourceCols = expanded;
  }

  // Collect ALL column references across the entire query (excluding table names after FROM/JOIN and aliases)
  const allColumnRefs: SqlColumnRef[] = [];
  const seenRefs = new Set<string>();
  const addRef = (ref: SqlColumnRef) => {
    const key = `${ref.qualifier || ''}.${ref.column}`;
    if (!seenRefs.has(key)) {
      seenRefs.add(key);
      allColumnRefs.push(ref);
    }
  };

  for (const p of projections) {
    for (const sc of p.sourceCols) addRef(sc);
  }

  // Also scan WHERE, ON, GROUP BY, HAVING, ORDER BY clauses across every SELECT
  const clauseKeywords = new Set(['where', 'on', 'having', 'group', 'order']);
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type !== 'ident' || t.quoted) continue;
    const kw = t.value.toLowerCase();
    if (!clauseKeywords.has(kw)) continue;
    let start = i + 1;
    if ((kw === 'group' || kw === 'order') && isKeyword(tokens[start], 'by')) {
      start += 1;
    }
    // Walk until next top-level clause keyword at same depth
    let d = 0;
    let end = start;
    while (end < tokens.length) {
      const et = tokens[end];
      if (et.type === 'lparen') d += 1;
      else if (et.type === 'rparen') {
        if (d === 0) break;
        d -= 1;
      } else if (
        d === 0 &&
        (isKeyword(et, 'from') ||
          isKeyword(et, 'where') ||
          isKeyword(et, 'group') ||
          isKeyword(et, 'having') ||
          isKeyword(et, 'order') ||
          isKeyword(et, 'limit') ||
          isKeyword(et, 'union') ||
          isKeyword(et, 'intersect') ||
          isKeyword(et, 'except') ||
          isKeyword(et, 'join') ||
          isKeyword(et, 'left') ||
          isKeyword(et, 'right') ||
          isKeyword(et, 'inner') ||
          isKeyword(et, 'full') ||
          isKeyword(et, 'cross') ||
          et.type === 'semi')
      ) {
        break;
      }
      end += 1;
    }
    for (const ref of extractColumnRefsFromTokens(tokens, start, end)) {
      // Ignore pure output aliases in ORDER BY / GROUP BY (e.g. `ORDER BY contact`)
      if ((kw === 'order' || kw === 'group') && !ref.qualifier && outputAliases.has(ref.column)) {
        continue;
      }
      addRef(ref);
    }
  }

  return {
    projections,
    allColumnRefs,
    outputAliases,
    joinCount,
    maxSubqueryDepth,
    selectClauseCount,
    hasSelectStar,
  };
}
