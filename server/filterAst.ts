import { tokenizeSql } from './sqlLineage.ts';

export type FilterAstDialect = 'postgres' | 'pyformat' | 'sqlite';

export type FilterAstCompareOp = '=' | '!=' | '<>' | '>' | '>=' | '<' | '<=';

export type FilterAstScalar = string | number | boolean;

export type FilterAstNode =
  | {
      kind: 'compare';
      table?: string;
      column: string;
      operator: FilterAstCompareOp;
      value: FilterAstScalar;
    }
  | {
      kind: 'in';
      table?: string;
      column: string;
      negate?: boolean;
      values: FilterAstScalar[];
    }
  | {
      kind: 'null_check';
      table?: string;
      column: string;
      isNull: boolean;
    }
  | {
      kind: 'and' | 'or';
      items: FilterAstNode[];
    }
  | {
      kind: 'not';
      item: FilterAstNode;
    };

export interface CompiledFilterAst {
  sql: string;
  params: unknown[];
  columns: string[];
}

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ALLOWED_COMPARE_OPS = new Set<FilterAstCompareOp>(['=', '!=', '<>', '>', '>=', '<', '<=']);
const MAX_AST_DEPTH = 6;
const MAX_AST_NODES = 32;
const MAX_IN_VALUES = 100;
const MAX_FILTER_STRING_LEN = 512;

function quoteIdent(part: string): string {
  if (!SAFE_IDENT_RE.test(part)) {
    throw new Error(`非法过滤约束标识符: ${part}`);
  }
  return `"${part}"`;
}

function unquoteSqlString(raw: string): string {
  if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
    return raw.slice(1, -1).replace(/''/g, "'");
  }
  return raw;
}

function isScalar(v: unknown): v is FilterAstScalar {
  if (typeof v === 'string') return v.length <= 256;
  if (typeof v === 'number') return Number.isFinite(v);
  if (typeof v === 'boolean') return true;
  return false;
}

function normalizeIdent(raw: unknown, field: string): string {
  const s = String(raw || '').trim();
  if (!SAFE_IDENT_RE.test(s)) {
    throw new Error(`非法过滤约束${field}: ${s || '<empty>'}`);
  }
  return s;
}

/**
 * Strictly validate an externally supplied or serialized FilterAstNode tree.
 */
export function validateFilterAst(raw: unknown, depth = 0, counter = { nodes: 0 }): FilterAstNode {
  if (depth > MAX_AST_DEPTH) {
    throw new Error(`过滤约束 AST 嵌套深度超出上限 (${MAX_AST_DEPTH})`);
  }
  counter.nodes += 1;
  if (counter.nodes > MAX_AST_NODES) {
    throw new Error(`过滤约束 AST 节点数超出上限 (${MAX_AST_NODES})`);
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('过滤约束 AST 节点必须是对象');
  }
  const obj = raw as Record<string, unknown>;
  const kind = String(obj.kind || '').trim().toLowerCase();

  if (kind === 'and' || kind === 'or') {
    if (!Array.isArray(obj.items) || obj.items.length === 0 || obj.items.length > MAX_AST_NODES) {
      throw new Error(`逻辑约束 ${kind} 必须包含非空 items 数组`);
    }
    return {
      kind,
      items: obj.items.map((it) => validateFilterAst(it, depth + 1, counter)),
    };
  }

  if (kind === 'not') {
    return {
      kind: 'not',
      item: validateFilterAst(obj.item, depth + 1, counter),
    };
  }

  if (kind === 'compare') {
    const column = normalizeIdent(obj.column, '列名');
    const table = obj.table ? normalizeIdent(obj.table, '表名') : undefined;
    const op = String(obj.operator || '').trim() as FilterAstCompareOp;
    if (!ALLOWED_COMPARE_OPS.has(op)) {
      throw new Error(`不支持的过滤约束操作符: ${op}`);
    }
    if (!isScalar(obj.value)) {
      throw new Error(`过滤约束字段 ${column} 的比较值必须是标量字面量`);
    }
    return {
      kind: 'compare',
      ...(table ? { table } : {}),
      column,
      operator: op,
      value: obj.value,
    };
  }

  if (kind === 'in') {
    const column = normalizeIdent(obj.column, '列名');
    const table = obj.table ? normalizeIdent(obj.table, '表名') : undefined;
    if (!Array.isArray(obj.values) || obj.values.length === 0 || obj.values.length > MAX_IN_VALUES) {
      throw new Error(`过滤约束字段 ${column} 的 IN 列表必须是 1..${MAX_IN_VALUES} 项数组`);
    }
    if (!obj.values.every(isScalar)) {
      throw new Error(`过滤约束字段 ${column} 的 IN 列表只能包含标量字面量`);
    }
    return {
      kind: 'in',
      ...(table ? { table } : {}),
      column,
      ...(obj.negate ? { negate: true } : {}),
      values: obj.values,
    };
  }

  if (kind === 'null_check') {
    const column = normalizeIdent(obj.column, '列名');
    const table = obj.table ? normalizeIdent(obj.table, '表名') : undefined;
    if (typeof obj.isNull !== 'boolean') {
      throw new Error(`过滤约束字段 ${column} 的 isNull 必须是布尔值`);
    }
    return {
      kind: 'null_check',
      ...(table ? { table } : {}),
      column,
      isNull: obj.isNull,
    };
  }

  throw new Error(`不支持的过滤约束 AST 节点类型: ${kind || '<empty>'}`);
}

/**
 * Strict fail-closed whitelist parser for legacy `sql_filter` / `default_where` strings.
 * Reuses `tokenizeSql` and ONLY accepts:
 *   - AND / OR / NOT / parentheses
 *   - col (= | != | <> | > | >= | < | <=) literal
 *   - col [NOT] IN (literal, ...)
 *   - col IS [NOT] NULL
 * Rejects semicolons, comments, subqueries, functions, arithmetic, and arbitrary SQL.
 */
export function parseSimpleConstraintSqlToAst(rawSql: string): FilterAstNode {
  const src = String(rawSql || '').trim();
  if (!src) {
    throw new Error('过滤约束 SQL 不能为空');
  }
  if (src.length > MAX_FILTER_STRING_LEN) {
    throw new Error(`过滤约束 SQL 长度超出上限 (${MAX_FILTER_STRING_LEN})`);
  }
  if (/[;]|--|\/\*/.test(src)) {
    throw new Error('拒绝包含分号或注释的过滤约束 SQL');
  }

  const tokens = tokenizeSql(src);
  if (tokens.length === 0) {
    throw new Error('过滤约束 SQL 无法解析');
  }

  let pos = 0;
  let nodeCount = 0;
  const bump = () => {
    nodeCount += 1;
    if (nodeCount > MAX_AST_NODES) {
      throw new Error(`过滤约束表达式复杂度超出上限 (${MAX_AST_NODES})`);
    }
  };
  const peek = (offset = 0) => tokens[pos + offset];
  const isKw = (tok: (typeof tokens)[number] | undefined, kw: string) =>
    Boolean(tok && tok.type === 'ident' && !tok.quoted && tok.value.toLowerCase() === kw);
  const consume = () => tokens[pos++];

  const parseLiteral = (): FilterAstScalar => {
    const tk = peek();
    if (!tk) throw new Error('过滤约束缺少字面量值');
    if (tk.type === 'string') {
      consume();
      return unquoteSqlString(tk.value);
    }
    if (tk.type === 'op' && tk.value === '-' && peek(1)?.type === 'number') {
      consume();
      const numTk = consume();
      const num = -Number(numTk.value);
      if (!Number.isFinite(num)) throw new Error(`非法数值字面量: -${numTk.value}`);
      return num;
    }
    if (tk.type === 'number') {
      consume();
      const num = Number(tk.value);
      if (!Number.isFinite(num)) throw new Error(`非法数值字面量: ${tk.value}`);
      return num;
    }
    if (isKw(tk, 'true')) {
      consume();
      return true;
    }
    if (isKw(tk, 'false')) {
      consume();
      return false;
    }
    throw new Error(`过滤约束仅允许字面量右值，拒绝 token: ${tk.value}`);
  };

  const parseColumnRef = (): { table?: string; column: string } => {
    const first = peek();
    if (!first || first.type !== 'ident' || !SAFE_IDENT_RE.test(first.value)) {
      throw new Error(`过滤约束仅允许合法列名，拒绝 token: ${first?.value || '<eof>'}`);
    }
    const reserved = new Set(['select', 'from', 'where', 'union', 'exists', 'and', 'or', 'not', 'true', 'false', 'null']);
    if (!first.quoted && reserved.has(first.value.toLowerCase())) {
      throw new Error(`过滤约束拒绝关键字作为列名: ${first.value}`);
    }
    consume();
    if (peek()?.type === 'lparen') {
      throw new Error(`过滤约束禁止函数调用: ${first.value}()`);
    }
    if (peek()?.type === 'dot') {
      consume();
      const colTk = peek();
      if (!colTk || colTk.type !== 'ident' || !SAFE_IDENT_RE.test(colTk.value)) {
        throw new Error(`过滤约束限定列名非法: ${colTk?.value || '<eof>'}`);
      }
      consume();
      if (peek()?.type === 'lparen') {
        throw new Error(`过滤约束禁止函数调用: ${first.value}.${colTk.value}()`);
      }
      if (peek()?.type === 'dot') {
        throw new Error('过滤约束仅支持 column 或 table.column');
      }
      return { table: first.value, column: colTk.value };
    }
    return { column: first.value };
  };

  const parseAtom = (depth: number): FilterAstNode => {
    if (depth > MAX_AST_DEPTH) {
      throw new Error(`过滤约束括号/逻辑嵌套深度超出上限 (${MAX_AST_DEPTH})`);
    }
    const tk = peek();
    if (!tk) throw new Error('过滤约束表达式意外结束');

    if (tk.type === 'lparen') {
      consume();
      if (isKw(peek(), 'select') || isKw(peek(), 'with')) {
        throw new Error('过滤约束禁止子查询');
      }
      const inner = parseOr(depth + 1);
      const close = consume();
      if (!close || close.type !== 'rparen') {
        throw new Error('过滤约束缺少右括号');
      }
      return inner;
    }

    const col = parseColumnRef();
    const next = peek();
    if (!next) {
      throw new Error(`过滤约束列 ${col.column} 缺少操作符`);
    }

    if (isKw(next, 'is')) {
      consume();
      let isNull = true;
      if (isKw(peek(), 'not')) {
        consume();
        isNull = false;
      }
      if (!isKw(peek(), 'null')) {
        throw new Error(`过滤约束 IS 后仅支持 [NOT] NULL`);
      }
      consume();
      bump();
      return { kind: 'null_check', ...col, isNull };
    }

    let negateIn = false;
    if (isKw(next, 'not') && isKw(peek(1), 'in')) {
      consume();
      negateIn = true;
    }
    if (isKw(peek(), 'in')) {
      consume();
      const lp = consume();
      if (!lp || lp.type !== 'lparen') {
        throw new Error('过滤约束 IN 后必须跟左括号');
      }
      if (isKw(peek(), 'select') || isKw(peek(), 'with')) {
        throw new Error('过滤约束 IN 禁止子查询');
      }
      const values: FilterAstScalar[] = [];
      values.push(parseLiteral());
      while (peek()?.type === 'comma') {
        consume();
        if (values.length >= MAX_IN_VALUES) {
          throw new Error(`过滤约束 IN 列表超出上限 (${MAX_IN_VALUES})`);
        }
        values.push(parseLiteral());
      }
      const rp = consume();
      if (!rp || rp.type !== 'rparen') {
        throw new Error('过滤约束 IN 缺少右括号');
      }
      bump();
      return {
        kind: 'in',
        ...col,
        ...(negateIn ? { negate: true } : {}),
        values,
      };
    }

    if (next.type === 'op' && ALLOWED_COMPARE_OPS.has(next.value as FilterAstCompareOp)) {
      consume();
      const value = parseLiteral();
      bump();
      return {
        kind: 'compare',
        ...col,
        operator: next.value as FilterAstCompareOp,
        value,
      };
    }

    throw new Error(`过滤约束不支持的操作符或表达式: ${next.value}`);
  };

  const parseNot = (depth: number): FilterAstNode => {
    if (isKw(peek(), 'not')) {
      consume();
      bump();
      return { kind: 'not', item: parseNot(depth + 1) };
    }
    return parseAtom(depth);
  };

  const parseAnd = (depth: number): FilterAstNode => {
    const items: FilterAstNode[] = [parseNot(depth)];
    while (isKw(peek(), 'and')) {
      consume();
      items.push(parseNot(depth));
    }
    if (items.length === 1) return items[0];
    bump();
    return { kind: 'and', items };
  };

  const parseOr = (depth: number): FilterAstNode => {
    const items: FilterAstNode[] = [parseAnd(depth)];
    while (isKw(peek(), 'or')) {
      consume();
      items.push(parseAnd(depth));
    }
    if (items.length === 1) return items[0];
    bump();
    return { kind: 'or', items };
  };

  const ast = parseOr(0);
  if (pos !== tokens.length) {
    throw new Error(`过滤约束存在未识别的多余片段: ${tokens[pos].value}`);
  }
  return ast;
}

/**
 * Resolve a constraint record into a validated structured AST.
 * Prefers explicit `filter_ast` over legacy `sql_filter` / `default_where`.
 */
export function resolveConstraintFilterAst(constraint: Record<string, unknown>): FilterAstNode | null {
  if (constraint.filter_ast !== undefined && constraint.filter_ast !== null) {
    return validateFilterAst(constraint.filter_ast);
  }
  const rawSql = String(constraint.sql_filter || constraint.default_where || '').trim();
  if (!rawSql) return null;
  return parseSimpleConstraintSqlToAst(rawSql);
}

/**
 * Compile a validated FilterAstNode into parameterized dialect-aware SQL.
 * If `tableAlias` is provided, every leaf column reference is qualified with that alias.
 * If `stripTableQualifier` is true (e.g. inside a single-table RLS CTE), omits qualifier.
 */
export function compileFilterAst(
  node: FilterAstNode,
  options: {
    dialect: FilterAstDialect;
    paramOffset?: number;
    tableAlias?: string;
    stripTableQualifier?: boolean;
  }
): CompiledFilterAst {
  const params: unknown[] = [];
  const columns = new Set<string>();
  const offset = options.paramOffset ?? 0;

  const placeholder = () => {
    if (options.dialect === 'postgres') return `$${offset + params.length}`;
    if (options.dialect === 'pyformat') return '%s';
    return '?';
  };

  const qualCol = (n: { table?: string; column: string }) => {
    columns.add(n.column.toLowerCase());
    const colSql = quoteIdent(n.column);
    if (options.stripTableQualifier) return colSql;
    if (options.tableAlias) {
      return `${quoteIdent(options.tableAlias)}.${colSql}`;
    }
    if (n.table) {
      return `${quoteIdent(n.table)}.${colSql}`;
    }
    return colSql;
  };

  const render = (cur: FilterAstNode): string => {
    if (cur.kind === 'and' || cur.kind === 'or') {
      if (cur.items.length === 1) return render(cur.items[0]);
      const joiner = cur.kind === 'and' ? ' AND ' : ' OR ';
      return cur.items.map((it) => `(${render(it)})`).join(joiner);
    }
    if (cur.kind === 'not') {
      return `NOT (${render(cur.item)})`;
    }
    if (cur.kind === 'null_check') {
      return `${qualCol(cur)} ${cur.isNull ? 'IS NULL' : 'IS NOT NULL'}`;
    }
    if (cur.kind === 'in') {
      const colSql = qualCol(cur);
      const phs: string[] = [];
      for (const v of cur.values) {
        params.push(v);
        phs.push(placeholder());
      }
      return `${colSql} ${cur.negate ? 'NOT IN' : 'IN'} (${phs.join(', ')})`;
    }
    if (cur.kind === 'compare') {
      const colSql = qualCol(cur);
      params.push(cur.value);
      return `${colSql} ${cur.operator} ${placeholder()}`;
    }
    throw new Error(`Unsupported filter AST node kind`);
  };

  const sql = render(node);
  return { sql, params, columns: Array.from(columns) };
}
