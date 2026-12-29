import { clampQueryBudget, type QueryBudget } from './aboxCache.ts';

export type AboxFilterOp = '=' | '!=' | '>' | '>=' | '<' | '<=' | 'IN' | 'LIKE';
export type AboxSqlDialect = 'postgres' | 'pyformat' | 'sqlite';
export type AboxAggFn = 'COUNT' | 'SUM' | 'AVG' | 'MIN' | 'MAX';

export interface AboxFilterInput {
  property: string;
  objectId?: string;
  operator: AboxFilterOp;
  value: unknown;
}

export interface AboxTraverseInput {
  fromObjectId?: string;
  relationId?: string;
  targetObjectId?: string;
  properties?: string[];
  joinType?: 'LEFT' | 'INNER';
}

export interface AboxOrderByInput {
  property: string;
  objectId?: string;
  direction?: 'ASC' | 'DESC';
}

export interface AboxAggregateInput {
  function: AboxAggFn;
  property?: string;
  objectId?: string;
  alias?: string;
}

export interface AboxGroupByInput {
  property: string;
  objectId?: string;
}

export interface AboxProjectRequest {
  objectId: string;
  properties?: string[];
  filters?: AboxFilterInput[];
  traverse?: AboxTraverseInput[];
  aggregates?: AboxAggregateInput[];
  groupBy?: AboxGroupByInput[];
  orderBy?: AboxOrderByInput[];
  limit?: number;
  budget?: Partial<QueryBudget>;
  dialect?: AboxSqlDialect;
}

export interface AboxRecordsInput {
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
}

export interface AppliedTrustedConstraint {
  id: string;
  table?: string;
  sql_filter: string;
  scope?: string;
}

export interface CompiledAboxProjection {
  objectId: string;
  objectName: string;
  canonicalTable: string;
  dialect: AboxSqlDialect;
  sql: string;
  guardSql: string;
  displaySql: string;
  params: unknown[];
  selectedProjections: {
    alias: string;
    objectId: string;
    termId: string;
    table: string;
    column: string;
    aggregate?: AboxAggFn;
  }[];
  joins: {
    relationId: string;
    relationType: string;
    cardinality?: string;
    sourceObjectId: string;
    targetObjectId: string;
    targetTable: string;
    viaTable?: string;
    joinType: 'LEFT' | 'INNER';
    on: string;
  }[];
  appliedConstraints: AppliedTrustedConstraint[];
  estimatedJoins: number;
  limit: number;
  budget: QueryBudget;
}

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ALLOWED_OPS = new Set<AboxFilterOp>(['=', '!=', '>', '>=', '<', '<=', 'IN', 'LIKE']);
const ALLOWED_AGG_FNS = new Set<AboxAggFn>(['COUNT', 'SUM', 'AVG', 'MIN', 'MAX']);
const UNSAFE_CONSTRAINT_RE = /[;]|--|\/\*|\b(union|drop|delete|insert|update|alter|create|grant|revoke|exec|pg_sleep|pg_read_file)\b/i;

function quoteIdent(part: string): string {
  if (!SAFE_IDENT_RE.test(part)) {
    throw new Error(`非法 SQL 标识符: ${part}`);
  }
  return `"${part}"`;
}

function quoteTable(fullTable: string): string {
  const parts = String(fullTable || '').trim().split('.').filter(Boolean);
  if (parts.length === 0 || parts.length > 2) {
    throw new Error(`非法物理表名: ${fullTable}`);
  }
  return parts.map(quoteIdent).join('.');
}

function safeSlug(v: string): string {
  return String(v || '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'col';
}

function findObjectTerm(terms: Record<string, unknown>[], query: string): Record<string, unknown> | undefined {
  const q = String(query || '').trim();
  const ql = q.toLowerCase();
  return (
    terms.find((t) => String(t.id || '').toLowerCase() === ql) ||
    terms.find((t) => String(t.type || '').toLowerCase() === 'entity' && String(t.name || '').toLowerCase() === ql) ||
    terms.find(
      (t) =>
        String(t.type || '').toLowerCase() === 'entity' &&
        Array.isArray(t.aliases) &&
        t.aliases.some((a) => String(a).toLowerCase() === ql)
    )
  );
}

interface ResolvedProperty {
  termId: string;
  name: string;
  table: string;
  column: string;
}

function resolveObjectProperties(
  objTerm: Record<string, unknown>,
  records: AboxRecordsInput
): ResolvedProperty[] {
  const objId = String(objTerm.id || '');
  const propTermIds = new Set(
    records.relations
      .filter(
        (r) =>
          String(r.relation_type || '').toLowerCase() === 'has_property' &&
          String(r.source || '') === objId
      )
      .map((r) => String(r.target || ''))
  );
  const termById = new Map(records.terms.map((t) => [String(t.id || ''), t]));
  const canonical = String(objTerm.canonical_table || '').trim().toLowerCase();

  const out: ResolvedProperty[] = [];
  const seen = new Set<string>();
  for (const m of records.mappings) {
    const tid = String(m.term_id || m.target_term || '');
    const tbl = String(m.table || '').trim();
    const col = String(m.column || '').trim();
    if (!tbl || !col) continue;
    const isLinked = propTermIds.has(tid) || (canonical && tbl.toLowerCase() === canonical);
    if (!isLinked) continue;
    const key = `${tid}|${col.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const term = termById.get(tid);
    out.push({
      termId: tid,
      name: String(term?.name || col),
      table: tbl,
      column: col,
    });
  }
  return out;
}

function matchProperty(props: ResolvedProperty[], ref: string): ResolvedProperty | undefined {
  const q = String(ref || '').trim().toLowerCase();
  return (
    props.find((p) => p.column.toLowerCase() === q) ||
    props.find((p) => p.termId.toLowerCase() === q) ||
    props.find((p) => p.name.toLowerCase() === q)
  );
}

/**
 * Compile a mapping-driven object-level ABox projection into parameterized read-only SQL.
 * Supports:
 * - Multi-hop object traversals (fromObjectId -> targetObjectId, 1:1, N:1, 1:N, N:M via_table)
 * - Cross-object parameterized filters & ordering
 * - Declarative metric aggregations (COUNT/SUM/AVG/MIN/MAX + GROUP BY)
 * - Tightly scoped mandatory TBox sql_filter constraints separated into sql vs guardSql
 * - Dialect-aware parameterization (postgres ANY($N::text[]), pyformat %s, sqlite ?)
 */
export function compileObjectProjection(
  records: AboxRecordsInput,
  request: AboxProjectRequest,
  options: { rawConstraints?: Record<string, unknown>[] } = {}
): CompiledAboxProjection {
  const dialect: AboxSqlDialect =
    request.dialect === 'pyformat' || request.dialect === 'sqlite' ? request.dialect : 'postgres';
  const budget = clampQueryBudget(request.budget);
  const limit = Math.max(1, Math.min(Math.floor(Number(request.limit ?? 50)), budget.maxRows));

  const rootObj = findObjectTerm(records.terms, request.objectId);
  if (!rootObj) {
    const err = new Error(`未找到或无权访问业务对象: ${request.objectId}`) as Error & { status?: number };
    err.status = 404;
    throw err;
  }
  const rootId = String(rootObj.id || '');
  const rootProps = resolveObjectProperties(rootObj, records);
  const rootTable = String(rootObj.canonical_table || rootProps[0]?.table || '').trim();
  if (!rootTable) {
    const err = new Error(`业务对象 ${rootId} 缺少物理表映射（canonical_table）`) as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const rootAlias = 't0';
  let aliasSeq = 1;
  const params: unknown[] = [];
  const selectParts: string[] = [];
  const selectedProjections: CompiledAboxProjection['selectedProjections'] = [];
  const joins: CompiledAboxProjection['joins'] = [];
  const aliasByObjId = new Map<string, string>([[rootId, rootAlias]]);
  const propsByObjId = new Map<string, ResolvedProperty[]>([[rootId, rootProps]]);
  const tableByObjId = new Map<string, string>([[rootId, rootTable.toLowerCase()]]);
  const activeTables = new Set<string>([rootTable.toLowerCase()]);

  const hasAggregates = Array.isArray(request.aggregates) && request.aggregates.length > 0;
  const reqRootProps =
    Array.isArray(request.properties) && request.properties.length > 0
      ? request.properties
      : hasAggregates
        ? []
        : rootProps.slice(0, 20).map((p) => p.column);

  if (!hasAggregates && reqRootProps.length === 0) {
    const err = new Error(`业务对象 ${rootId} 没有可投影的授权字段`) as Error & { status?: number };
    err.status = 403;
    throw err;
  }

  const usedAliases = new Set<string>();
  const nextAlias = (raw: string): string => {
    let outAlias = safeSlug(raw);
    if (usedAliases.has(outAlias)) {
      outAlias = `${outAlias}_${aliasSeq++}`;
    }
    usedAliases.add(outAlias);
    return outAlias;
  };
  const addProjection = (
    alias: string,
    objId: string,
    termId: string,
    table: string,
    column: string,
    tableAlias: string
  ) => {
    const outAlias = nextAlias(alias);
    selectParts.push(`${tableAlias}.${quoteIdent(column)} AS ${quoteIdent(outAlias)}`);
    selectedProjections.push({ alias: outAlias, objectId: objId, termId, table, column });
  };

  for (const ref of reqRootProps) {
    const hit = matchProperty(rootProps, ref);
    if (!hit) {
      const err = new Error(`业务对象 ${rootId} 不存在或无权访问属性: ${ref}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    addProjection(hit.column, rootId, hit.termId, hit.table, hit.column, rootAlias);
  }

  // Handle relation traversals (supports multi-hop via fromObjectId!)
  let estimatedJoins = 0;
  for (const hop of request.traverse || []) {
    const fromObj = hop.fromObjectId ? findObjectTerm(records.terms, hop.fromObjectId) : rootObj;
    const fromId = fromObj ? String(fromObj.id || '') : '';
    const fromAlias = aliasByObjId.get(fromId);
    if (!fromObj || !fromAlias) {
      const err = new Error(`遍历起点对象未挂载或不可访问: ${hop.fromObjectId || rootId}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    const rel = records.relations.find((r) => {
      if (hop.relationId && String(r.id || '') === hop.relationId) {
        const s = String(r.source || '');
        const d = String(r.target || '');
        return s === fromId || d === fromId;
      }
      if (!hop.relationId && hop.targetObjectId) {
        const targetMatch = findObjectTerm(records.terms, hop.targetObjectId);
        const tgtId = targetMatch ? String(targetMatch.id || '') : hop.targetObjectId;
        const src = String(r.source || '');
        const dst = String(r.target || '');
        const rt = String(r.relation_type || '').toLowerCase();
        return rt !== 'has_property' && ((src === fromId && dst === tgtId) || (dst === fromId && src === tgtId));
      }
      return false;
    });
    if (!rel) {
      const err = new Error(`未找到或无权遍历关系: ${hop.relationId || hop.targetObjectId}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const relSrc = String(rel.source || '');
    const relDst = String(rel.target || '');
    const targetObjId = relSrc === fromId ? relDst : relSrc;
    const targetObj = findObjectTerm(records.terms, targetObjId);
    if (!targetObj) {
      const err = new Error(`目标业务对象不可访问: ${targetObjId}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const targetProps = resolveObjectProperties(targetObj, records);
    const targetTable = String(targetObj.canonical_table || targetProps[0]?.table || '').trim();
    if (!targetTable) {
      const err = new Error(`目标业务对象 ${targetObjId} 缺少物理表映射`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    const joinKeys = Array.isArray(rel.join_keys) ? (rel.join_keys as Record<string, string>[]) : [];
    const viaTable = String(rel.via_table || '').trim();
    const joinType: 'LEFT' | 'INNER' = hop.joinType === 'INNER' ? 'INNER' : 'LEFT';
    const hopCost = viaTable && joinKeys.length >= 2 ? 2 : 1;
    if (estimatedJoins + hopCost > budget.maxJoins) {
      const err = new Error(`查询预算超限：关联跳转总数超出上限 (${budget.maxJoins})`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    const tAlias = `t${aliasSeq++}`;
    let onClause = '';
    if (viaTable && joinKeys.length >= 2) {
      const bAlias = `b${aliasSeq++}`;
      const jkA = joinKeys[0];
      const jkB = joinKeys[1];
      const onA =
        relSrc === fromId
          ? `${fromAlias}.${quoteIdent(jkA.target_column)} = ${bAlias}.${quoteIdent(jkA.source_column)}`
          : `${fromAlias}.${quoteIdent(jkB.target_column)} = ${bAlias}.${quoteIdent(jkB.source_column)}`;
      const onB =
        relSrc === fromId
          ? `${bAlias}.${quoteIdent(jkB.source_column)} = ${tAlias}.${quoteIdent(jkB.target_column)}`
          : `${bAlias}.${quoteIdent(jkA.source_column)} = ${tAlias}.${quoteIdent(jkA.target_column)}`;
      joins.push({
        relationId: String(rel.id || ''),
        relationType: String(rel.relation_type || 'associated_with'),
        cardinality: rel.cardinality ? String(rel.cardinality) : 'N:M',
        sourceObjectId: fromId,
        targetObjectId: targetObjId,
        targetTable,
        viaTable,
        joinType,
        on: `${onA} | ${onB}`,
      });
      (joins[joins.length - 1] as Record<string, unknown>)._sql =
        `${joinType} JOIN ${quoteTable(viaTable)} ${bAlias} ON ${onA} ${joinType} JOIN ${quoteTable(targetTable)} ${tAlias} ON ${onB}`;
      onClause = `${onA} AND ${onB}`;
      activeTables.add(viaTable.toLowerCase());
      estimatedJoins += 2;
    } else if (joinKeys.length >= 1) {
      const jk = joinKeys[0];
      onClause =
        relSrc === fromId
          ? `${fromAlias}.${quoteIdent(jk.source_column)} = ${tAlias}.${quoteIdent(jk.target_column)}`
          : `${fromAlias}.${quoteIdent(jk.target_column)} = ${tAlias}.${quoteIdent(jk.source_column)}`;
      joins.push({
        relationId: String(rel.id || ''),
        relationType: String(rel.relation_type || 'belongs_to'),
        cardinality: rel.cardinality ? String(rel.cardinality) : undefined,
        sourceObjectId: fromId,
        targetObjectId: targetObjId,
        targetTable,
        joinType,
        on: onClause,
      });
      (joins[joins.length - 1] as Record<string, unknown>)._sql =
        `${joinType} JOIN ${quoteTable(targetTable)} ${tAlias} ON ${onClause}`;
      estimatedJoins += 1;
    } else {
      const err = new Error(`关系 ${rel.id} 缺少结构化 join_keys，无法安全编译为对象投影`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    aliasByObjId.set(targetObjId, tAlias);
    propsByObjId.set(targetObjId, targetProps);
    tableByObjId.set(targetObjId, targetTable.toLowerCase());
    activeTables.add(targetTable.toLowerCase());

    const reqHopProps =
      Array.isArray(hop.properties) && hop.properties.length > 0
        ? hop.properties
        : hasAggregates
          ? []
          : targetProps.slice(0, 6).map((p) => p.column);
    const tgtPrefix = safeSlug(String(targetObj.name || targetObjId)).slice(0, 16);
    for (const ref of reqHopProps) {
      const hit = matchProperty(targetProps, ref);
      if (!hit) {
        const err = new Error(`目标对象 ${targetObjId} 不存在或无权访问属性: ${ref}`) as Error & { status?: number };
        err.status = 403;
        throw err;
      }
      addProjection(`${tgtPrefix}_${hit.column}`, targetObjId, hit.termId, hit.table, hit.column, tAlias);
    }
  }

  const resolveRef = (propRef: string, objRef?: string): { objId: string; alias: string; prop: ResolvedProperty } => {
    const resolvedObj = objRef ? findObjectTerm(records.terms, objRef) : rootObj;
    const objId = resolvedObj ? String(resolvedObj.id || '') : '';
    const alias = aliasByObjId.get(objId);
    const props = propsByObjId.get(objId);
    if (!alias || !props) {
      const err = new Error(`引用的业务对象未挂载或无权访问: ${objRef || rootId}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const prop = matchProperty(props, propRef);
    if (!prop) {
      const err = new Error(`业务对象 ${objId} 不存在或无权访问属性: ${propRef}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    return { objId, alias, prop };
  };

  // GROUP BY & declarative aggregates
  const groupByParts: string[] = [];
  for (const gb of request.groupBy || []) {
    const r = resolveRef(gb.property, gb.objectId);
    const expr = `${r.alias}.${quoteIdent(r.prop.column)}`;
    groupByParts.push(expr);
    if (!selectedProjections.some((p) => p.objectId === r.objId && p.column.toLowerCase() === r.prop.column.toLowerCase())) {
      addProjection(r.prop.column, r.objId, r.prop.termId, r.prop.table, r.prop.column, r.alias);
    }
  }

  for (const agg of request.aggregates || []) {
    const fn = String(agg.function || '').toUpperCase() as AboxAggFn;
    if (!ALLOWED_AGG_FNS.has(fn)) {
      const err = new Error(`不支持的聚合函数: ${agg.function}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }
    if (fn === 'COUNT' && (!agg.property || agg.property === '*')) {
      const outAlias = nextAlias(agg.alias || 'row_count');
      selectParts.push(`COUNT(*) AS ${quoteIdent(outAlias)}`);
      selectedProjections.push({ alias: outAlias, objectId: rootId, termId: '', table: rootTable, column: '*', aggregate: fn });
    } else {
      const r = resolveRef(String(agg.property || ''), agg.objectId);
      const outAlias = nextAlias(agg.alias || `${fn.toLowerCase()}_${r.prop.column}`);
      selectParts.push(`${fn}(${r.alias}.${quoteIdent(r.prop.column)}) AS ${quoteIdent(outAlias)}`);
      selectedProjections.push({
        alias: outAlias,
        objectId: r.objId,
        termId: r.prop.termId,
        table: r.prop.table,
        column: r.prop.column,
        aggregate: fn,
      });
    }
  }

  // Parameterized WHERE filters (cross-object enabled)
  const userWhereClauses: string[] = [];
  for (const flt of request.filters || []) {
    const op = String(flt.operator || '=').toUpperCase() as AboxFilterOp;
    if (!ALLOWED_OPS.has(op)) {
      const err = new Error(`不支持的过滤操作符: ${flt.operator}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }
    const r = resolveRef(flt.property, flt.objectId);
    if (op === 'IN') {
      if (!Array.isArray(flt.value) || flt.value.length === 0 || flt.value.length > 100) {
        throw new Error(`IN 过滤值必须是 1..100 项数组`);
      }
      if (dialect === 'postgres') {
        params.push(flt.value.map((v) => String(v)));
        userWhereClauses.push(`${r.alias}.${quoteIdent(r.prop.column)}::text = ANY($${params.length}::text[])`);
      } else {
        const ph = dialect === 'pyformat' ? '%s' : '?';
        params.push(...flt.value.map((v) => String(v)));
        userWhereClauses.push(
          `${r.alias}.${quoteIdent(r.prop.column)} IN (${flt.value.map(() => ph).join(', ')})`
        );
      }
    } else {
      params.push(flt.value);
      const ph = dialect === 'postgres' ? `$${params.length}` : dialect === 'pyformat' ? '%s' : '?';
      userWhereClauses.push(`${r.alias}.${quoteIdent(r.prop.column)} ${op} ${ph}`);
    }
  }

  // Tightly scoped mandatory business constraints (sql_filter) from raw unfiltered ontology
  const constraintPool = options.rawConstraints ?? records.constraints;
  const activeObjIds = new Set(aliasByObjId.keys());
  const activeTermIds = new Set(selectedProjections.map((p) => p.termId).filter(Boolean));
  const appliedConstraints: AppliedTrustedConstraint[] = [];
  const constraintWhereClauses: string[] = [];

  for (const c of constraintPool) {
    const rawFilter = String(c.sql_filter || c.default_where || '').trim();
    if (!rawFilter) continue;
    const target = String(c.target || '').trim();
    const tblRaw = String(c.table || '').trim().toLowerCase();

    // Must explicitly match an active object/term OR an active physical table — never broadcast globally
    const matchesTarget = Boolean(target) && (activeObjIds.has(target) || activeTermIds.has(target));
    const matchesTable = Boolean(tblRaw) && activeTables.has(tblRaw);
    if (!matchesTarget && !matchesTable) continue;
    if (UNSAFE_CONSTRAINT_RE.test(rawFilter)) {
      const err = new Error(`拒绝不安全的强制过滤约束 (${String(c.id || 'unknown')}): ${rawFilter}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    // Infer table when only target is specified
    const inferredTable =
      tblRaw ||
      (target && tableByObjId.get(target)) ||
      (target && selectedProjections.find((p) => p.termId === target)?.table.toLowerCase()) ||
      rootTable.toLowerCase();

    appliedConstraints.push({
      id: String(c.id || ''),
      table: inferredTable,
      sql_filter: rawFilter,
      scope: c.scope ? String(c.scope) : undefined,
    });
    constraintWhereClauses.push(`(${rawFilter})`);
  }

  // ORDER BY (supports cross-object properties or aggregate aliases)
  const orderParts: string[] = [];
  for (const ob of request.orderBy || []) {
    const dir = String(ob.direction || 'ASC').toUpperCase() === 'DESC' ? 'DESC' : 'ASC';
    const aggAlias = selectedProjections.find(
      (p) => p.alias.toLowerCase() === String(ob.property || '').trim().toLowerCase()
    );
    if (aggAlias?.aggregate) {
      orderParts.push(`${quoteIdent(aggAlias.alias)} ${dir}`);
      continue;
    }
    try {
      const r = resolveRef(ob.property, ob.objectId);
      orderParts.push(`${r.alias}.${quoteIdent(r.prop.column)} ${dir}`);
    } catch {
      continue;
    }
  }

  const joinSqls = joins.map((j) => {
    const rawSql = String((j as Record<string, unknown>)._sql || '');
    delete (j as Record<string, unknown>)._sql;
    return rawSql;
  });

  const buildSql = (whereList: string[]) =>
    [
      `SELECT ${selectParts.join(', ')}`,
      `FROM ${quoteTable(rootTable)} ${rootAlias}`,
      ...joinSqls,
      ...(whereList.length > 0 ? [`WHERE ${whereList.join(' AND ')}`] : []),
      ...(groupByParts.length > 0 ? [`GROUP BY ${groupByParts.join(', ')}`] : []),
      ...(orderParts.length > 0 ? [`ORDER BY ${orderParts.join(', ')}`] : []),
      `LIMIT ${limit}`,
    ].join(' ');

  const sql = buildSql([...userWhereClauses, ...constraintWhereClauses]);
  const guardSql = buildSql(userWhereClauses);
  const displaySql =
    appliedConstraints.length > 0
      ? `${sql}\n/* TBox 强制约束已注入: ${appliedConstraints.map((c) => c.id).join(', ')} */`
      : sql;

  return {
    objectId: rootId,
    objectName: String(rootObj.name || rootId),
    canonicalTable: rootTable,
    dialect,
    sql,
    guardSql,
    displaySql,
    params,
    selectedProjections,
    joins,
    appliedConstraints,
    estimatedJoins,
    limit,
    budget,
  };
}
