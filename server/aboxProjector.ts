import { clampQueryBudget, type QueryBudget } from './aboxCache.ts';

export type AboxFilterOp = '=' | '!=' | '>' | '>=' | '<' | '<=' | 'IN' | 'LIKE';

export interface AboxFilterInput {
  property: string;
  operator: AboxFilterOp;
  value: unknown;
}

export interface AboxTraverseInput {
  relationId?: string;
  targetObjectId?: string;
  properties?: string[];
  joinType?: 'LEFT' | 'INNER';
}

export interface AboxOrderByInput {
  property: string;
  direction?: 'ASC' | 'DESC';
}

export interface AboxProjectRequest {
  objectId: string;
  properties?: string[];
  filters?: AboxFilterInput[];
  traverse?: AboxTraverseInput[];
  orderBy?: AboxOrderByInput[];
  limit?: number;
  budget?: Partial<QueryBudget>;
}

export interface AboxRecordsInput {
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
}

export interface CompiledAboxProjection {
  objectId: string;
  objectName: string;
  canonicalTable: string;
  sql: string;
  displaySql: string;
  params: unknown[];
  selectedProjections: {
    alias: string;
    objectId: string;
    termId: string;
    table: string;
    column: string;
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
  appliedConstraints: { id: string; sql_filter: string; scope?: string }[];
  estimatedJoins: number;
  limit: number;
  budget: QueryBudget;
}

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ALLOWED_OPS = new Set<AboxFilterOp>(['=', '!=', '>', '>=', '<', '<=', 'IN', 'LIKE']);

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

function resolveObjectProperties(
  objTerm: Record<string, unknown>,
  records: AboxRecordsInput
): { termId: string; name: string; aliases: string[]; table: string; column: string }[] {
  const objId = String(objTerm.id || '');
  const propTermIds = new Set<string>();
  for (const r of records.relations) {
    if (String(r.relation_type || '').toLowerCase() === 'has_property' && String(r.source || '') === objId) {
      propTermIds.add(String(r.target || ''));
    }
  }
  const termById = new Map(records.terms.map((t) => [String(t.id || ''), t]));
  const canonicalTbl = String(objTerm.canonical_table || '').trim().toLowerCase();

  const out: { termId: string; name: string; aliases: string[]; table: string; column: string }[] = [];
  for (const m of records.mappings) {
    const tid = String(m.term_id || m.target_term || '');
    const tbl = String(m.table || '').trim();
    const col = String(m.column || '').trim();
    if (!tbl || !col) continue;
    if (propTermIds.has(tid) || (canonicalTbl && tbl.toLowerCase() === canonicalTbl)) {
      const t = termById.get(tid);
      out.push({
        termId: tid,
        name: String(t?.name || col),
        aliases: Array.isArray(t?.aliases) ? t!.aliases.map(String) : [],
        table: tbl,
        column: col,
      });
    }
  }
  // Deduplicate by (termId, column)
  const seen = new Set<string>();
  return out.filter((p) => {
    const k = `${p.termId}|${p.column.toLowerCase()}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function matchProperty(
  props: { termId: string; name: string; aliases: string[]; table: string; column: string }[],
  ref: string
) {
  const rl = String(ref || '').trim().toLowerCase();
  return (
    props.find((p) => p.termId.toLowerCase() === rl) ||
    props.find((p) => p.column.toLowerCase() === rl) ||
    props.find((p) => p.name.toLowerCase() === rl) ||
    props.find((p) => p.aliases.some((a) => a.toLowerCase() === rl))
  );
}

/**
 * Compile an object-level ABox projection request into parameterized read-only SQL
 * using TBox mappings, lifted object relations (join_keys / via_table), and mandatory constraints.
 * Raw mandatory constraints are read from `rawConstraints` so denied columns never drop business filters.
 */
export function compileObjectProjection(
  records: AboxRecordsInput,
  request: AboxProjectRequest,
  options: { rawConstraints?: Record<string, unknown>[] } = {}
): CompiledAboxProjection {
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
  const propsByObjId = new Map<string, typeof rootProps>([[rootId, rootProps]]);

  // Select root properties (explicit list, or default up to 20 authorized mapped properties)
  const reqRootProps = Array.isArray(request.properties) && request.properties.length > 0
    ? request.properties
    : rootProps.slice(0, 20).map((p) => p.column);

  if (reqRootProps.length === 0) {
    const err = new Error(`业务对象 ${rootId} 没有可投影的授权字段`) as Error & { status?: number };
    err.status = 403;
    throw err;
  }

  const usedAliases = new Set<string>();
  const addProjection = (
    alias: string,
    objId: string,
    termId: string,
    table: string,
    column: string,
    tableAlias: string
  ) => {
    let outAlias = safeSlug(alias);
    if (usedAliases.has(outAlias)) {
      outAlias = `${outAlias}_${aliasSeq}`;
    }
    usedAliases.add(outAlias);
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

  // Handle relation traversals (1:1, N:1, 1:N, and N:M via bridge table)
  let estimatedJoins = 0;
  for (const hop of request.traverse || []) {
    const rel = records.relations.find((r) => {
      if (hop.relationId && String(r.id || '') === hop.relationId) return true;
      if (!hop.relationId && hop.targetObjectId) {
        const src = String(r.source || '');
        const dst = String(r.target || '');
        const rt = String(r.relation_type || '').toLowerCase();
        return rt !== 'has_property' && ((src === rootId && dst === hop.targetObjectId) || (dst === rootId && src === hop.targetObjectId));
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
    const targetObjId = relSrc === rootId ? relDst : relSrc;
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
        relSrc === rootId
          ? `${rootAlias}.${quoteIdent(jkA.target_column)} = ${bAlias}.${quoteIdent(jkA.source_column)}`
          : `${rootAlias}.${quoteIdent(jkB.target_column)} = ${bAlias}.${quoteIdent(jkB.source_column)}`;
      const onB =
        relSrc === rootId
          ? `${bAlias}.${quoteIdent(jkB.source_column)} = ${tAlias}.${quoteIdent(jkB.target_column)}`
          : `${bAlias}.${quoteIdent(jkA.source_column)} = ${tAlias}.${quoteIdent(jkA.target_column)}`;
      joins.push({
        relationId: String(rel.id || ''),
        relationType: String(rel.relation_type || 'associated_with'),
        cardinality: rel.cardinality ? String(rel.cardinality) : 'N:M',
        sourceObjectId: rootId,
        targetObjectId: targetObjId,
        targetTable,
        viaTable,
        joinType,
        on: `${onA} | ${onB}`,
      });
      // Store SQL join fragments via internal property
      (joins[joins.length - 1] as Record<string, unknown>)._sql =
        `${joinType} JOIN ${quoteTable(viaTable)} ${bAlias} ON ${onA} ${joinType} JOIN ${quoteTable(targetTable)} ${tAlias} ON ${onB}`;
      onClause = `${onA} AND ${onB}`;
      estimatedJoins += 2;
    } else if (joinKeys.length >= 1) {
      const jk = joinKeys[0];
      onClause =
        relSrc === rootId
          ? `${rootAlias}.${quoteIdent(jk.source_column)} = ${tAlias}.${quoteIdent(jk.target_column)}`
          : `${rootAlias}.${quoteIdent(jk.target_column)} = ${tAlias}.${quoteIdent(jk.source_column)}`;
      joins.push({
        relationId: String(rel.id || ''),
        relationType: String(rel.relation_type || 'belongs_to'),
        cardinality: rel.cardinality ? String(rel.cardinality) : undefined,
        sourceObjectId: rootId,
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

    const reqHopProps = Array.isArray(hop.properties) && hop.properties.length > 0
      ? hop.properties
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

  // Parameterized WHERE filters
  const whereClauses: string[] = [];
  for (const flt of request.filters || []) {
    const op = String(flt.operator || '=').toUpperCase() as AboxFilterOp;
    if (!ALLOWED_OPS.has(op)) {
      const err = new Error(`不支持的过滤操作符: ${flt.operator}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }
    const hit = matchProperty(rootProps, flt.property);
    if (!hit) {
      const err = new Error(`过滤字段不可访问: ${flt.property}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    if (op === 'IN') {
      if (!Array.isArray(flt.value) || flt.value.length === 0 || flt.value.length > 100) {
        throw new Error(`IN 过滤值必须是 1..100 项数组`);
      }
      params.push(flt.value.map((v) => String(v)));
      whereClauses.push(`${rootAlias}.${quoteIdent(hit.column)}::text = ANY($${params.length}::text[])`);
    } else {
      params.push(flt.value);
      whereClauses.push(`${rootAlias}.${quoteIdent(hit.column)} ${op} $${params.length}`);
    }
  }

  // Mandatory business constraints (sql_filter) from raw unfiltered ontology
  const constraintPool = options.rawConstraints ?? records.constraints;
  const activeObjIds = new Set(aliasByObjId.keys());
  const activeTermIds = new Set(selectedProjections.map((p) => p.termId));
  const appliedConstraints: CompiledAboxProjection['appliedConstraints'] = [];
  for (const c of constraintPool) {
    const rawFilter = String(c.sql_filter || c.default_where || '').trim();
    if (!rawFilter) continue;
    const target = String(c.target || '').trim();
    if (!target || activeObjIds.has(target) || activeTermIds.has(target)) {
      // Only allow safe single-predicate filter expressions (no semicolons/comments)
      if (!/[;]|--|\/\*/.test(rawFilter)) {
        appliedConstraints.push({
          id: String(c.id || ''),
          sql_filter: rawFilter,
          scope: c.scope ? String(c.scope) : undefined,
        });
        whereClauses.push(`(${rawFilter})`);
      }
    }
  }

  // ORDER BY
  const orderParts: string[] = [];
  for (const ob of request.orderBy || []) {
    const hit = matchProperty(rootProps, ob.property);
    if (!hit) continue;
    const dir = String(ob.direction || 'ASC').toUpperCase() === 'DESC' ? 'DESC' : 'ASC';
    orderParts.push(`${rootAlias}.${quoteIdent(hit.column)} ${dir}`);
  }

  const joinSqls = joins.map((j) => {
    const rawSql = String((j as Record<string, unknown>)._sql || '');
    delete (j as Record<string, unknown>)._sql;
    return rawSql;
  });

  const sql = [
    `SELECT ${selectParts.join(', ')}`,
    `FROM ${quoteTable(rootTable)} ${rootAlias}`,
    ...joinSqls,
    ...(whereClauses.length > 0 ? [`WHERE ${whereClauses.join(' AND ')}`] : []),
    ...(orderParts.length > 0 ? [`ORDER BY ${orderParts.join(', ')}`] : []),
    `LIMIT ${limit}`,
  ].join(' ');

  const displaySql =
    appliedConstraints.length > 0
      ? `${sql}\n/* TBox 强制约束已注入: ${appliedConstraints.map((c) => c.id).join(', ')} */`
      : sql;

  return {
    objectId: rootId,
    objectName: String(rootObj.name || rootId),
    canonicalTable: rootTable,
    sql,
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
