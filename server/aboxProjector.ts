import { clampQueryBudget, type QueryBudget } from './aboxCache.ts';
import {
  compileFilterAst,
  resolveConstraintFilterAst,
  type FilterAstNode,
} from './filterAst.ts';
import {
  compileOntologyGraph,
  flipCardinality,
  type CompiledOntologyGraph,
  type KernelObjectType,
  type KernelRelationEdge,
  type StructuredJoinKey,
} from './ontologyKernel.ts';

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
  relationType?: string;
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
  applyLifecycleFilter?: boolean;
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
  filter_ast?: FilterAstNode;
  scope?: string;
}

export interface FanOutWarning {
  objectId: string;
  relationId: string;
  cardinality: string;
  message: string;
  distinctHint?: string;
}

export interface CompiledAboxProjection {
  objectId: string;
  objectName: string;
  canonicalTable: string;
  sourceTables?: string[];
  dialect: AboxSqlDialect;
  sql: string;
  guardSql: string;
  displaySql: string;
  params: unknown[];
  guardParams: unknown[];
  selectedProjections: {
    alias: string;
    objectId: string;
    termId: string;
    table: string;
    column: string;
    aggregate?: AboxAggFn;
    inheritedFrom?: string;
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
    isInferred?: boolean;
    axiom?: string;
    derivedFrom?: string[];
  }[];
  appliedConstraints: AppliedTrustedConstraint[];
  fanOutWarnings: FanOutWarning[];
  estimatedJoins: number;
  limit: number;
  budget: QueryBudget;
}

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ALLOWED_OPS = new Set<AboxFilterOp>(['=', '!=', '>', '>=', '<', '<=', 'IN', 'LIKE']);
const ALLOWED_AGG_FNS = new Set<AboxAggFn>(['COUNT', 'SUM', 'AVG', 'MIN', 'MAX']);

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

function findKernelObject(graph: CompiledOntologyGraph, query: string): KernelObjectType | undefined {
  const ql = String(query || '').trim().toLowerCase();
  if (!ql) return undefined;
  for (const obj of graph.objectTypes.values()) {
    if (obj.id.toLowerCase() === ql) return obj;
  }
  for (const obj of graph.objectTypes.values()) {
    if (obj.name.toLowerCase() === ql) return obj;
  }
  for (const obj of graph.objectTypes.values()) {
    if (obj.aliases.some((a) => a.toLowerCase() === ql)) return obj;
  }
  return undefined;
}

interface ResolvedProperty {
  termId: string;
  name: string;
  table: string;
  column: string;
  inheritedFrom?: string;
}

function resolveObjectProperties(obj: KernelObjectType): ResolvedProperty[] {
  return obj.properties.map((p) => ({
    termId: p.termId,
    name: p.name,
    table: p.table,
    column: p.column,
    inheritedFrom: p.inheritedFrom,
  }));
}

function matchProperty(props: ResolvedProperty[], ref: string): ResolvedProperty | undefined {
  const q = String(ref || '').trim().toLowerCase();
  return (
    props.find((p) => p.column.toLowerCase() === q) ||
    props.find((p) => p.termId.toLowerCase() === q) ||
    props.find((p) => p.name.toLowerCase() === q)
  );
}

function isExecutableEdge(edge: KernelRelationEdge): boolean {
  return edge.joinKeys.length > 0 || Boolean(edge.chainSteps && edge.chainSteps.length >= 2);
}

function findTraversableEdge(
  graph: CompiledOntologyGraph,
  fromId: string,
  hop: AboxTraverseInput
): KernelRelationEdge | undefined {
  const relId = String(hop.relationId || '').trim();
  const relType = String(hop.relationType || '').trim().toLowerCase();
  const tgtMatch = hop.targetObjectId ? findKernelObject(graph, hop.targetObjectId) : undefined;
  const tgtId = tgtMatch ? tgtMatch.id : String(hop.targetObjectId || '').trim();

  const matchesEdge = (e: KernelRelationEdge, allowReverse: boolean): boolean => {
    const dirOk = allowReverse ? e.source === fromId || e.target === fromId : e.source === fromId;
    if (!dirOk) return false;
    if (relId) {
      if (e.id === relId) return true;
      if (e.relationType === relId.toLowerCase() && (!tgtId || (allowReverse ? (e.source === tgtId || e.target === tgtId) : e.target === tgtId))) {
        return true;
      }
      return false;
    }
    if (relType && e.relationType !== relType) return false;
    if (tgtId) {
      return allowReverse
        ? (e.source === fromId && e.target === tgtId) || (e.target === fromId && e.source === tgtId)
        : e.source === fromId && e.target === tgtId;
    }
    return Boolean(relType);
  };

  // Prefer explicit object relations first (never includes has_property)
  const explicitHit = graph.explicitObjectRelations.find((e) => matchesEdge(e, true));
  if (explicitHit) return explicitHit;

  // Fall back to kernel-inferred executable relations (inverse_of, symmetric, equivalent_class, property_chain)
  const exactInfHit = graph.inferredObjectRelations.find(
    (e) => isExecutableEdge(e) && e.id === relId && e.source === fromId
  );
  if (exactInfHit) return exactInfHit;
  return graph.inferredObjectRelations.find((e) => isExecutableEdge(e) && matchesEdge(e, false));
}

function effectiveJoinCardinality(edge: KernelRelationEdge, fromId: string): string | undefined {
  if (!edge.cardinality) return undefined;
  return edge.source === fromId ? edge.cardinality.toUpperCase() : flipCardinality(edge.cardinality);
}

function isFanOutCardinality(card?: string): boolean {
  if (!card) return false;
  const c = card.trim().toUpperCase();
  return c === '1:N' || c === 'N:M' || c === 'M:N';
}

function buildSingleHopOn(
  jk: StructuredJoinKey,
  fromAlias: string,
  tAlias: string,
  forward: boolean
): string {
  return forward
    ? `${fromAlias}.${quoteIdent(jk.source_column)} = ${tAlias}.${quoteIdent(jk.target_column)}`
    : `${fromAlias}.${quoteIdent(jk.target_column)} = ${tAlias}.${quoteIdent(jk.source_column)}`;
}

/**
 * Compile a mapping-driven object-level ABox projection into parameterized read-only SQL.
 * Backed by the unified compiled ontology kernel:
 * - Supports canonical object types (`entity`, `business_concept`, `class`, `object_type`)
 * - Inherits properties from `subclass_of` / `equivalent_class`
 * - Multi-shard `source_tables` UNION ALL with every shard registered in activeTables
 * - Multi-hop explicit AND inferred traversals (inverse_of, symmetric, equivalent_class, 2-hop property_chain)
 * - 1:N / N:M aggregate fan-out warnings with identity distinct hints
 * - Optional parameterized `business_lifecycle` filtering
 * - Tightly scoped mandatory TBox sql_filter constraints separated into sql vs guardSql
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

  const graph = compileOntologyGraph(records);
  const rootObj = findKernelObject(graph, request.objectId);
  if (!rootObj) {
    const err = new Error(`未找到或无权访问业务对象: ${request.objectId}`) as Error & { status?: number };
    err.status = 404;
    throw err;
  }
  const rootId = rootObj.id;
  const rootProps = resolveObjectProperties(rootObj);
  const rootTable = String(rootObj.canonicalTable || rootProps[0]?.table || '').trim();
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
  const joinSqls: string[] = [];
  const fanOutWarnings: FanOutWarning[] = [];
  const aliasByObjId = new Map<string, string>([[rootId, rootAlias]]);
  const propsByObjId = new Map<string, ResolvedProperty[]>([[rootId, rootProps]]);
  const tableByObjId = new Map<string, string>([[rootId, rootTable.toLowerCase()]]);
  const objById = new Map<string, KernelObjectType>([[rootId, rootObj]]);
  const activeTables = new Set<string>(
    rootObj.sourceTables.length > 0
      ? rootObj.sourceTables.map((t) => t.toLowerCase())
      : [rootTable.toLowerCase()]
  );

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
    tableAlias: string,
    inheritedFrom?: string
  ) => {
    const outAlias = nextAlias(alias);
    selectParts.push(`${tableAlias}.${quoteIdent(column)} AS ${quoteIdent(outAlias)}`);
    selectedProjections.push({
      alias: outAlias,
      objectId: objId,
      termId,
      table,
      column,
      ...(inheritedFrom ? { inheritedFrom } : {}),
    });
  };

  for (const ref of reqRootProps) {
    const hit = matchProperty(rootProps, ref);
    if (!hit) {
      const err = new Error(`业务对象 ${rootId} 不存在或无权访问属性: ${ref}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    addProjection(hit.column, rootId, hit.termId, hit.table, hit.column, rootAlias, hit.inheritedFrom);
  }

  // Track shard union columns for multi-shard root objects
  const shardNeededCols = new Set<string>();
  if (rootObj.sourceTables.length > 1) {
    for (const p of rootProps) shardNeededCols.add(p.column);
  }

  // Handle relation traversals (explicit + kernel-inferred inverse/symmetric/equivalent/2-hop property_chain)
  let estimatedJoins = 0;
  for (const hop of request.traverse || []) {
    const fromObj = hop.fromObjectId ? findKernelObject(graph, hop.fromObjectId) : rootObj;
    const fromId = fromObj ? fromObj.id : '';
    const fromAlias = aliasByObjId.get(fromId);
    if (!fromObj || !fromAlias) {
      const err = new Error(`遍历起点对象未挂载或不可访问: ${hop.fromObjectId || rootId}`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    const edge = findTraversableEdge(graph, fromId, hop);
    if (!edge) {
      const err = new Error(`未找到或无权遍历关系: ${hop.relationId || hop.relationType || hop.targetObjectId}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const targetObjId = edge.source === fromId ? edge.target : edge.source;
    const targetObj = findKernelObject(graph, targetObjId);
    if (!targetObj) {
      const err = new Error(`目标业务对象不可访问: ${targetObjId}`) as Error & { status?: number };
      err.status = 403;
      throw err;
    }
    const targetProps = resolveObjectProperties(targetObj);
    const targetTable = String(targetObj.canonicalTable || targetProps[0]?.table || '').trim();
    if (!targetTable) {
      const err = new Error(`目标业务对象 ${targetObjId} 缺少物理表映射`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    const joinType: 'LEFT' | 'INNER' = hop.joinType === 'INNER' ? 'INNER' : 'LEFT';
    const effCard = effectiveJoinCardinality(edge, fromId);
    const tAlias = `t${aliasSeq++}`;
    const provMeta = edge.isInferred
      ? { isInferred: true, axiom: edge.axiom, derivedFrom: edge.derivedFrom }
      : {};

    if (edge.chainSteps && edge.chainSteps.length === 2) {
      const [s1, s2] = edge.chainSteps;
      const midObj = findKernelObject(graph, s1.target);
      const midTable = String(s1.intermediateTable || midObj?.canonicalTable || s1.joinKeys[0].target_table).trim();
      const hopCost = 2;
      if (estimatedJoins + hopCost > budget.maxJoins) {
        const err = new Error(`查询预算超限：关联跳转总数超出上限 (${budget.maxJoins})`) as Error & { status?: number };
        err.status = 400;
        throw err;
      }
      const mAlias = `m${aliasSeq++}`;
      const jk1 = s1.joinKeys[0];
      const jk2 = s2.joinKeys[0];
      if (fromId === rootId && rootObj.sourceTables.length > 1) shardNeededCols.add(jk1.source_column);
      const on1 = buildSingleHopOn(jk1, fromAlias, mAlias, true);
      const on2 = buildSingleHopOn(jk2, mAlias, tAlias, true);
      joins.push({
        relationId: edge.id,
        relationType: edge.relationType,
        cardinality: effCard,
        sourceObjectId: fromId,
        targetObjectId: targetObjId,
        targetTable,
        viaTable: midTable,
        joinType,
        on: `${on1} | ${on2}`,
        ...provMeta,
      });
      joinSqls.push(
        `${joinType} JOIN ${quoteTable(midTable)} ${mAlias} ON ${on1} ${joinType} JOIN ${quoteTable(targetTable)} ${tAlias} ON ${on2}`
      );
      activeTables.add(midTable.toLowerCase());
      estimatedJoins += hopCost;
    } else if (edge.viaTable && edge.joinKeys.length >= 2) {
      const hopCost = 2;
      if (estimatedJoins + hopCost > budget.maxJoins) {
        const err = new Error(`查询预算超限：关联跳转总数超出上限 (${budget.maxJoins})`) as Error & { status?: number };
        err.status = 400;
        throw err;
      }
      const bAlias = `b${aliasSeq++}`;
      const [jkA, jkB] = edge.joinKeys;
      const forward = edge.source === fromId;
      if (fromId === rootId && rootObj.sourceTables.length > 1) {
        shardNeededCols.add(forward ? jkA.target_column : jkB.target_column);
      }
      const onA = forward
        ? `${fromAlias}.${quoteIdent(jkA.target_column)} = ${bAlias}.${quoteIdent(jkA.source_column)}`
        : `${fromAlias}.${quoteIdent(jkB.target_column)} = ${bAlias}.${quoteIdent(jkB.source_column)}`;
      const onB = forward
        ? `${bAlias}.${quoteIdent(jkB.source_column)} = ${tAlias}.${quoteIdent(jkB.target_column)}`
        : `${bAlias}.${quoteIdent(jkA.source_column)} = ${tAlias}.${quoteIdent(jkA.target_column)}`;
      joins.push({
        relationId: edge.id,
        relationType: edge.relationType,
        cardinality: effCard || 'N:M',
        sourceObjectId: fromId,
        targetObjectId: targetObjId,
        targetTable,
        viaTable: edge.viaTable,
        joinType,
        on: `${onA} | ${onB}`,
        ...provMeta,
      });
      joinSqls.push(
        `${joinType} JOIN ${quoteTable(edge.viaTable)} ${bAlias} ON ${onA} ${joinType} JOIN ${quoteTable(targetTable)} ${tAlias} ON ${onB}`
      );
      activeTables.add(edge.viaTable.toLowerCase());
      estimatedJoins += 2;
    } else if (edge.joinKeys.length >= 1) {
      const hopCost = 1;
      if (estimatedJoins + hopCost > budget.maxJoins) {
        const err = new Error(`查询预算超限：关联跳转总数超出上限 (${budget.maxJoins})`) as Error & { status?: number };
        err.status = 400;
        throw err;
      }
      const jk = edge.joinKeys[0];
      const forward = edge.source === fromId;
      // Extra defense for inferred edges: verify join key columns actually belong to the joined physical tables
      if (edge.isInferred && graph.mappedColumnsByTable.size > 0) {
        const fromTableKey = (tableByObjId.get(fromId) || '').toLowerCase();
        const tgtTableKey = targetTable.toLowerCase();
        const fromCol = (forward ? jk.source_column : jk.target_column).toLowerCase();
        const tgtCol = (forward ? jk.target_column : jk.source_column).toLowerCase();
        const fromCols = graph.mappedColumnsByTable.get(fromTableKey);
        const tgtCols = graph.mappedColumnsByTable.get(tgtTableKey);
        if ((fromCols && !fromCols.has(fromCol)) || (tgtCols && !tgtCols.has(tgtCol))) {
          const err = new Error(
            `推导关系 ${edge.id} 的连接键未通过新对象物理映射校验，禁止直接生成 JOIN`
          ) as Error & { status?: number };
          err.status = 400;
          throw err;
        }
      }
      if (fromId === rootId && rootObj.sourceTables.length > 1) {
        shardNeededCols.add(forward ? jk.source_column : jk.target_column);
      }
      const onClause = buildSingleHopOn(jk, fromAlias, tAlias, forward);
      joins.push({
        relationId: edge.id,
        relationType: edge.relationType,
        cardinality: effCard,
        sourceObjectId: fromId,
        targetObjectId: targetObjId,
        targetTable,
        joinType,
        on: onClause,
        ...provMeta,
      });
      joinSqls.push(`${joinType} JOIN ${quoteTable(targetTable)} ${tAlias} ON ${onClause}`);
      estimatedJoins += 1;
    } else {
      const err = new Error(`关系 ${edge.id} 缺少结构化 join_keys，无法安全编译为对象投影`) as Error & { status?: number };
      err.status = 400;
      throw err;
    }

    aliasByObjId.set(targetObjId, tAlias);
    propsByObjId.set(targetObjId, targetProps);
    tableByObjId.set(targetObjId, targetTable.toLowerCase());
    objById.set(targetObjId, targetObj);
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
      addProjection(
        `${tgtPrefix}_${hit.column}`,
        targetObjId,
        hit.termId,
        hit.table,
        hit.column,
        tAlias,
        hit.inheritedFrom
      );
    }
  }

  const resolveRef = (propRef: string, objRef?: string): { objId: string; alias: string; prop: ResolvedProperty } => {
    const resolvedObj = objRef ? findKernelObject(graph, objRef) : rootObj;
    const objId = resolvedObj ? resolvedObj.id : '';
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

  // GROUP BY & declarative aggregates (+ fan-out warnings on 1:N / N:M)
  const groupByParts: string[] = [];
  for (const gb of request.groupBy || []) {
    const r = resolveRef(gb.property, gb.objectId);
    const expr = `${r.alias}.${quoteIdent(r.prop.column)}`;
    groupByParts.push(expr);
    if (!selectedProjections.some((p) => p.objectId === r.objId && p.column.toLowerCase() === r.prop.column.toLowerCase())) {
      addProjection(r.prop.column, r.objId, r.prop.termId, r.prop.table, r.prop.column, r.alias, r.prop.inheritedFrom);
    }
  }

  const warnedFanOutKeys = new Set<string>();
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
        ...(r.prop.inheritedFrom ? { inheritedFrom: r.prop.inheritedFrom } : {}),
      });
      if (fn === 'SUM' || fn === 'AVG') {
        for (const j of joins) {
          if (j.sourceObjectId !== r.objId || !isFanOutCardinality(j.cardinality)) continue;
          const warnKey = `${r.objId}|${j.relationId}`;
          if (warnedFanOutKeys.has(warnKey)) continue;
          warnedFanOutKeys.add(warnKey);
          const ownerObj = objById.get(r.objId);
          const pk =
            ownerObj?.identity?.business_keys?.[0] ||
            ownerObj?.identity?.primary_keys?.[0] ||
            undefined;
          fanOutWarnings.push({
            objectId: r.objId,
            relationId: j.relationId,
            cardinality: j.cardinality || '1:N',
            distinctHint: pk ? `COUNT(DISTINCT ${aliasByObjId.get(r.objId)}.${pk})` : undefined,
            message: `聚合 ${fn}(${r.prop.column}) 位于 ${j.cardinality} 关系 ${j.relationId} 的“1”端，可能存在行放大（fan-out）重复累加风险。`,
          });
        }
      }
    }
  }

  // Parameterized WHERE filters (cross-object enabled)
  const userWhereClauses: string[] = [];
  const pushInFilter = (tableAlias: string, column: string, vals: string[], negate = false) => {
    if (dialect === 'postgres') {
      params.push(vals);
      userWhereClauses.push(
        negate
          ? `NOT (${tableAlias}.${quoteIdent(column)}::text = ANY($${params.length}::text[]))`
          : `${tableAlias}.${quoteIdent(column)}::text = ANY($${params.length}::text[])`
      );
    } else {
      const ph = dialect === 'pyformat' ? '%s' : '?';
      params.push(...vals);
      userWhereClauses.push(
        `${tableAlias}.${quoteIdent(column)} ${negate ? 'NOT IN' : 'IN'} (${vals.map(() => ph).join(', ')})`
      );
    }
  };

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
      pushInFilter(r.alias, r.prop.column, flt.value.map((v) => String(v)));
    } else {
      params.push(flt.value);
      const ph = dialect === 'postgres' ? `$${params.length}` : dialect === 'pyformat' ? '%s' : '?';
      userWhereClauses.push(`${r.alias}.${quoteIdent(r.prop.column)} ${op} ${ph}`);
    }
  }

  // Optional lifecycle filtering from TBox business_lifecycle
  if (request.applyLifecycleFilter) {
    for (const [oid, obj] of objById.entries()) {
      const lc = obj.businessLifecycle;
      const statusCol = lc?.status_column;
      if (!statusCol || !SAFE_IDENT_RE.test(statusCol)) continue;
      const alias = aliasByObjId.get(oid);
      if (!alias) continue;
      if (oid === rootId && rootObj.sourceTables.length > 1) shardNeededCols.add(statusCol);
      if (lc.active_states && lc.active_states.length > 0) {
        pushInFilter(alias, statusCol, lc.active_states, false);
      } else if (lc.terminal_states && lc.terminal_states.length > 0) {
        pushInFilter(alias, statusCol, lc.terminal_states, true);
      }
    }
  }

  // Tightly scoped mandatory business constraints compiled via strict whitelist AST + bound params
  const guardParams = [...params];
  const constraintPool = options.rawConstraints ?? records.constraints;
  const activeObjIds = new Set(aliasByObjId.keys());
  const activeTermIds = new Set(selectedProjections.map((p) => p.termId).filter(Boolean));
  const appliedConstraints: AppliedTrustedConstraint[] = [];
  const constraintWhereClauses: string[] = [];

  for (const c of constraintPool) {
    const rawFilter = String(c.sql_filter || c.default_where || '').trim();
    const hasAst = c.filter_ast !== undefined && c.filter_ast !== null;
    if (!rawFilter && !hasAst) continue;
    const target = String(c.target || '').trim();
    const tblRaw = String(c.table || '').trim().toLowerCase();

    const matchesTarget = Boolean(target) && (activeObjIds.has(target) || activeTermIds.has(target));
    const matchesTable = Boolean(tblRaw) && activeTables.has(tblRaw);
    if (!matchesTarget && !matchesTable) continue;

    let ast: FilterAstNode | null = null;
    try {
      ast = resolveConstraintFilterAst(c);
    } catch (parseErr) {
      const err = new Error(
        `拒绝不安全的强制过滤约束 (${String(c.id || 'unknown')}): ${(parseErr as Error).message}`
      ) as Error & { status?: number };
      err.status = 400;
      throw err;
    }
    if (!ast) continue;

    const inferredTable =
      tblRaw ||
      (target && tableByObjId.get(target)) ||
      (target && selectedProjections.find((p) => p.termId === target)?.table.toLowerCase()) ||
      rootTable.toLowerCase();

    const matchedObjId =
      (target && aliasByObjId.has(target) ? target : undefined) ||
      Array.from(tableByObjId.entries()).find(([, t]) => t === inferredTable)?.[0] ||
      selectedProjections.find((p) => p.termId === target)?.objectId ||
      rootId;
    const targetAlias = aliasByObjId.get(matchedObjId) || rootAlias;

    const compiledConstraint = compileFilterAst(ast, {
      dialect,
      paramOffset: params.length,
      tableAlias: targetAlias,
    });
    params.push(...compiledConstraint.params);

    if (matchedObjId === rootId && rootObj.sourceTables.length > 1) {
      for (const col of compiledConstraint.columns) shardNeededCols.add(col);
    }

    appliedConstraints.push({
      id: String(c.id || ''),
      table: inferredTable,
      sql_filter: rawFilter || compiledConstraint.sql,
      filter_ast: ast,
      scope: c.scope ? String(c.scope) : undefined,
    });
    constraintWhereClauses.push(`(${compiledConstraint.sql})`);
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

  let fromExpr = `${quoteTable(rootTable)} ${rootAlias}`;
  if (rootObj.sourceTables.length > 1 && shardNeededCols.size > 0) {
    const colsExpr = Array.from(shardNeededCols).map(quoteIdent).join(', ');
    const unionArms = rootObj.sourceTables.map((tbl) => `SELECT ${colsExpr} FROM ${quoteTable(tbl)}`);
    fromExpr = `(${unionArms.join(' UNION ALL ')}) ${rootAlias}`;
  }

  const buildSql = (whereList: string[]) =>
    [
      `SELECT ${selectParts.join(', ')}`,
      `FROM ${fromExpr}`,
      ...joinSqls,
      ...(whereList.length > 0 ? [`WHERE ${whereList.join(' AND ')}`] : []),
      ...(groupByParts.length > 0 ? [`GROUP BY ${groupByParts.join(', ')}`] : []),
      ...(orderParts.length > 0 ? [`ORDER BY ${orderParts.join(', ')}`] : []),
      `LIMIT ${limit}`,
    ].join(' ');

  const sql = buildSql([...userWhereClauses, ...constraintWhereClauses]);
  const guardSql = buildSql(userWhereClauses);
  const notes: string[] = [];
  if (appliedConstraints.length > 0) {
    notes.push(`TBox 强制约束已注入: ${appliedConstraints.map((c) => c.id).join(', ')}`);
  }
  if (fanOutWarnings.length > 0) {
    notes.push(`聚合行放大警告: ${fanOutWarnings.length} 项`);
  }
  const displaySql = notes.length > 0 ? `${sql}\n/* ${notes.join(' | ')} */` : sql;

  return {
    objectId: rootId,
    objectName: rootObj.name,
    canonicalTable: rootTable,
    ...(rootObj.sourceTables.length > 1 ? { sourceTables: rootObj.sourceTables } : {}),
    dialect,
    sql,
    guardSql,
    displaySql,
    params,
    guardParams,
    selectedProjections,
    joins,
    appliedConstraints,
    fanOutWarnings,
    estimatedJoins,
    limit,
    budget,
  };
}
