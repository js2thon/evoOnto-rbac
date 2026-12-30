/**
 * Unified Typed Lightweight Ontology Kernel (TBox IR + Compiled Semantic Graph).
 *
 * Bridges TBox Type System, Object Relations, Reasoning Engine, ABox Projection,
 * and Metric Queries through a single permission-filtered compiled graph.
 *
 * Design invariants:
 * - Zero external dependencies
 * - OBDA-first: TBox metadata compiled in memory; ABox stays in source databases
 * - Fail-closed: always compile over RBAC-filtered records before reasoning/projection
 * - Full provenance: every inherited property & inferred relation records derived_from
 */

export type CanonicalTermType = 'entity' | 'entity_key' | 'attribute' | 'metric';
export type ObjectKind = 'entity' | 'event_fact' | 'dimension' | 'bridge' | 'summary';
export type AxiomKind =
  | 'inverse_of'
  | 'symmetric'
  | 'transitive'
  | 'equivalent_class'
  | 'property_chain';

export interface StructuredJoinKey {
  source_table: string;
  source_column: string;
  target_table: string;
  target_column: string;
}

export interface PropertyRef {
  termId: string;
  name: string;
  table: string;
  column: string;
  dataType?: string;
  aggregationSemantics?: string;
  inheritedFrom?: string;
}

export interface KernelObjectType {
  id: string;
  name: string;
  rawType: string;
  type: CanonicalTermType;
  objectKind: ObjectKind;
  canonicalTable: string;
  sourceTables: string[];
  aliases: string[];
  identity?: {
    primary_keys?: string[];
    business_keys?: string[];
    unique_keys?: string[];
  };
  businessLifecycle?: {
    status_column?: string;
    states?: string[];
    active_states?: string[];
    terminal_states?: string[];
  };
  ancestors: string[];
  equivalents: string[];
  properties: PropertyRef[];
  raw: Record<string, unknown>;
}

export interface KernelRelationEdge {
  id: string;
  source: string;
  relationType: string;
  target: string;
  domain?: string;
  range?: string;
  cardinality?: string;
  viaTable?: string;
  joinKeys: StructuredJoinKey[];
  connectionCondition?: string;
  inverseOf?: string;
  isFunctional?: boolean;
  isSymmetric?: boolean;
  isTransitive?: boolean;
  isDefault?: boolean;
  isInferred: boolean;
  axiom?: AxiomKind;
  derivedFrom: string[];
  explanation?: string;
  /** When derived from a 2-hop property_chain, holds the constituent hop edges for SQL compilation */
  chainSteps?: {
    relationId: string;
    source: string;
    target: string;
    intermediateTable?: string;
    joinKeys: StructuredJoinKey[];
    viaTable?: string;
  }[];
  raw?: Record<string, unknown>;
}

export interface KernelDiagnostic {
  code: 'JOIN_KEY_UNMAPPED' | 'AGGREGATE_TYPE_MISMATCH';
  severity: 'warning' | 'info';
  target: string;
  message: string;
}

export interface CompiledOntologyGraph {
  termById: Map<string, Record<string, unknown>>;
  normalizedTypeById: Map<string, CanonicalTermType>;
  objectTypes: Map<string, KernelObjectType>;
  propertyOwnerMap: Map<string, string[]>;
  mappedColumnsByTable: Map<string, Set<string>>;
  dataTypeByTableCol: Map<string, string>;
  ancestorsById: Map<string, Set<string>>;
  equivalentsById: Map<string, Set<string>>;
  explicitObjectRelations: KernelRelationEdge[];
  inferredObjectRelations: KernelRelationEdge[];
  allObjectRelations: KernelRelationEdge[];
  diagnostics: KernelDiagnostic[];
  stats: {
    terms: number;
    object_types: number;
    explicit_object_relations: number;
    inferred_object_relations: number;
    executable_object_relations: number;
    inherited_properties_count: number;
    multi_shard_objects: number;
  };
}

export interface KernelRecordsInput {
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
}

export const SUBSUMPTION_TYPES = new Set(['subclass_of', 'is_a', 'inherits']);
export const EQUIVALENT_TYPES = new Set(['equivalent_class', 'same_as']);
export const SYMMETRIC_TYPES = new Set([
  'disjoint_with',
  'equivalent_class',
  'same_as',
  'symmetric_with',
]);
export const TRANSITIVE_TYPES = new Set([
  'subclass_of',
  'is_a',
  'inherits',
  'part_of',
  'located_in',
  'ancestor_of',
]);
export const BUILTIN_INVERSES: Record<string, string> = {
  contains: 'belongs_to',
  belongs_to: 'contains',
  part_of: 'has_part',
  has_part: 'part_of',
  parent_of: 'child_of',
  child_of: 'parent_of',
  subclass_of: 'superclass_of',
  superclass_of: 'subclass_of',
  owns: 'owned_by',
  owned_by: 'owns',
};

const NON_NUMERIC_TYPE_RE = /\b(varchar|char|text|citext|uuid|json|jsonb|date|time|timestamp|bool|boolean|bytea|enum)\b/i;

function normalizeTypeFamily(rawType?: string): 'numeric' | 'string' | 'temporal' | 'bool' | null {
  const dt = String(rawType || '').trim().toLowerCase();
  if (!dt) return null;
  if (/\b(bool|boolean)\b/.test(dt)) return 'bool';
  if (/\b(date|time|timestamp)\b/.test(dt)) return 'temporal';
  if (/\b(int|integer|bigint|smallint|serial|numeric|decimal|float|double|real|number)\b/.test(dt)) {
    return 'numeric';
  }
  if (/\b(varchar|char|text|citext|uuid|string)\b/.test(dt)) return 'string';
  return null;
}

export function normalizeTermType(rawType: unknown): CanonicalTermType {
  const low = String(rawType || '').trim().toLowerCase();
  if (low === 'metric' || low === 'measure' || low === 'kpi') return 'metric';
  if (low === 'entity_key' || low === 'primary_key' || low === 'pk') return 'entity_key';
  if (
    low === 'entity' ||
    low === 'class' ||
    low === 'object' ||
    low === 'object_type' ||
    low === 'business_concept' ||
    low === 'concept'
  ) {
    return 'entity';
  }
  return 'attribute';
}

export function flipCardinality(cardinality?: string): string | undefined {
  if (!cardinality) return undefined;
  const c = cardinality.trim().toUpperCase();
  if (c === '1:N') return 'N:1';
  if (c === 'N:1') return '1:N';
  if (c === '1:1' || c === 'N:M' || c === 'M:N') return c;
  return cardinality;
}

export function reverseJoinKeys(keys: StructuredJoinKey[]): StructuredJoinKey[] {
  return [...keys].reverse().map((k) => ({
    source_table: k.target_table,
    source_column: k.target_column,
    target_table: k.source_table,
    target_column: k.source_column,
  }));
}

function parseJoinKeys(raw: unknown): StructuredJoinKey[] {
  if (!Array.isArray(raw)) return [];
  const out: StructuredJoinKey[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const st = String(obj.source_table || '').trim();
    const sc = String(obj.source_column || '').trim();
    const tt = String(obj.target_table || '').trim();
    const tc = String(obj.target_column || '').trim();
    if (st && sc && tt && tc) {
      out.push({ source_table: st, source_column: sc, target_table: tt, target_column: tc });
    }
  }
  return out;
}

function toStringList(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.map((x) => String(x || '').trim()).filter(Boolean) : [];
}

export function isTypeCompatibleWithSubsumption(
  graph: CompiledOntologyGraph,
  termId: string,
  declared: string
): boolean {
  const declLow = String(declared || '').trim().toLowerCase();
  if (!declLow) return true;
  if (termId.toLowerCase() === declLow) return true;

  const declCanonical = normalizeTermType(declLow);
  const actualCanonical = graph.normalizedTypeById.get(termId);
  const actualRaw = String(graph.termById.get(termId)?.type || '').trim().toLowerCase();

  if (actualRaw === declLow || actualCanonical === declLow) return true;
  if (
    ['entity', 'class', 'object', 'object_type', 'business_concept', 'metric', 'measure', 'kpi', 'attribute', 'property', 'entity_key'].includes(declLow) &&
    actualCanonical === declCanonical
  ) {
    return true;
  }

  for (const anc of graph.ancestorsById.get(termId) || []) {
    if (anc.toLowerCase() === declLow) return true;
    const ancRaw = String(graph.termById.get(anc)?.type || '').trim().toLowerCase();
    if (ancRaw === declLow) return true;
  }
  for (const eq of graph.equivalentsById.get(termId) || []) {
    if (eq.toLowerCase() === declLow) return true;
    const eqRaw = String(graph.termById.get(eq)?.type || '').trim().toLowerCase();
    if (eqRaw === declLow) return true;
  }
  return false;
}

export function compileOntologyGraph(
  records: KernelRecordsInput,
  options: { maxDepth?: number; maxInferences?: number } = {}
): CompiledOntologyGraph {
  const maxDepth = Math.max(2, Math.min(Math.floor(options.maxDepth ?? 4), 6));
  const maxInferences = Math.max(10, Math.min(Math.floor(options.maxInferences ?? 120), 400));

  const terms = records.terms || [];
  const mappings = records.mappings || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];

  const termById = new Map<string, Record<string, unknown>>();
  const normalizedTypeById = new Map<string, CanonicalTermType>();
  for (const t of terms) {
    const id = String(t.id || '').trim();
    if (!id) continue;
    termById.set(id, t);
    normalizedTypeById.set(id, normalizeTermType(t.type));
  }

  // Index physical mappings & declared data types
  const mappedColumnsByTable = new Map<string, Set<string>>();
  const dataTypeByTableCol = new Map<string, string>();
  const mappingsByTerm = new Map<string, Record<string, unknown>[]>();
  for (const m of mappings) {
    const tid = String(m.term_id || m.target_term || '').trim();
    const tbl = String(m.table || '').trim().toLowerCase();
    const col = String(m.column || '').trim().toLowerCase();
    if (tbl && col) {
      const set = mappedColumnsByTable.get(tbl) || new Set<string>();
      set.add(col);
      mappedColumnsByTable.set(tbl, set);
      const rawDt = String(m.data_type || m.type || '').trim();
      if (rawDt) dataTypeByTableCol.set(`${tbl}.${col}`, rawDt);
    }
    if (tid) {
      const list = mappingsByTerm.get(tid) || [];
      list.push(m);
      mappingsByTerm.set(tid, list);
    }
  }

  // Partition explicit relations: has_property vs object-level edges
  const explicitObjectRelations: KernelRelationEdge[] = [];
  const propIdsByObject = new Map<string, Set<string>>();
  const propertyOwnerMap = new Map<string, string[]>();
  const subAdj = new Map<string, Set<string>>();
  const eqAdj = new Map<string, { peer: string; id: string }[]>();
  const explicitTriples = new Set<string>();

  for (const r of relations) {
    const src = String(r.source || r.from_term || '').trim();
    const dst = String(r.target || r.to_term || '').trim();
    const rtype = String(r.relation_type || 'related_to').trim().toLowerCase();
    const rid = String(r.id || `${src}_${rtype}_${dst}`).trim();
    if (!termById.has(src) || !termById.has(dst)) continue;

    if (rtype === 'has_property') {
      const set = propIdsByObject.get(src) || new Set<string>();
      set.add(dst);
      propIdsByObject.set(src, set);
      const owners = propertyOwnerMap.get(dst) || [];
      if (!owners.includes(src)) owners.push(src);
      propertyOwnerMap.set(dst, owners);
      continue;
    }

    explicitTriples.add(`${src}||${rtype}||${dst}`);
    const edge: KernelRelationEdge = {
      id: rid,
      source: src,
      relationType: rtype,
      target: dst,
      domain: r.domain ? String(r.domain).trim().toLowerCase() : undefined,
      range: r.range ? String(r.range).trim().toLowerCase() : undefined,
      cardinality: r.cardinality ? String(r.cardinality).trim() : undefined,
      viaTable: r.via_table ? String(r.via_table).trim() : undefined,
      joinKeys: parseJoinKeys(r.join_keys),
      connectionCondition: r.connection_condition ? String(r.connection_condition).trim() : undefined,
      inverseOf: r.inverse_of ? String(r.inverse_of).trim().toLowerCase() : undefined,
      isFunctional: r.is_functional === true ? true : undefined,
      isSymmetric: r.is_symmetric === true ? true : undefined,
      isTransitive: r.is_transitive === true ? true : undefined,
      isDefault: r.is_default === true ? true : undefined,
      isInferred: false,
      derivedFrom: [rid],
      raw: r,
    };
    explicitObjectRelations.push(edge);

    if (SUBSUMPTION_TYPES.has(rtype) && src !== dst) {
      const sl = subAdj.get(src) || new Set<string>();
      sl.add(dst);
      subAdj.set(src, sl);
    }
    if (EQUIVALENT_TYPES.has(rtype) && src !== dst) {
      const la = eqAdj.get(src) || [];
      la.push({ peer: dst, id: rid });
      eqAdj.set(src, la);
      const lb = eqAdj.get(dst) || [];
      lb.push({ peer: src, id: rid });
      eqAdj.set(dst, lb);
    }
  }

  // Build subsumption & equivalence closures
  const equivalentsById = new Map<string, Set<string>>();
  for (const id of termById.keys()) {
    const visited = new Set<string>();
    const queue = (eqAdj.get(id) || []).map((x) => x.peer);
    while (queue.length > 0 && visited.size < 32) {
      const cur = queue.shift()!;
      if (cur === id || visited.has(cur)) continue;
      visited.add(cur);
      for (const nxt of eqAdj.get(cur) || []) {
        if (nxt.peer !== id && !visited.has(nxt.peer)) queue.push(nxt.peer);
      }
    }
    if (visited.size > 0) equivalentsById.set(id, visited);
  }

  const ancestorsById = new Map<string, Set<string>>();
  for (const id of termById.keys()) {
    const visited = new Set<string>();
    const queue = [...(subAdj.get(id) || [])];
    while (queue.length > 0 && visited.size < 64) {
      const cur = queue.shift()!;
      if (cur === id || visited.has(cur)) continue;
      visited.add(cur);
      for (const nxt of subAdj.get(cur) || []) {
        if (nxt !== id && !visited.has(nxt)) queue.push(nxt);
      }
      for (const eq of equivalentsById.get(cur) || []) {
        if (eq !== id && !visited.has(eq)) queue.push(eq);
      }
    }
    if (visited.size > 0) ancestorsById.set(id, visited);
  }

  // Build canonical ObjectTypes with direct + inherited properties
  const objectTypes = new Map<string, KernelObjectType>();
  const directPropsByObj = new Map<string, PropertyRef[]>();

  for (const [id, t] of termById.entries()) {
    if (normalizedTypeById.get(id) !== 'entity') continue;
    const sourceTables = toStringList(t.source_tables);
    const canonicalTable = String(t.canonical_table || sourceTables[0] || '').trim();
    const effectiveTables =
      sourceTables.length > 0 ? sourceTables : canonicalTable ? [canonicalTable] : [];

    const directProps: PropertyRef[] = [];
    const seen = new Set<string>();
    const linkedPropIds = propIdsByObject.get(id) || new Set<string>();
    const canonicalLow = canonicalTable.toLowerCase();
    for (const m of mappings) {
      const tid = String(m.term_id || m.target_term || '').trim();
      const tbl = String(m.table || '').trim();
      const col = String(m.column || '').trim();
      if (!tbl || !col) continue;
      if (!linkedPropIds.has(tid) && !(canonicalLow && tbl.toLowerCase() === canonicalLow)) continue;
      const key = `${tid}|${col.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const pTerm = termById.get(tid);
      const rawDt =
        String(m.data_type || m.type || '').trim() ||
        String(pTerm?.data_type || '').trim() ||
        undefined;
      directProps.push({
        termId: tid,
        name: String(pTerm?.name || col),
        table: tbl,
        column: col,
        dataType: rawDt,
        aggregationSemantics: m.aggregation_semantics ? String(m.aggregation_semantics) : undefined,
      });
    }
    directPropsByObj.set(id, directProps);

    const rawKind = String(t.object_kind || 'entity').trim().toLowerCase();
    const objectKind: ObjectKind = (
      ['entity', 'event_fact', 'dimension', 'bridge', 'summary'].includes(rawKind)
        ? rawKind
        : 'entity'
    ) as ObjectKind;

    const rawId = t.identity && typeof t.identity === 'object' ? (t.identity as Record<string, unknown>) : undefined;
    const rawLc =
      t.business_lifecycle && typeof t.business_lifecycle === 'object'
        ? (t.business_lifecycle as Record<string, unknown>)
        : undefined;

    objectTypes.set(id, {
      id,
      name: String(t.name || id),
      rawType: String(t.type || 'entity'),
      type: 'entity',
      objectKind,
      canonicalTable: canonicalTable || directProps[0]?.table || '',
      sourceTables: effectiveTables,
      aliases: toStringList(t.aliases),
      identity: rawId
        ? {
            primary_keys: toStringList(rawId.primary_keys),
            business_keys: toStringList(rawId.business_keys),
            unique_keys: toStringList(rawId.unique_keys),
          }
        : undefined,
      businessLifecycle: rawLc
        ? {
            status_column: rawLc.status_column ? String(rawLc.status_column) : rawLc.column ? String(rawLc.column) : undefined,
            states: toStringList(rawLc.states),
            active_states: toStringList(rawLc.active_states),
            terminal_states: toStringList(rawLc.terminal_states),
          }
        : undefined,
      ancestors: Array.from(ancestorsById.get(id) || []).sort(),
      equivalents: Array.from(equivalentsById.get(id) || []).sort(),
      properties: [...directProps],
      raw: t,
    });
  }

  // Attach inherited properties from subclass_of ancestors and equivalent_class peers
  let inheritedPropertiesCount = 0;
  for (const obj of objectTypes.values()) {
    const existingCols = new Set(obj.properties.map((p) => p.column.toLowerCase()));
    for (const parentId of [...obj.ancestors, ...obj.equivalents]) {
      const parentProps = directPropsByObj.get(parentId) || [];
      for (const pp of parentProps) {
        if (existingCols.has(pp.column.toLowerCase())) continue;
        existingCols.add(pp.column.toLowerCase());
        obj.properties.push({ ...pp, inheritedFrom: parentId });
        inheritedPropertiesCount += 1;
      }
    }
  }

  // Derive lightweight OWL/RDFS inferred object relations (WITH executable join_keys where possible)
  const inferredKeys = new Set<string>();
  const inferredObjectRelations: KernelRelationEdge[] = [];
  const pushInferred = (edge: KernelRelationEdge) => {
    if (inferredObjectRelations.length >= maxInferences) return;
    if (edge.source === edge.target && edge.axiom !== 'symmetric') return;
    const key = `${edge.source}||${edge.relationType}||${edge.target}`;
    if (explicitTriples.has(key) || inferredKeys.has(key)) return;
    inferredKeys.add(key);
    inferredObjectRelations.push(edge);
  };

  // 1) inverse_of & symmetric
  for (const e of explicitObjectRelations) {
    const invPred = e.inverseOf || BUILTIN_INVERSES[e.relationType] || '';
    if (invPred && e.source !== e.target) {
      pushInferred({
        id: `inf_inv_${e.id}_${invPred}`,
        source: e.target,
        relationType: invPred,
        target: e.source,
        domain: e.range,
        range: e.domain,
        cardinality: flipCardinality(e.cardinality),
        viaTable: e.viaTable,
        joinKeys: e.joinKeys.length > 0 ? reverseJoinKeys(e.joinKeys) : [],
        isInferred: true,
        axiom: 'inverse_of',
        derivedFrom: [e.id],
        explanation: `由逆关系公理 ${e.relationType} ↔ ${invPred} 推导`,
      });
    }
    if ((e.isSymmetric || SYMMETRIC_TYPES.has(e.relationType)) && e.source !== e.target) {
      pushInferred({
        id: `inf_sym_${e.id}`,
        source: e.target,
        relationType: e.relationType,
        target: e.source,
        domain: e.range,
        range: e.domain,
        cardinality: flipCardinality(e.cardinality),
        viaTable: e.viaTable,
        joinKeys: e.joinKeys.length > 0 ? reverseJoinKeys(e.joinKeys) : [],
        isInferred: true,
        axiom: 'symmetric',
        derivedFrom: [e.id],
        explanation: `由对称关系公理 ${e.relationType} 推导`,
      });
    }
  }

  // 2) equivalent_class transfer (NEVER blindly copy join_keys across different physical tables!)
  const resolveEquivalentJoinKeys = (
    edge: KernelRelationEdge,
    side: 'source' | 'target',
    peerId: string
  ): { joinKeys: StructuredJoinKey[]; viaTable?: string; reason?: string } => {
    if (edge.joinKeys.length === 0) return { joinKeys: [] };
    if (edge.viaTable) {
      // N:M bridge keys belong to the original table pair; require explicit relation mapping
      return { joinKeys: [], reason: 'bridge_requires_explicit_mapping' };
    }
    const origId = side === 'source' ? edge.source : edge.target;
    const origObj = objectTypes.get(origId);
    const peerObj = objectTypes.get(peerId);
    const origTbl = String(origObj?.canonicalTable || '').trim().toLowerCase();
    const peerTbl = String(peerObj?.canonicalTable || '').trim().toLowerCase();
    if (!origTbl || !peerTbl) {
      return { joinKeys: [], reason: 'missing_canonical_table' };
    }
    if (origTbl === peerTbl) {
      // Same underlying physical table — safe to preserve join_keys verbatim
      return { joinKeys: edge.joinKeys.map((k) => ({ ...k })) };
    }

    const peerCols = mappedColumnsByTable.get(peerTbl);
    if (!peerCols || peerCols.size === 0) {
      // Fail-closed: peer physical table has no verified column mappings
      return { joinKeys: [], reason: 'peer_table_unmapped' };
    }

    const remapped: StructuredJoinKey[] = [];
    for (const jk of edge.joinKeys) {
      const origCol = (side === 'source' ? jk.source_column : jk.target_column).toLowerCase();
      if (!peerCols.has(origCol)) {
        return { joinKeys: [], reason: `peer_missing_column:${peerTbl}.${origCol}` };
      }
      const origDt = dataTypeByTableCol.get(`${origTbl}.${origCol}`);
      const peerDt = dataTypeByTableCol.get(`${peerTbl}.${origCol}`);
      const fOrig = normalizeTypeFamily(origDt);
      const fPeer = normalizeTypeFamily(peerDt);
      if (fOrig && fPeer && fOrig !== fPeer) {
        return { joinKeys: [], reason: `peer_type_mismatch:${origCol}` };
      }
      remapped.push(
        side === 'source'
          ? { ...jk, source_table: peerObj!.canonicalTable }
          : { ...jk, target_table: peerObj!.canonicalTable }
      );
    }
    return { joinKeys: remapped };
  };

  if (eqAdj.size > 0) {
    for (const e of explicitObjectRelations) {
      if (EQUIVALENT_TYPES.has(e.relationType)) continue;
      for (const eq of eqAdj.get(e.source) || []) {
        if (eq.peer === e.target) continue;
        const resolved = resolveEquivalentJoinKeys(e, 'source', eq.peer);
        pushInferred({
          id: `inf_eq_${eq.id}_${e.id}`,
          source: eq.peer,
          relationType: e.relationType,
          target: e.target,
          cardinality: e.cardinality,
          viaTable: resolved.viaTable,
          joinKeys: resolved.joinKeys,
          isInferred: true,
          axiom: 'equivalent_class',
          derivedFrom: [eq.id, e.id],
          explanation:
            resolved.joinKeys.length > 0
              ? `由等价类 ${eq.peer} ≡ ${e.source} 迁移关系 ${e.relationType}（已校验物理映射并重映射连接键）`
              : `由等价类 ${eq.peer} ≡ ${e.source} 迁移语义关系 ${e.relationType}（未通过新对象物理映射校验，不可直接用于 JOIN）`,
        });
      }
      for (const eq of eqAdj.get(e.target) || []) {
        if (e.source === eq.peer) continue;
        const resolved = resolveEquivalentJoinKeys(e, 'target', eq.peer);
        pushInferred({
          id: `inf_eq_${e.id}_${eq.id}`,
          source: e.source,
          relationType: e.relationType,
          target: eq.peer,
          cardinality: e.cardinality,
          viaTable: resolved.viaTable,
          joinKeys: resolved.joinKeys,
          isInferred: true,
          axiom: 'equivalent_class',
          derivedFrom: [e.id, eq.id],
          explanation:
            resolved.joinKeys.length > 0
              ? `由等价类 ${e.target} ≡ ${eq.peer} 迁移关系 ${e.relationType}（已校验物理映射并重映射连接键）`
              : `由等价类 ${e.target} ≡ ${eq.peer} 迁移语义关系 ${e.relationType}（未通过新对象物理映射校验，不可直接用于 JOIN）`,
        });
      }
    }
  }

  // 3) Bounded transitive closure
  const transByPred = new Map<string, Map<string, KernelRelationEdge[]>>();
  for (const e of explicitObjectRelations) {
    if (!e.isTransitive && !TRANSITIVE_TYPES.has(e.relationType)) continue;
    const pm = transByPred.get(e.relationType) || new Map();
    const list = pm.get(e.source) || [];
    list.push(e);
    pm.set(e.source, list);
    transByPred.set(e.relationType, pm);
  }
  for (const [pred, adjMap] of transByPred.entries()) {
    for (const start of Array.from(adjMap.keys()).sort()) {
      const visited = new Set<string>([start]);
      const queue: { cur: string; depth: number; via: string[] }[] = [
        { cur: start, depth: 0, via: [] },
      ];
      while (queue.length > 0 && inferredObjectRelations.length < maxInferences) {
        const node = queue.shift()!;
        if (node.depth >= maxDepth) continue;
        for (const nxt of adjMap.get(node.cur) || []) {
          if (visited.has(nxt.target)) continue;
          visited.add(nxt.target);
          const via = [...node.via, nxt.id];
          if (node.depth >= 1) {
            pushInferred({
              id: `inf_tr_${pred}_${start}_${nxt.target}`,
              source: start,
              relationType: pred,
              target: nxt.target,
              joinKeys: [],
              isInferred: true,
              axiom: 'transitive',
              derivedFrom: via,
              explanation: `由传递公理 ${pred}（${via.length} 跳）推导`,
            });
          }
          queue.push({ cur: nxt.target, depth: node.depth + 1, via });
        }
      }
    }
  }

  // 4) Two-hop property chains (with executable chainSteps when both hops have join_keys!)
  const chains: { first: string; second: string; implies: string; ruleId: string }[] = [];
  for (const c of constraints) {
    const pc = c.property_chain as { first?: string; second?: string; implies?: string } | undefined;
    if (pc && pc.first && pc.second && pc.implies) {
      chains.push({
        first: String(pc.first).trim().toLowerCase(),
        second: String(pc.second).trim().toLowerCase(),
        implies: String(pc.implies).trim().toLowerCase(),
        ruleId: String(c.id || 'property_chain'),
      });
    }
  }
  for (const e of explicitObjectRelations) {
    const rc = e.raw?.property_chain;
    if (Array.isArray(rc) && rc.length === 2) {
      chains.push({
        first: String(rc[0]).trim().toLowerCase(),
        second: String(rc[1]).trim().toLowerCase(),
        implies: e.relationType,
        ruleId: e.id,
      });
    }
  }
  if (chains.length > 0) {
    const byPred = new Map<string, KernelRelationEdge[]>();
    for (const e of explicitObjectRelations) {
      const list = byPred.get(e.relationType) || [];
      list.push(e);
      byPred.set(e.relationType, list);
    }
    for (const ch of chains) {
      for (const e1 of byPred.get(ch.first) || []) {
        for (const e2 of byPred.get(ch.second) || []) {
          if (e1.target !== e2.source || e1.source === e2.target) continue;
          const midObj = objectTypes.get(e1.target);
          const hasExecutableChain = e1.joinKeys.length > 0 && e2.joinKeys.length > 0;
          pushInferred({
            id: `inf_pc_${ch.ruleId}_${e1.id}_${e2.id}`,
            source: e1.source,
            relationType: ch.implies,
            target: e2.target,
            joinKeys: [],
            chainSteps: hasExecutableChain
              ? [
                  {
                    relationId: e1.id,
                    source: e1.source,
                    target: e1.target,
                    intermediateTable: midObj?.canonicalTable || e1.joinKeys[0].target_table,
                    joinKeys: e1.joinKeys,
                    viaTable: e1.viaTable,
                  },
                  {
                    relationId: e2.id,
                    source: e2.source,
                    target: e2.target,
                    joinKeys: e2.joinKeys,
                    viaTable: e2.viaTable,
                  },
                ]
              : undefined,
            isInferred: true,
            axiom: 'property_chain',
            derivedFrom: [ch.ruleId, e1.id, e2.id],
            explanation: `由属性链 ${ch.first} ∘ ${ch.second} ⇒ ${ch.implies} 推导`,
          });
        }
      }
    }
  }

  // Executable semantics diagnostics (join_keys mapped? aggregate data types numeric?)
  const diagnostics: KernelDiagnostic[] = [];
  if (mappedColumnsByTable.size > 0) {
    for (const e of [...explicitObjectRelations, ...inferredObjectRelations]) {
      for (const jk of e.joinKeys) {
        const srcCols = mappedColumnsByTable.get(jk.source_table.toLowerCase());
        if (srcCols && !srcCols.has(jk.source_column.toLowerCase())) {
          diagnostics.push({
            code: 'JOIN_KEY_UNMAPPED',
            severity: 'warning',
            target: e.id,
            message: `关系 ${e.id} 的连接键 ${jk.source_table}.${jk.source_column} 未在物理映射中登记`,
          });
        }
        const dstCols = mappedColumnsByTable.get(jk.target_table.toLowerCase());
        if (dstCols && !dstCols.has(jk.target_column.toLowerCase())) {
          diagnostics.push({
            code: 'JOIN_KEY_UNMAPPED',
            severity: 'warning',
            target: e.id,
            message: `关系 ${e.id} 的连接键 ${jk.target_table}.${jk.target_column} 未在物理映射中登记`,
          });
        }
      }
    }
  }

  for (const m of mappings) {
    const agg = String(m.aggregation_semantics || '').trim().toUpperCase();
    if (!agg.startsWith('SUM(') && !agg.startsWith('AVG(')) continue;
    const tbl = String(m.table || '').trim().toLowerCase();
    const col = String(m.column || '').trim().toLowerCase();
    const dt =
      String(m.data_type || m.type || '').trim() ||
      dataTypeByTableCol.get(`${tbl}.${col}`) ||
      '';
    if (dt && NON_NUMERIC_TYPE_RE.test(dt)) {
      diagnostics.push({
        code: 'AGGREGATE_TYPE_MISMATCH',
        severity: 'warning',
        target: String(m.id || `${tbl}.${col}`),
        message: `映射 ${tbl}.${col} 的数据类型为 ${dt}，但配置了数值聚合 ${agg}`,
      });
    }
  }

  const allObjectRelations = [...explicitObjectRelations, ...inferredObjectRelations];
  const executableObjectRelations = allObjectRelations.filter(
    (e) => e.joinKeys.length > 0 || (e.chainSteps && e.chainSteps.length >= 2)
  ).length;
  const multiShardObjects = Array.from(objectTypes.values()).filter(
    (o) => o.sourceTables.length > 1
  ).length;

  return {
    termById,
    normalizedTypeById,
    objectTypes,
    propertyOwnerMap,
    mappedColumnsByTable,
    dataTypeByTableCol,
    ancestorsById,
    equivalentsById,
    explicitObjectRelations,
    inferredObjectRelations,
    allObjectRelations,
    diagnostics,
    stats: {
      terms: termById.size,
      object_types: objectTypes.size,
      explicit_object_relations: explicitObjectRelations.length,
      inferred_object_relations: inferredObjectRelations.length,
      executable_object_relations: executableObjectRelations,
      inherited_properties_count: inheritedPropertiesCount,
      multi_shard_objects: multiShardObjects,
    },
  };
}
