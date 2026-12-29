export type OntologyRecordsMap = {
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  evidence?: Record<string, unknown>[];
};

export interface ConsistencyIssue {
  code: string;
  severity: 'error' | 'warning' | 'info';
  target?: string;
  message: string;
}

export interface ConsistencyReport {
  version?: string;
  consistent: boolean;
  summary: {
    terms: number;
    mappings: number;
    relations: number;
    constraints: number;
    errors: number;
    warnings: number;
    info: number;
  };
  issues: ConsistencyIssue[];
  hidden_items_for_caller?: number;
}

export interface OntologyPathResult {
  version?: string;
  source: string;
  target: string;
  source_term_ids?: string[];
  target_term_ids?: string[];
  join_path_found: boolean;
  ambiguity_warning?: string;
  message?: string;
  paths: {
    hops: number;
    is_default?: boolean;
    nodes: { id: string; name: string; tables: string[] }[];
    edges: {
      id: string;
      relation_type: string;
      direction: 'outbound' | 'inbound';
      cardinality?: string;
      is_default?: boolean;
      connection_condition?: string;
      description?: string;
    }[];
    join_conditions: string[];
    impacted_constraints: Record<string, unknown>[];
  }[];
  hidden_items_for_caller?: number;
}

export interface TriggeredConstraint {
  id: string;
  constraint_type?: string;
  severity: string;
  target: string | null;
  scope?: string;
  description?: string;
  reasons: string[];
}

export interface RuleInference {
  rule_id: string;
  conditions: string[];
  conclusions: string[];
  explanation: string;
}

export interface AxiomInference {
  axiom:
    | 'inverse_of'
    | 'symmetric'
    | 'transitive'
    | 'equivalent_class'
    | 'property_chain';
  source: string;
  relation_type: string;
  target: string;
  derived_from: string[];
  explanation: string;
}

export interface ReasoningResult {
  query: string;
  matched_terms: Record<string, unknown>[];
  triggered_constraints: TriggeredConstraint[];
  rule_inferences: RuleInference[];
  axiom_inferences: AxiomInference[];
  paths: OntologyPathResult | null;
  consistency: ConsistencyReport | null;
  provenance: {
    ontology_version: string;
    used_terms: string[];
    used_relations: string[];
    used_constraints: string[];
    permission_filtered: boolean;
  };
  hidden_items_for_caller?: number;
}

function tokenize(text: string): Set<string> {
  const norm = String(text || '').toLowerCase().replace(/_/g, ' ');
  const out = new Set<string>();
  const matches = norm.match(/[a-z0-9\u4e00-\u9fff]+/g) || [];
  for (const raw of matches) {
    if (raw.length <= 1) continue;
    out.add(raw);
    const cjkRuns = raw.match(/[\u4e00-\u9fff]+/g) || [];
    for (const run of cjkRuns) {
      if (run.length <= 2) {
        out.add(run);
      } else {
        for (let i = 0; i < run.length - 1; i++) {
          out.add(run.slice(i, i + 2));
        }
      }
    }
  }
  return out;
}

const HIERARCHICAL_TYPES = new Set([
  'subclass_of',
  'is_a',
  'inherits',
  'parent_of',
  'part_of',
]);

const SUBSUMPTION_TYPES = new Set(['subclass_of', 'is_a', 'inherits']);
const EQUIVALENT_TYPES = new Set(['equivalent_class', 'same_as']);
const SYMMETRIC_TYPES = new Set([
  'disjoint_with',
  'equivalent_class',
  'same_as',
  'symmetric_with',
]);
const TRANSITIVE_TYPES = new Set([
  'subclass_of',
  'is_a',
  'inherits',
  'part_of',
  'located_in',
  'ancestor_of',
]);
const BUILTIN_INVERSES: Record<string, string> = {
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

export function checkConsistency(records: OntologyRecordsMap): ConsistencyReport {
  const terms = records.terms || [];
  const mappings = records.mappings || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];

  const termIds = new Set<string>();
  const termTypes = new Map<string, string>();
  const issues: ConsistencyIssue[] = [];

  for (const t of terms) {
    const tid = String(t.id || '').trim();
    if (!tid) {
      issues.push({
        code: 'TERM_MISSING_ID',
        severity: 'error',
        message: '存在缺少 id 的术语记录',
      });
      continue;
    }
    if (termIds.has(tid)) {
      issues.push({
        code: 'DUPLICATE_TERM_ID',
        severity: 'error',
        target: tid,
        message: `术语 ID 重复: ${tid}`,
      });
    }
    termIds.add(tid);
    termTypes.set(tid, String(t.type || '').trim().toLowerCase());
  }

  const mapOwners = new Map<string, Set<string>>();
  for (const m of mappings) {
    const mid = String(m.id || '').trim();
    const tid = String(m.term_id || m.target_term || '').trim();
    const tbl = String(m.table || '').trim().toLowerCase();
    const col = String(m.column || '').trim().toLowerCase();
    if (tid && !termIds.has(tid)) {
      issues.push({
        code: 'DANGLING_MAPPING_TERM',
        severity: 'error',
        target: mid || `${tbl}.${col}`,
        message: `映射 ${mid} 指向不存在的术语 ${tid}`,
      });
    }
    if (tbl && col) {
      const key = `${tbl}.${col}`;
      const set = mapOwners.get(key) || new Set<string>();
      set.add(tid || mid);
      mapOwners.set(key, set);
    }
  }
  for (const [colKey, owners] of mapOwners.entries()) {
    if (owners.size > 1) {
      issues.push({
        code: 'DUPLICATE_MAPPING',
        severity: 'warning',
        target: colKey,
        message: `物理列 ${colKey} 被多个术语映射: ${Array.from(owners).sort().join(', ')}`,
      });
    }
  }

  const adj = new Map<string, { dst: string; id: string; rtype: string }[]>();
  for (const r of relations) {
    const rid = String(r.id || '').trim();
    const src = String(r.source || r.from_term || '').trim();
    const dst = String(r.target || r.to_term || '').trim();
    const rtype = String(r.relation_type || 'related_to').trim().toLowerCase();
    if (!src || !termIds.has(src)) {
      issues.push({
        code: 'DANGLING_RELATION_SOURCE',
        severity: 'error',
        target: rid,
        message: `关系 ${rid} 的源术语 ${src || '<empty>'} 不存在`,
      });
    }
    if (!dst || !termIds.has(dst)) {
      issues.push({
        code: 'DANGLING_RELATION_TARGET',
        severity: 'error',
        target: rid,
        message: `关系 ${rid} 的目标术语 ${dst || '<empty>'} 不存在`,
      });
    }
    if (src && dst && src === dst) {
      issues.push({
        code: 'SELF_LOOP_RELATION',
        severity: 'warning',
        target: rid,
        message: `关系 ${rid} 存在自环: ${src} -> ${dst}`,
      });
    }
    if (termIds.has(src) && termIds.has(dst)) {
      const list = adj.get(src) || [];
      list.push({ dst, id: rid, rtype });
      adj.set(src, list);

      const dom = String(r.domain || '').trim().toLowerCase();
      const rng = String(r.range || '').trim().toLowerCase();
      if (dom && termTypes.get(src) && termTypes.get(src) !== dom) {
        issues.push({
          code: 'DOMAIN_MISMATCH',
          severity: 'warning',
          target: rid,
          message: `关系 ${rid} 源术语 ${src} 类型为 ${termTypes.get(src)}，与声明 domain=${dom} 不一致`,
        });
      }
      if (rng && termTypes.get(dst) && termTypes.get(dst) !== rng) {
        issues.push({
          code: 'RANGE_MISMATCH',
          severity: 'warning',
          target: rid,
          message: `关系 ${rid} 目标术语 ${dst} 类型为 ${termTypes.get(dst)}，与声明 range=${rng} 不一致`,
        });
      }
    }
  }

  // Detect inheritance cycles
  const color = new Map<string, number>();
  const stack: string[] = [];
  const seenSigs = new Set<string>();
  const dfs = (node: string) => {
    color.set(node, 1);
    stack.push(node);
    for (const edge of adj.get(node) || []) {
      if (!HIERARCHICAL_TYPES.has(edge.rtype)) continue;
      const st = color.get(edge.dst) || 0;
      if (st === 1) {
        const idx = stack.indexOf(edge.dst);
        const cyc = [...stack.slice(idx), edge.dst];
        const sig = Array.from(new Set(cyc)).sort().join('|');
        if (!seenSigs.has(sig)) {
          seenSigs.add(sig);
          issues.push({
            code: 'INHERITANCE_CYCLE',
            severity: 'error',
            target: cyc[0],
            message: `检测到循环继承: ${cyc.join(' -> ')}`,
          });
        }
      } else if (st === 0) {
        dfs(edge.dst);
      }
    }
    stack.pop();
    color.set(node, 2);
  };
  for (const node of Array.from(adj.keys()).sort()) {
    if ((color.get(node) || 0) === 0) dfs(node);
  }

  // OWL/RDFS axiom checks: disjoint_with conflicts, inverse_of hints, functional cardinality
  const disjointPairs = new Set<string>();
  const disjointAdj = new Map<string, Set<string>>();
  const subAdj = new Map<string, Set<string>>();
  const eqAdj = new Map<string, Set<string>>();
  const relationTypesPresent = new Set<string>();
  const relationIdsPresent = new Set<string>();
  const functionalTargets = new Map<string, Set<string>>();

  for (const r of relations) {
    const rid = String(r.id || '').trim();
    const src = String(r.source || r.from_term || '').trim();
    const dst = String(r.target || r.to_term || '').trim();
    const rtype = String(r.relation_type || 'related_to').trim().toLowerCase();
    if (rid) relationIdsPresent.add(rid);
    if (rtype) relationTypesPresent.add(rtype);
    if (!termIds.has(src) || !termIds.has(dst)) continue;

    if (rtype === 'disjoint_with' && src !== dst) {
      const pairKey = [src, dst].sort().join('||');
      disjointPairs.add(pairKey);
      const ds = disjointAdj.get(src) || new Set<string>();
      ds.add(dst);
      disjointAdj.set(src, ds);
      const dt = disjointAdj.get(dst) || new Set<string>();
      dt.add(src);
      disjointAdj.set(dst, dt);
    }
    if (SUBSUMPTION_TYPES.has(rtype) && src !== dst) {
      const sl = subAdj.get(src) || new Set<string>();
      sl.add(dst);
      subAdj.set(src, sl);
    }
    if (EQUIVALENT_TYPES.has(rtype) && src !== dst) {
      const ea = eqAdj.get(src) || new Set<string>();
      ea.add(dst);
      eqAdj.set(src, ea);
      const eb = eqAdj.get(dst) || new Set<string>();
      eb.add(src);
      eqAdj.set(dst, eb);
    }
    const card = String(r.cardinality || '').trim().toLowerCase();
    if (
      r.is_functional === true ||
      card === '1:1' ||
      card === 'n:1' ||
      card === 'many_to_one'
    ) {
      const fKey = `${src}||${rtype}`;
      const set = functionalTargets.get(fKey) || new Set<string>();
      set.add(dst);
      functionalTargets.set(fKey, set);
    }
  }

  for (const r of relations) {
    const inv = String(r.inverse_of || '').trim();
    if (
      inv &&
      !relationTypesPresent.has(inv.toLowerCase()) &&
      !relationIdsPresent.has(inv)
    ) {
      const rid = String(r.id || '').trim();
      issues.push({
        code: 'INVERSE_RELATION_HINT',
        severity: 'info',
        target: rid,
        message: `关系 ${rid} 声明了 inverse_of=${inv}，但当前视图中尚无显式反向关系（将在推理时自动补全）`,
      });
    }
  }

  for (const [fKey, targets] of functionalTargets.entries()) {
    if (targets.size > 1) {
      const [src, rtype] = fKey.split('||');
      issues.push({
        code: 'FUNCTIONAL_CARDINALITY_VIOLATION',
        severity: 'warning',
        target: src,
        message: `函数型关系 ${src} --[${rtype}]--> 指向多个目标: ${Array.from(targets).sort().join(', ')}`,
      });
    }
  }

  if (disjointPairs.size > 0) {
    const reportedDisjoint = new Set<string>();
    const getAncestorsAndEquivs = (start: string): Set<string> => {
      const visited = new Set<string>([start]);
      const queue = [start];
      while (queue.length > 0 && visited.size < 64) {
        const cur = queue.shift()!;
        for (const nxt of subAdj.get(cur) || []) {
          if (!visited.has(nxt)) {
            visited.add(nxt);
            queue.push(nxt);
          }
        }
        for (const nxt of eqAdj.get(cur) || []) {
          if (!visited.has(nxt)) {
            visited.add(nxt);
            queue.push(nxt);
          }
        }
      }
      return visited;
    };

    for (const tid of Array.from(termIds).sort()) {
      const closure = Array.from(getAncestorsAndEquivs(tid)).sort();
      for (let i = 0; i < closure.length; i++) {
        const a = closure[i];
        const disjointWithA = disjointAdj.get(a);
        if (!disjointWithA) continue;
        for (let j = i + 1; j < closure.length; j++) {
          const b = closure[j];
          if (!disjointWithA.has(b)) continue;
          const sig = `${tid}||${[a, b].sort().join('||')}`;
          if (reportedDisjoint.has(sig)) continue;
          reportedDisjoint.add(sig);
          issues.push({
            code: 'DISJOINT_CONFLICT',
            severity: 'error',
            target: tid,
            message: `检测到互斥公理冲突：${tid} 同时属于互斥概念 ${a} 与 ${b}`,
          });
        }
      }
    }
  }

  const constraintGroups = new Map<string, Record<string, unknown>[]>();
  for (const c of constraints) {
    const cid = String(c.id || '').trim();
    const tgt = String(c.target || '').trim();
    const ctype = String(c.constraint_type || '').trim().toLowerCase();
    if (tgt && !termIds.has(tgt)) {
      issues.push({
        code: 'DANGLING_CONSTRAINT_TARGET',
        severity: 'warning',
        target: cid,
        message: `约束 ${cid} 指向不存在的术语 ${tgt}`,
      });
    }
    if (tgt && ctype) {
      const key = `${tgt}::${ctype}`;
      const list = constraintGroups.get(key) || [];
      list.push(c);
      constraintGroups.set(key, list);
    }
  }
  for (const [key, group] of constraintGroups.entries()) {
    if (group.length < 2) continue;
    const [tgt, ctype] = key.split('::');
    const effects = new Set(group.map((g) => String(g.effect || '').trim().toLowerCase()).filter(Boolean));
    if (effects.has('allow') && effects.has('deny')) {
      issues.push({
        code: 'CONSTRAINT_CONFLICT',
        severity: 'error',
        target: tgt,
        message: `术语 ${tgt} 的 ${ctype} 约束存在相互矛盾的 allow/deny 规则`,
      });
    } else {
      issues.push({
        code: 'MULTIPLE_CONSTRAINTS',
        severity: 'info',
        target: tgt,
        message: `术语 ${tgt} 存在 ${group.length} 条同类型 (${ctype}) 约束，请确认是否冲突`,
      });
    }
  }

  const errors = issues.filter((i) => i.severity === 'error').length;
  const warnings = issues.filter((i) => i.severity === 'warning').length;
  const info = issues.filter((i) => i.severity === 'info').length;
  return {
    consistent: errors === 0,
    summary: {
      terms: terms.length,
      mappings: mappings.length,
      relations: relations.length,
      constraints: constraints.length,
      errors,
      warnings,
      info,
    },
    issues,
  };
}

function resolveTermIds(query: string, terms: Record<string, unknown>[]): string[] {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return [];
  const exact = terms
    .filter((t) => String(t.id || '').trim().toLowerCase() === q)
    .map((t) => String(t.id));
  if (exact.length > 0) return exact;
  return terms
    .filter((t) => {
      const tid = String(t.id || '').trim().toLowerCase();
      const name = String(t.name || '').trim().toLowerCase();
      const aliases = Array.isArray(t.aliases)
        ? t.aliases.map((a) => String(a).trim().toLowerCase())
        : [];
      return q === name || aliases.includes(q) || name.includes(q) || tid.includes(q);
    })
    .map((t) => String(t.id));
}

export function findOntologyPaths(
  records: OntologyRecordsMap,
  source: string,
  target: string,
  maxHops = 4,
  maxPaths = 5
): OntologyPathResult {
  const terms = records.terms || [];
  const mappings = records.mappings || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];

  const termById = new Map<string, Record<string, unknown>>();
  for (const t of terms) {
    if (t.id) termById.set(String(t.id), t);
  }
  const mapsByTerm = new Map<string, Record<string, unknown>[]>();
  for (const m of mappings) {
    const tid = String(m.term_id || m.target_term || '').trim();
    if (!tid) continue;
    const list = mapsByTerm.get(tid) || [];
    list.push(m);
    mapsByTerm.set(tid, list);
  }

  const adj = new Map<
    string,
    { nxt: string; rel: Record<string, unknown>; direction: 'outbound' | 'inbound' }[]
  >();
  for (const r of relations) {
    const s = String(r.source || r.from_term || '').trim();
    const t = String(r.target || r.to_term || '').trim();
    if (!termById.has(s) || !termById.has(t)) continue;
    const sl = adj.get(s) || [];
    sl.push({ nxt: t, rel: r, direction: 'outbound' });
    adj.set(s, sl);
    const tl = adj.get(t) || [];
    tl.push({ nxt: s, rel: r, direction: 'inbound' });
    adj.set(t, tl);
  }

  const srcIds = resolveTermIds(source, terms);
  const dstSet = new Set(resolveTermIds(target, terms));
  if (srcIds.length === 0 || dstSet.size === 0) {
    return {
      source,
      target,
      join_path_found: false,
      paths: [],
      message: '未在当前授权视图中找到匹配的源术语或目标术语。',
    };
  }

  const limit = Math.max(1, Math.min(Math.floor(maxHops || 4), 6));
  const queue: {
    cur: string;
    nodes: string[];
    edges: { rel: Record<string, unknown>; direction: 'outbound' | 'inbound' }[];
  }[] = srcIds.map((id) => ({ cur: id, nodes: [id], edges: [] }));

  const paths: OntologyPathResult['paths'] = [];
  while (queue.length > 0 && paths.length < maxPaths) {
    const item = queue.shift()!;
    if (dstSet.has(item.cur) && item.edges.length > 0) {
      const nodeSet = new Set(item.nodes);
      const impacted = constraints.filter(
        (c) =>
          nodeSet.has(String(c.target || '').trim()) ||
          String(c.scope || '').trim().toLowerCase() === 'global'
      );
      paths.push({
        hops: item.edges.length,
        is_default: item.edges.every((e) => e.rel.is_default === true),
        nodes: item.nodes.map((nid) => ({
          id: nid,
          name: String(termById.get(nid)?.name || nid),
          tables: Array.from(
            new Set(
              (mapsByTerm.get(nid) || [])
                .map((m) => String(m.table || '').trim())
                .filter(Boolean)
            )
          ).sort(),
        })),
        edges: item.edges.map((e) => ({
          id: String(e.rel.id || ''),
          relation_type: String(e.rel.relation_type || 'related_to'),
          direction: e.direction,
          cardinality: e.rel.cardinality ? String(e.rel.cardinality) : undefined,
          is_default: e.rel.is_default === true ? true : undefined,
          connection_condition: e.rel.connection_condition
            ? String(e.rel.connection_condition)
            : undefined,
          description: e.rel.description ? String(e.rel.description) : undefined,
        })),
        join_conditions: item.edges
          .map((e) => String(e.rel.connection_condition || '').trim())
          .filter(Boolean),
        impacted_constraints: impacted,
      });
      continue;
    }
    if (item.edges.length >= limit) continue;
    for (const edge of adj.get(item.cur) || []) {
      if (item.nodes.includes(edge.nxt)) continue;
      queue.push({
        cur: edge.nxt,
        nodes: [...item.nodes, edge.nxt],
        edges: [...item.edges, { rel: edge.rel, direction: edge.direction }],
      });
    }
  }

  paths.sort((a, b) => {
    if (Boolean(a.is_default) !== Boolean(b.is_default)) return a.is_default ? -1 : 1;
    return a.hops - b.hops;
  });
  const minHops = paths.length > 0 ? paths[0].hops : 0;
  const tiedShortest = paths.filter((p) => p.hops === minHops).length;
  const ambiguityWarning =
    tiedShortest > 1 && !paths[0].is_default
      ? `发现 ${tiedShortest} 条等价最短连接路径（未标记默认路径），请结合业务语义显式选择关系或标记 is_default。`
      : undefined;

  return {
    source,
    target,
    source_term_ids: srcIds,
    target_term_ids: Array.from(dstSet).sort(),
    join_path_found: paths.length > 0,
    ambiguity_warning: ambiguityWarning,
    paths,
  };
}

export function explainConstraints(
  records: OntologyRecordsMap,
  query: string,
  targetTermIds?: Set<string>
): TriggeredConstraint[] {
  const qLow = String(query || '').trim().toLowerCase();
  const qTokens = tokenize(qLow);
  const out: TriggeredConstraint[] = [];
  for (const c of records.constraints || []) {
    const reasons: string[] = [];
    const tgt = String(c.target || '').trim();
    if (targetTermIds && tgt && targetTermIds.has(tgt)) {
      reasons.push(`关联目标术语 ${tgt}`);
    }
    const kws = Array.isArray(c.trigger_keywords) ? c.trigger_keywords : [];
    for (const kwRaw of kws) {
      const kw = String(kwRaw || '').trim();
      const kwLow = kw.toLowerCase();
      if (!kwLow) continue;
      const kwTokens = tokenize(kwLow);
      let tokHit = false;
      for (const kt of kwTokens) {
        if (qTokens.has(kt)) {
          tokHit = true;
          break;
        }
      }
      if (qLow.includes(kwLow) || tokHit) {
        reasons.push(`命中触发词「${kw}」`);
        break;
      }
    }
    const scope = String(c.scope || '').trim().toLowerCase();
    const ctype = String(c.constraint_type || '').trim().toLowerCase();
    if (!tgt && (scope === 'global' || ctype === 'security')) {
      reasons.push('全局/安全强制约束');
    }
    if (reasons.length > 0) {
      out.push({
        id: String(c.id || ''),
        constraint_type: c.constraint_type ? String(c.constraint_type) : undefined,
        severity: String(c.severity || 'warn'),
        target: tgt || null,
        scope: c.scope ? String(c.scope) : undefined,
        description: c.description ? String(c.description) : undefined,
        reasons,
      });
    }
  }
  return out;
}

export function evaluateIfThenRules(
  records: OntologyRecordsMap,
  facts?: string[] | Record<string, unknown>
): RuleInference[] {
  const tokens = new Set<string>();
  if (Array.isArray(facts)) {
    for (const f of facts) {
      tokens.add(String(f).trim().toLowerCase());
      for (const tk of tokenize(String(f))) tokens.add(tk);
    }
  } else if (facts && typeof facts === 'object') {
    for (const [k, v] of Object.entries(facts)) {
      tokens.add(`${k}=${v}`.toLowerCase());
      for (const tk of tokenize(`${k} ${v}`)) tokens.add(tk);
    }
  }

  const fired = new Set<string>();
  const derived: RuleInference[] = [];
  let changed = true;
  while (changed) {
    changed = false;
    for (const c of records.constraints || []) {
      const cid = String(c.id || '');
      if (fired.has(cid)) continue;
      const rule = c.rule as { if?: unknown; conditions?: unknown; then?: unknown; conclusion?: unknown } | undefined;
      if (!rule || typeof rule !== 'object') continue;
      const conds = Array.isArray(rule.if)
        ? rule.if
        : Array.isArray(rule.conditions)
          ? rule.conditions
          : [];
      const thenRaw = rule.then ?? rule.conclusion;
      if (conds.length === 0 || !thenRaw) continue;
      const ok = conds.every((cond) => tokens.has(String(cond).trim().toLowerCase()));
      if (!ok) continue;
      fired.add(cid);
      const conclusions = Array.isArray(thenRaw) ? thenRaw.map(String) : [String(thenRaw)];
      for (const item of conclusions) {
        tokens.add(item.trim().toLowerCase());
        for (const tk of tokenize(item)) tokens.add(tk);
      }
      derived.push({
        rule_id: cid,
        conditions: conds.map(String),
        conclusions,
        explanation: String(
          c.description || `IF ${conds.join(' AND ')} THEN ${conclusions.join(', ')}`
        ),
      });
      changed = true;
    }
  }
  return derived;
}

export function inferAxioms(
  records: OntologyRecordsMap,
  maxDepth = 4,
  maxInferences = 100
): AxiomInference[] {
  const terms = records.terms || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];
  const termIds = new Set<string>(
    terms.map((t) => String(t.id || '').trim()).filter(Boolean)
  );

  const explicitTriples = new Set<string>();
  const inferredKeys = new Set<string>();
  const out: AxiomInference[] = [];

  type RelEdge = { id: string; src: string; rtype: string; dst: string; raw: Record<string, unknown> };
  const validEdges: RelEdge[] = [];
  for (const r of relations) {
    const src = String(r.source || r.from_term || '').trim();
    const dst = String(r.target || r.to_term || '').trim();
    const rtype = String(r.relation_type || 'related_to').trim().toLowerCase();
    const id = String(r.id || `${src}_${rtype}_${dst}`).trim();
    if (!termIds.has(src) || !termIds.has(dst)) continue;
    explicitTriples.add(`${src}||${rtype}||${dst}`);
    validEdges.push({ id, src, rtype, dst, raw: r });
  }

  const pushInference = (item: AxiomInference) => {
    if (out.length >= maxInferences) return;
    if (item.source === item.target && item.axiom !== 'symmetric') return;
    const key = `${item.source}||${item.relation_type}||${item.target}`;
    if (explicitTriples.has(key) || inferredKeys.has(key)) return;
    inferredKeys.add(key);
    out.push(item);
  };

  // 1) Inverse & Symmetric axioms
  for (const e of validEdges) {
    const declaredInverse = String(e.raw.inverse_of || '').trim().toLowerCase();
    const invPred = declaredInverse || BUILTIN_INVERSES[e.rtype] || '';
    if (invPred && e.src !== e.dst) {
      pushInference({
        axiom: 'inverse_of',
        source: e.dst,
        relation_type: invPred,
        target: e.src,
        derived_from: [e.id],
        explanation: `由逆关系公理 ${e.rtype} ↔ ${invPred} 推导`,
      });
    }
    if (
      (e.raw.is_symmetric === true || SYMMETRIC_TYPES.has(e.rtype)) &&
      e.src !== e.dst
    ) {
      pushInference({
        axiom: 'symmetric',
        source: e.dst,
        relation_type: e.rtype,
        target: e.src,
        derived_from: [e.id],
        explanation: `由对称关系公理 ${e.rtype} 推导`,
      });
    }
  }

  // 2) Equivalent-class transfer
  const eqAdj = new Map<string, { peer: string; id: string }[]>();
  for (const e of validEdges) {
    if (!EQUIVALENT_TYPES.has(e.rtype) || e.src === e.dst) continue;
    const la = eqAdj.get(e.src) || [];
    la.push({ peer: e.dst, id: e.id });
    eqAdj.set(e.src, la);
    const lb = eqAdj.get(e.dst) || [];
    lb.push({ peer: e.src, id: e.id });
    eqAdj.set(e.dst, lb);
  }
  if (eqAdj.size > 0) {
    for (const e of validEdges) {
      if (EQUIVALENT_TYPES.has(e.rtype)) continue;
      for (const eq of eqAdj.get(e.src) || []) {
        if (eq.peer !== e.dst) {
          pushInference({
            axiom: 'equivalent_class',
            source: eq.peer,
            relation_type: e.rtype,
            target: e.dst,
            derived_from: [eq.id, e.id],
            explanation: `由等价类 ${eq.peer} ≡ ${e.src} 迁移关系 ${e.rtype}`,
          });
        }
      }
      for (const eq of eqAdj.get(e.dst) || []) {
        if (e.src !== eq.peer) {
          pushInference({
            axiom: 'equivalent_class',
            source: e.src,
            relation_type: e.rtype,
            target: eq.peer,
            derived_from: [e.id, eq.id],
            explanation: `由等价类 ${e.dst} ≡ ${eq.peer} 迁移关系 ${e.rtype}`,
          });
        }
      }
    }
  }

  // 3) Bounded transitive closure
  const depthLimit = Math.max(2, Math.min(Math.floor(maxDepth || 4), 6));
  const transByPred = new Map<string, Map<string, { dst: string; id: string }[]>>();
  for (const e of validEdges) {
    if (e.raw.is_transitive !== true && !TRANSITIVE_TYPES.has(e.rtype)) continue;
    const predMap = transByPred.get(e.rtype) || new Map();
    const list = predMap.get(e.src) || [];
    list.push({ dst: e.dst, id: e.id });
    predMap.set(e.src, list);
    transByPred.set(e.rtype, predMap);
  }
  for (const [pred, adjMap] of transByPred.entries()) {
    for (const start of Array.from(adjMap.keys()).sort()) {
      const visited = new Set<string>([start]);
      const queue: { cur: string; depth: number; via: string[] }[] = [
        { cur: start, depth: 0, via: [] },
      ];
      while (queue.length > 0 && out.length < maxInferences) {
        const node = queue.shift()!;
        if (node.depth >= depthLimit) continue;
        for (const nxt of adjMap.get(node.cur) || []) {
          if (visited.has(nxt.dst)) continue;
          visited.add(nxt.dst);
          const via = [...node.via, nxt.id];
          if (node.depth >= 1) {
            pushInference({
              axiom: 'transitive',
              source: start,
              relation_type: pred,
              target: nxt.dst,
              derived_from: via,
              explanation: `由传递公理 ${pred}（${via.length} 跳）推导`,
            });
          }
          queue.push({ cur: nxt.dst, depth: node.depth + 1, via });
        }
      }
    }
  }

  // 4) Two-hop property chains (from constraints.property_chain or relation.property_chain)
  const chains: { first: string; second: string; implies: string; ruleId: string }[] = [];
  for (const c of constraints) {
    const pc = c.property_chain as
      | { first?: string; second?: string; implies?: string }
      | undefined;
    if (pc && pc.first && pc.second && pc.implies) {
      chains.push({
        first: String(pc.first).trim().toLowerCase(),
        second: String(pc.second).trim().toLowerCase(),
        implies: String(pc.implies).trim().toLowerCase(),
        ruleId: String(c.id || 'property_chain'),
      });
    }
  }
  for (const e of validEdges) {
    const rawChain = e.raw.property_chain;
    if (Array.isArray(rawChain) && rawChain.length === 2) {
      chains.push({
        first: String(rawChain[0]).trim().toLowerCase(),
        second: String(rawChain[1]).trim().toLowerCase(),
        implies: e.rtype,
        ruleId: e.id,
      });
    }
  }
  if (chains.length > 0) {
    const edgesByPred = new Map<string, RelEdge[]>();
    for (const e of validEdges) {
      const list = edgesByPred.get(e.rtype) || [];
      list.push(e);
      edgesByPred.set(e.rtype, list);
    }
    for (const ch of chains) {
      const firstEdges = edgesByPred.get(ch.first) || [];
      const secondEdges = edgesByPred.get(ch.second) || [];
      for (const e1 of firstEdges) {
        for (const e2 of secondEdges) {
          if (e1.dst !== e2.src || e1.src === e2.dst) continue;
          pushInference({
            axiom: 'property_chain',
            source: e1.src,
            relation_type: ch.implies,
            target: e2.dst,
            derived_from: [ch.ruleId, e1.id, e2.id],
            explanation: `由属性链 ${ch.first} ∘ ${ch.second} ⇒ ${ch.implies} 推导`,
          });
        }
      }
    }
  }

  return out;
}

export function reasonOverOntology(
  records: OntologyRecordsMap,
  options: {
    ontologyVersion: string;
    query?: string;
    source?: string;
    target?: string;
    facts?: string[] | Record<string, unknown>;
    includeConsistency?: boolean;
    maxHops?: number;
  }
): ReasoningResult {
  const query = String(options.query || '').trim();
  const qTokens = tokenize(query);
  const terms = records.terms || [];
  const matchedIds = new Set<string>();

  for (const t of terms) {
    const tid = String(t.id || '').trim();
    const aliases = Array.isArray(t.aliases) ? t.aliases.map(String) : [];
    const hay = [tid, String(t.name || ''), String(t.definition || ''), ...aliases]
      .join(' ')
      .toLowerCase();
    if (!query) continue;
    let hit = hay.includes(query.toLowerCase());
    if (!hit) {
      for (const tk of tokenize(hay)) {
        if (qTokens.has(tk)) {
          hit = true;
          break;
        }
      }
    }
    if (hit) matchedIds.add(tid);
  }

  const paths =
    options.source && options.target
      ? findOntologyPaths(records, options.source, options.target, options.maxHops ?? 4)
      : null;

  if (paths) {
    for (const p of paths.paths) {
      for (const n of p.nodes) {
        if (n.id) matchedIds.add(n.id);
      }
    }
  }

  const triggered = explainConstraints(records, query, matchedIds);
  const inferences = evaluateIfThenRules(
    records,
    options.facts !== undefined ? options.facts : Array.from(qTokens)
  );
  const axiomInferences = inferAxioms(records, options.maxHops ?? 4);
  const consistency = options.includeConsistency !== false ? checkConsistency(records) : null;

  const usedRelations = Array.from(
    new Set(
      (paths?.paths || [])
        .flatMap((p) => p.edges.map((e) => e.id))
        .filter(Boolean)
    )
  ).sort();

  return {
    query,
    matched_terms: terms.filter((t) => matchedIds.has(String(t.id || ''))),
    triggered_constraints: triggered,
    rule_inferences: inferences,
    axiom_inferences: axiomInferences,
    paths,
    consistency,
    provenance: {
      ontology_version: options.ontologyVersion,
      used_terms: Array.from(matchedIds).sort(),
      used_relations: usedRelations,
      used_constraints: Array.from(
        new Set(triggered.map((c) => c.id).filter(Boolean))
      ).sort(),
      permission_filtered: true,
    },
  };
}
