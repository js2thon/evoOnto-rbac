import type { OntologyRecordsMap } from './reasoningEngine.ts';
import type { ServerUserRecord } from './store.ts';

export type ImpactFamily = 'terms' | 'mappings' | 'relations' | 'constraints';

export interface ImpactEvalCaseRef {
  id: string;
  question: string;
  expectedTerms?: string[];
  expectedConstraints?: string[];
  pathSource?: string;
  pathTarget?: string;
}

export interface OntologyImpactReport {
  family: ImpactFamily;
  id: string;
  severity: 'low' | 'medium' | 'high';
  affectedMappings: { id: string; table: string; column: string }[];
  affectedRelations: { id: string; source: string; target: string; relation_type: string }[];
  affectedConstraints: { id: string; target: string; constraint_type: string; severity: string }[];
  affectedMetrics: { id: string; name: string }[];
  affectedDerivedMetrics: { id: string; name: string; formula: string }[];
  affectedDefaultPaths: { id: string; source: string; target: string }[];
  affectedEvalCases: { id: string; question: string }[];
  affectedTables: string[];
  affectedUsersCount: number;
  summary: string;
}

export function analyzeOntologyImpact(
  records: OntologyRecordsMap,
  family: ImpactFamily,
  id: string,
  users: ServerUserRecord[] = [],
  evalCases: ImpactEvalCaseRef[] = []
): OntologyImpactReport {
  const targetId = String(id || '').trim();
  const terms = records.terms || [];
  const mappings = records.mappings || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];

  const affectedTermIds = new Set<string>();
  const affectedColumns = new Set<string>();
  const affectedMappings: OntologyImpactReport['affectedMappings'] = [];
  const affectedRelations: OntologyImpactReport['affectedRelations'] = [];
  const affectedConstraints: OntologyImpactReport['affectedConstraints'] = [];
  const affectedTables = new Set<string>();

  if (family === 'terms') {
    affectedTermIds.add(targetId);
    for (const m of mappings) {
      const tid = String(m.term_id || m.target_term || '').trim();
      if (tid === targetId) {
        affectedMappings.push({
          id: String(m.id || ''),
          table: String(m.table || ''),
          column: String(m.column || ''),
        });
        if (m.table) affectedTables.add(String(m.table));
        if (m.column) affectedColumns.add(String(m.column).toLowerCase());
      }
    }
    for (const r of relations) {
      const src = String(r.source || r.from_term || '').trim();
      const dst = String(r.target || r.to_term || '').trim();
      if (src === targetId || dst === targetId) {
        affectedRelations.push({
          id: String(r.id || ''),
          source: src,
          target: dst,
          relation_type: String(r.relation_type || 'related_to'),
        });
      }
    }
    for (const c of constraints) {
      const tgt = String(c.target || '').trim();
      if (tgt === targetId) {
        affectedConstraints.push({
          id: String(c.id || ''),
          target: tgt,
          constraint_type: String(c.constraint_type || ''),
          severity: String(c.severity || 'warn'),
        });
      }
    }
  } else if (family === 'mappings') {
    const found = mappings.find((m) => String(m.id || '') === targetId);
    if (found) {
      const tid = String(found.term_id || found.target_term || '').trim();
      if (tid) affectedTermIds.add(tid);
      if (found.table) affectedTables.add(String(found.table));
      if (found.column) affectedColumns.add(String(found.column).toLowerCase());
      affectedMappings.push({
        id: targetId,
        table: String(found.table || ''),
        column: String(found.column || ''),
      });
    }
  } else if (family === 'relations') {
    const found = relations.find((r) => String(r.id || '') === targetId);
    if (found) {
      const src = String(found.source || found.from_term || '').trim();
      const dst = String(found.target || found.to_term || '').trim();
      if (src) affectedTermIds.add(src);
      if (dst) affectedTermIds.add(dst);
      affectedRelations.push({
        id: targetId,
        source: src,
        target: dst,
        relation_type: String(found.relation_type || 'related_to'),
      });
    }
  } else if (family === 'constraints') {
    const found = constraints.find((c) => String(c.id || '') === targetId);
    if (found) {
      const tgt = String(found.target || '').trim();
      if (tgt) affectedTermIds.add(tgt);
      affectedConstraints.push({
        id: targetId,
        target: tgt,
        constraint_type: String(found.constraint_type || ''),
        severity: String(found.severity || 'warn'),
      });
    }
  }

  const affectedMetrics = terms
    .filter((t) => {
      const tid = String(t.id || '').trim();
      const isMetric = String(t.type || '').toLowerCase() === 'metric';
      return isMetric && affectedTermIds.has(tid);
    })
    .map((t) => ({ id: String(t.id || ''), name: String(t.name || t.id || '') }));

  // Indirect dependency 1: derived metric formulas or time_column referencing affected terms/columns
  const affectedDerivedMetrics: OntologyImpactReport['affectedDerivedMetrics'] = [];
  const seenDerived = new Set<string>();
  const refTokens = new Set<string>([
    targetId.toLowerCase(),
    ...Array.from(affectedTermIds).map((x) => x.toLowerCase()),
    ...Array.from(affectedColumns),
  ]);
  for (const t of terms) {
    const tid = String(t.id || '').trim();
    const formula = typeof t.formula === 'string' ? t.formula.trim() : '';
    const timeCol = typeof t.time_column === 'string' ? t.time_column.trim().toLowerCase() : '';
    if (!formula && !timeCol) continue;
    const hitFormula =
      formula &&
      (formula.toLowerCase().includes(targetId.toLowerCase()) ||
        (formula.match(/[a-zA-Z_][a-zA-Z0-9_]*/g) || []).some((tok) =>
          refTokens.has(tok.toLowerCase())
        ));
    const hitTime = timeCol && refTokens.has(timeCol);
    if ((hitFormula || hitTime) && !seenDerived.has(tid)) {
      seenDerived.add(tid);
      affectedDerivedMetrics.push({
        id: tid,
        name: String(t.name || tid),
        formula: formula || `time_column:${timeCol}`,
      });
    }
  }

  // Indirect dependency 2: default paths traversing this relation or term
  const affectedRelIds = new Set(affectedRelations.map((r) => r.id));
  const affectedDefaultPaths = relations
    .filter((r) => {
      const rid = String(r.id || '');
      const src = String(r.source || r.from_term || '').trim();
      const dst = String(r.target || r.to_term || '').trim();
      const isDefault = r.is_default === true;
      return (
        isDefault &&
        (rid === targetId ||
          affectedRelIds.has(rid) ||
          affectedTermIds.has(src) ||
          affectedTermIds.has(dst))
      );
    })
    .map((r) => ({
      id: String(r.id || ''),
      source: String(r.source || r.from_term || ''),
      target: String(r.target || r.to_term || ''),
    }));

  // Indirect dependency 3: Golden Eval regression cases referencing this node
  const termNamesLow = new Set<string>();
  for (const t of terms) {
    if (affectedTermIds.has(String(t.id || '').trim())) {
      if (t.name) termNamesLow.add(String(t.name).toLowerCase());
    }
  }
  const affectedConstraintIds = new Set(affectedConstraints.map((c) => c.id.toLowerCase()));
  const affectedEvalCases = evalCases
    .filter((ec) => {
      const expT = (ec.expectedTerms || []).map((x) => x.toLowerCase());
      const expC = (ec.expectedConstraints || []).map((x) => x.toLowerCase());
      const hitT = expT.some((x) => refTokens.has(x) || termNamesLow.has(x));
      const hitC = expC.some((x) => x === targetId.toLowerCase() || affectedConstraintIds.has(x));
      const hitP =
        Boolean(ec.pathSource && (refTokens.has(ec.pathSource.toLowerCase()) || termNamesLow.has(ec.pathSource.toLowerCase()))) ||
        Boolean(ec.pathTarget && (refTokens.has(ec.pathTarget.toLowerCase()) || termNamesLow.has(ec.pathTarget.toLowerCase())));
      return hitT || hitC || hitP;
    })
    .map((ec) => ({ id: ec.id, question: ec.question }));

  const tableLowSet = new Set(Array.from(affectedTables).map((t) => t.toLowerCase()));
  let affectedUsersCount = 0;
  for (const u of users) {
    const sem = u.semanticPolicies;
    const hitEntity = Array.from(affectedTermIds).some((tid) => Boolean(sem?.entities?.[tid]));
    const hitRel = affectedRelations.some((r) => Boolean(sem?.relations?.[r.id]));
    const hitTable = Object.keys(u.policies || {}).some((k) => {
      const kl = k.toLowerCase();
      return Array.from(tableLowSet).some((t) => t === kl || t.endsWith(`.${kl}`));
    });
    if (hitEntity || hitRel || hitTable) {
      affectedUsersCount++;
    }
  }

  const totalImpact =
    affectedMappings.length +
    affectedRelations.length +
    affectedConstraints.length +
    affectedMetrics.length +
    affectedDerivedMetrics.length +
    affectedDefaultPaths.length +
    affectedEvalCases.length;
  const severity: OntologyImpactReport['severity'] =
    affectedMetrics.length > 0 ||
    affectedDerivedMetrics.length > 0 ||
    affectedDefaultPaths.length > 0 ||
    affectedConstraints.some((c) => c.severity === 'error' || c.constraint_type === 'security') ||
    totalImpact >= 5
      ? 'high'
      : totalImpact >= 2 || affectedUsersCount > 0 || affectedEvalCases.length > 0
        ? 'medium'
        : 'low';

  return {
    family,
    id: targetId,
    severity,
    affectedMappings,
    affectedRelations,
    affectedConstraints,
    affectedMetrics,
    affectedDerivedMetrics,
    affectedDefaultPaths,
    affectedEvalCases,
    affectedTables: Array.from(affectedTables).sort(),
    affectedUsersCount,
    summary: `直接影响 ${affectedMappings.length} 映射 / ${affectedRelations.length} 关系 / ${affectedConstraints.length} 约束 / ${affectedMetrics.length} 指标；间接影响 ${affectedDerivedMetrics.length} 衍生指标 / ${affectedDefaultPaths.length} 默认路径 / ${affectedEvalCases.length} 评估用例，涉及 ${affectedUsersCount} 个用户策略（风险：${severity}）。`,
  };
}
