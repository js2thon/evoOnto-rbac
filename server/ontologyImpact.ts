import type { OntologyRecordsMap } from './reasoningEngine.ts';
import type { ServerUserRecord } from './store.ts';

export type ImpactFamily = 'terms' | 'mappings' | 'relations' | 'constraints';

export interface OntologyImpactReport {
  family: ImpactFamily;
  id: string;
  severity: 'low' | 'medium' | 'high';
  affectedMappings: { id: string; table: string; column: string }[];
  affectedRelations: { id: string; source: string; target: string; relation_type: string }[];
  affectedConstraints: { id: string; target: string; constraint_type: string; severity: string }[];
  affectedMetrics: { id: string; name: string }[];
  affectedTables: string[];
  affectedUsersCount: number;
  summary: string;
}

export function analyzeOntologyImpact(
  records: OntologyRecordsMap,
  family: ImpactFamily,
  id: string,
  users: ServerUserRecord[] = []
): OntologyImpactReport {
  const targetId = String(id || '').trim();
  const terms = records.terms || [];
  const mappings = records.mappings || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];

  const affectedTermIds = new Set<string>();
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
      const hasDerivedRef =
        typeof t.formula === 'string' && t.formula.includes(targetId);
      return (isMetric && affectedTermIds.has(tid)) || hasDerivedRef;
    })
    .map((t) => ({ id: String(t.id || ''), name: String(t.name || t.id || '') }));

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
    affectedMetrics.length;
  const severity: OntologyImpactReport['severity'] =
    affectedMetrics.length > 0 ||
    affectedConstraints.some((c) => c.severity === 'error' || c.constraint_type === 'security') ||
    totalImpact >= 5
      ? 'high'
      : totalImpact >= 2 || affectedUsersCount > 0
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
    affectedTables: Array.from(affectedTables).sort(),
    affectedUsersCount,
    summary: `影响 ${affectedMappings.length} 条映射、${affectedRelations.length} 条关系、${affectedConstraints.length} 条约束、${affectedMetrics.length} 个指标及 ${affectedUsersCount} 个用户策略（风险等级：${severity}）。`,
  };
}
