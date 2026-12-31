import { resolveConstraintFilterAst } from './filterAst.ts';
import { checkConsistency, type OntologyRecordsMap } from './reasoningEngine.ts';
import type { QueryTrajectory } from './evolutionEngine.ts';

export interface RuleEvolutionCandidate {
  family: 'terms' | 'mappings' | 'relations' | 'constraints';
  operation: 'upsert' | 'delete';
  record: Record<string, unknown>;
  confidence: number;
  reason: string;
  gate: {
    passed: boolean;
    score: number;
    new_errors: number;
    new_warnings: number;
    blockers: string[];
    warnings: string[];
  };
}

function slug(value: string): string {
  return (
    String(value || '')
      .toLowerCase()
      .replace(/[^a-z0-9\u4e00-\u9fff]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 40) || 'item'
  );
}

function extractTables(sql: string): string[] {
  const found: string[] = [];
  const re = /\b(?:from|join)\s+[`"]?([A-Za-z_][A-Za-z0-9_$.]*)[`"]?/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(sql || '')) !== null) {
    const tbl = m[1].trim().toLowerCase();
    if (!tbl || tbl === 'select' || tbl === 'unnest' || found.includes(tbl)) continue;
    found.push(tbl);
  }
  return found;
}

const SEVERITY_RANK: Record<string, number> = {
  error: 3,
  warn: 2,
  warning: 2,
  info: 1,
};

function isProtectedConstraintRecord(rec: Record<string, unknown> | undefined): boolean {
  if (!rec) return false;
  const ct = String(rec.constraint_type || rec.type || '').trim().toLowerCase();
  return ct === 'privacy' || ct === 'security';
}

export function collectProtectedConstraintIds(records: OntologyRecordsMap): Set<string> {
  const out = new Set<string>();
  for (const c of records.constraints || []) {
    const id = String(c?.id || '').trim();
    if (id && isProtectedConstraintRecord(c)) out.add(id);
  }
  return out;
}

export function validateEvolutionCandidate(
  candidate: {
    family: 'terms' | 'mappings' | 'relations' | 'constraints';
    operation: 'upsert' | 'delete';
    record: Record<string, unknown>;
    confidence?: number;
  },
  baseRecords: OntologyRecordsMap,
  protectedIds?: Set<string>
): RuleEvolutionCandidate['gate'] {
  const rid = String(candidate.record?.id || '');
  const blockers: string[] = [];
  const warnings: string[] = [];
  const existing = (baseRecords[candidate.family] || []).find(
    (x) => String(x.id || '') === rid
  );
  const effectiveProtected = new Set<string>(protectedIds || []);
  if (candidate.family === 'constraints' && isProtectedConstraintRecord(existing)) {
    effectiveProtected.add(rid);
  }

  if (candidate.operation === 'delete' && effectiveProtected.has(rid)) {
    blockers.push(`禁止删除受保护的安全/隐私约束或高权限依赖对象: ${rid}`);
  }

  if (candidate.family === 'constraints' && candidate.operation === 'upsert') {
    if (existing && isProtectedConstraintRecord(existing)) {
      const nextType = String(candidate.record.constraint_type || candidate.record.type || '')
        .trim()
        .toLowerCase();
      if (nextType && nextType !== 'privacy' && nextType !== 'security') {
        blockers.push(`禁止将隐私/安全约束 ${rid} 降级修改为 ${nextType}`);
      }
      const prevSev = SEVERITY_RANK[String(existing.severity || '').toLowerCase()] || 0;
      const nextSev = SEVERITY_RANK[String(candidate.record.severity || '').toLowerCase()] || prevSev;
      if (prevSev > 0 && nextSev < prevSev) {
        blockers.push(`禁止降低隐私/安全约束 ${rid} 的严重级别`);
      }
      const hadFilter = Boolean(existing.filter_ast || String(existing.sql_filter || existing.default_where || '').trim());
      const hasFilter = Boolean(
        candidate.record.filter_ast || String(candidate.record.sql_filter || candidate.record.default_where || '').trim()
      );
      if (hadFilter && !hasFilter) {
        blockers.push(`禁止清空隐私/安全约束 ${rid} 的过滤表达式`);
      }
    }
    const rawSql = String(candidate.record.sql_filter || candidate.record.default_where || '').trim();
    if (candidate.record.filter_ast || rawSql) {
      try {
        resolveConstraintFilterAst(candidate.record);
      } catch (err) {
        blockers.push(`约束 ${rid} 过滤表达式未通过 AST 安全校验: ${(err as Error).message}`);
      }
    }
  }

  const sim: OntologyRecordsMap = {
    terms: [...(baseRecords.terms || [])],
    mappings: [...(baseRecords.mappings || [])],
    relations: [...(baseRecords.relations || [])],
    constraints: [...(baseRecords.constraints || [])],
  };
  const list = sim[candidate.family].filter((x) => String(x.id || '') !== rid);
  if (candidate.operation === 'upsert') {
    list.push(candidate.record);
  }
  sim[candidate.family] = list;

  const before = checkConsistency(baseRecords).summary;
  const after = checkConsistency(sim).summary;
  const newErrors = after.errors - before.errors;
  const newWarnings = after.warnings - before.warnings;
  if (newErrors > 0) blockers.push(`引入 ${newErrors} 个新的一致性错误`);
  if (newWarnings > 0) warnings.push(`新增 ${newWarnings} 个一致性告警`);

  let score = Number(candidate.confidence ?? 0.7);
  if (blockers.length > 0) score = Math.max(0, score - 0.5);
  else if (newWarnings > 0) score = Math.max(0, score - 0.1);

  return {
    passed: blockers.length === 0,
    score: Number(score.toFixed(2)),
    new_errors: newErrors,
    new_warnings: newWarnings,
    blockers,
    warnings,
  };
}

export function proposeEvolutionFromTrajectories(
  trajectories: QueryTrajectory[],
  records: OntologyRecordsMap,
  minOccurrences = 2
): {
  trajectories_analyzed: number;
  candidates: RuleEvolutionCandidate[];
  recommended_count: number;
} {
  const existingNames = new Set(
    (records.terms || []).map((t) => String(t.name || '').trim().toLowerCase())
  );
  const existingTermIds = new Set((records.terms || []).map((t) => String(t.id || '').trim()));
  const existingRelPairs = new Set(
    (records.relations || []).map((r) =>
      [String(r.source || ''), String(r.target || '')].sort().join('||')
    )
  );
  const tableToTerm = new Map<string, string>();
  for (const m of records.mappings || []) {
    const tbl = String(m.table || '').trim().toLowerCase();
    const tid = String(m.term_id || '').trim();
    if (tbl && tid && !tableToTerm.has(tbl)) tableToTerm.set(tbl, tid);
  }

  const mentionCounts = new Map<string, number>();
  const joinCounts = new Map<string, number>();
  const whereCounts = new Map<string, number>();

  for (const trj of trajectories) {
    if (trj.decision === 'error' || trj.decision === 'clarification') {
      const phrase = String(trj.question || trj.summary || '').trim().slice(0, 24);
      if (phrase.length >= 2 && !existingNames.has(phrase.toLowerCase())) {
        mentionCounts.set(phrase, (mentionCounts.get(phrase) || 0) + 1);
      }
    }
    const tbls = extractTables(trj.sql || '');
    if (tbls.length >= 2) {
      for (let i = 0; i < tbls.length - 1; i++) {
        const pairKey = [tbls[i], tbls[i + 1]].sort().join('||');
        joinCounts.set(pairKey, (joinCounts.get(pairKey) || 0) + 1);
      }
    }
    const wm = String(trj.sql || '').match(
      /\bwhere\b\s+(.+?)(?:\bgroup\s+by\b|\border\s+by\b|\blimit\b|;|$)/i
    );
    if (wm) {
      for (const part of wm[1].split(/\band\b/i)) {
        const cleaned = part.trim().slice(0, 80);
        if (
          /^[A-Za-z_][A-Za-z0-9_.]*\s*(=|!=|<>|>=|<=|>|<|is\s+not\s+null|is\s+null)/i.test(cleaned)
        ) {
          whereCounts.set(cleaned, (whereCounts.get(cleaned) || 0) + 1);
        }
      }
    }
  }

  const minOcc = Math.max(1, Math.floor(minOccurrences || 2));
  const raw: {
    family: 'terms' | 'mappings' | 'relations' | 'constraints';
    operation: 'upsert';
    record: Record<string, unknown>;
    confidence: number;
    reason: string;
  }[] = [];

  for (const [phrase, cnt] of Array.from(mentionCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)) {
    if (cnt < minOcc) continue;
    const conf = Number(Math.min(0.9, 0.55 + cnt * 0.08).toFixed(2));
    raw.push({
      family: 'terms',
      operation: 'upsert',
      record: {
        id: `term_evo_${slug(phrase)}`,
        name: phrase,
        type: 'entity',
        object_kind: 'entity',
        definition: `由查询轨迹高频未命中/澄清（${cnt} 次）挖掘的候选业务术语，请管理员补充物理映射。`,
        scope: 'global',
        aliases: [phrase],
        confidence: conf,
        source: 'trajectory_rule',
        lifecycle: { state: 'candidate' },
      },
      confidence: conf,
      reason: `轨迹中高频未命中/澄清（${cnt} 次）：${phrase}`,
    });
  }

  for (const [pairKey, cnt] of Array.from(joinCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)) {
    if (cnt < minOcc) continue;
    const [t1, t2] = pairKey.split('||');
    const src = tableToTerm.get(t1);
    const dst = tableToTerm.get(t2);
    if (!src || !dst || !existingTermIds.has(src) || !existingTermIds.has(dst)) continue;
    if (existingRelPairs.has([src, dst].sort().join('||'))) continue;
    const conf = Number(Math.min(0.92, 0.6 + cnt * 0.07).toFixed(2));
    raw.push({
      family: 'relations',
      operation: 'upsert',
      record: {
        id: `rel_evo_${slug(t1)}_${slug(t2)}`,
        source: src,
        relation_type: 'joined_with',
        target: dst,
        description: `由 SQL JOIN 轨迹高频共现（${cnt} 次）发现：${t1} ⋈ ${t2}`,
        confidence: conf,
        source_kind: 'trajectory_rule',
        lifecycle: { state: 'candidate' },
      },
      confidence: conf,
      reason: `表 ${t1} 与 ${t2} 高频 JOIN（${cnt} 次）`,
    });
  }

  for (const [pred, cnt] of Array.from(whereCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)) {
    if (cnt < minOcc) continue;
    const conf = Number(Math.min(0.88, 0.55 + cnt * 0.07).toFixed(2));
    raw.push({
      family: 'constraints',
      operation: 'upsert',
      record: {
        id: `cst_evo_${slug(pred)}`,
        constraint_type: 'business_filter',
        severity: 'info',
        scope: 'global',
        trigger_keywords: [pred.split(/\s+/)[0]],
        description: `轨迹高频过滤条件（${cnt} 次）：${pred}`,
        confidence: conf,
        lifecycle: { state: 'candidate' },
      },
      confidence: conf,
      reason: `WHERE 条件高频出现（${cnt} 次）：${pred}`,
    });
  }

  const candidates: RuleEvolutionCandidate[] = raw.slice(0, 12).map((c) => ({
    ...c,
    gate: validateEvolutionCandidate(c, records),
  }));

  return {
    trajectories_analyzed: trajectories.length,
    candidates,
    recommended_count: candidates.filter((c) => c.gate.passed).length,
  };
}
