import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { DomainConfig, OntologyTableDef, TableColumnDef } from '../src/types/governance.ts';
import { loadState, type ServerUserRecord } from './store.ts';
import { lookupTablePolicy } from './policyMatch.ts';
import {
  isDomainDenied,
  isEntityDenied,
  isRelationDenied,
  resolveEntityDomain,
  resolveTableDomain,
} from './semanticPolicy.ts';
import {
  checkConsistency,
  findOntologyPaths,
  reasonOverOntology,
  type ConsistencyReport,
  type OntologyPathResult,
  type ReasoningResult,
} from './reasoningEngine.ts';
import {
  buildOntologyFromSchema,
  type ConstructedOntologyBundle,
  type RawSchemaBundleInput,
} from './constructionEngine.ts';
import {
  proposeEvolutionFromTrajectories,
  validateEvolutionCandidate,
  type RuleEvolutionCandidate,
} from './evolutionRules.ts';
import type { QueryTrajectory } from './evolutionEngine.ts';
import { diffOntologyVersions, type OntologyVersionDiff } from './ontologyDiff.ts';
import {
  analyzeOntologyImpact,
  type ImpactFamily,
  type OntologyImpactReport,
} from './ontologyImpact.ts';
import {
  addGoldenEvalCase,
  deleteGoldenEvalCase,
  loadGoldenEvalCases,
  runEvalRegression,
  type EvalRegressionReport,
  type GoldenEvalCase,
} from './evalSuite.ts';
import {
  expandSynonyms,
  getEffectiveSynonymGroups,
  hybridSimilarity,
  loadCustomSynonyms,
  registerRuntimeCustomSynonyms,
  saveCustomSynonyms,
} from './ontologyRag.ts';

export type EvoFamily = 'terms' | 'mappings' | 'relations' | 'constraints' | 'evidence';

const VERSION_FILES: Record<EvoFamily, string> = {
  terms: 'terms.json',
  mappings: 'mappings.json',
  relations: 'relations.json',
  constraints: 'constraints.json',
  evidence: 'evidence.json',
};

const SAFE_VERSION_RE = /^[A-Za-z0-9_.\-]+$/;
const SENSITIVE_COL_HINTS = [
  'phone',
  'mobile',
  'tel',
  'id_card',
  'idcard',
  'ssn',
  'salary',
  'payroll',
  'email',
  'bank',
  'password',
  'secret',
  'token',
];

export interface EvoProposal {
  id: string;
  status: 'pending' | 'published' | 'rejected';
  base_version: string;
  family: Exclude<EvoFamily, 'evidence'>;
  operation: 'upsert' | 'delete';
  record: Record<string, unknown>;
  reason: string;
  proposed_by: string;
  created_at: string;
  published_version?: string;
  published_by?: string;
  published_at?: string;
  rejected_by?: string;
  rejected_at?: string;
}

export interface EvoWorkspaceSnapshot {
  version: string;
  available_versions: string[];
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  evidence: Record<string, unknown>[];
  counts: Record<EvoFamily, number>;
  hidden_items_for_caller: number;
  source: 'local_workspace';
}

function resolveWorkspaceDir(): string {
  const fromEnv = (process.env.EVO_WORKSPACE_PATH || '').trim();
  if (fromEnv) return path.resolve(fromEnv);

  const containerPath = '/app/workspace/.evoontology';
  if (fs.existsSync(containerPath)) return containerPath;

  return path.resolve(process.cwd(), 'data', '.evoontology');
}

function safeVersion(ver: string): string {
  const cleaned = ver.trim();
  if (!cleaned || cleaned === 'uninitialized') return 'uninitialized';
  if (!SAFE_VERSION_RE.test(cleaned) || cleaned.includes('..')) {
    throw new Error(`非法的本体版本号: ${cleaned}`);
  }
  return cleaned;
}

function bumpVersion(cur: string): string {
  const m = cur.match(/^v(\d+)$/);
  return m ? `v${Number(m[1]) + 1}` : 'v1';
}

function isSensitiveCol(colName: string): boolean {
  const low = colName.toLowerCase();
  return SENSITIVE_COL_HINTS.some((hint) => low.includes(hint));
}

function tokenize(text: string): Set<string> {
  const norm = String(text || '').toLowerCase().replace(/_/g, ' ');
  const tokens = new Set<string>();
  for (const raw of norm.match(/[\p{L}\p{N}]+/gu) || []) {
    if (raw.length <= 1) continue;
    let tok = raw;
    if (/^[a-z0-9]+$/.test(tok)) {
      if (tok.length > 4 && tok.endsWith('ies')) {
        tok = tok.slice(0, -3) + 'y';
      } else if (tok.length > 3 && tok.endsWith('s') && !/(ss|us|is)$/.test(tok)) {
        tok = tok.slice(0, -1);
      }
      tokens.add(tok);
    } else {
      // Split CJK runs into bigrams + original run for accurate Chinese recall
      tokens.add(tok);
      const cjkRuns = tok.match(/[\u4e00-\u9fff]+/g) || [];
      for (const run of cjkRuns) {
        if (run.length <= 2) {
          tokens.add(run);
        } else {
          for (let i = 0; i < run.length - 1; i += 1) {
            tokens.add(run.slice(i, i + 2));
          }
        }
      }
      for (const ascii of tok.match(/[a-z0-9]{2,}/g) || []) {
        tokens.add(ascii);
      }
    }
  }
  return tokens;
}

function matchesTriggerKeywords(
  constraint: Record<string, unknown>,
  queryLow: string,
  qTokens: Set<string>
): boolean {
  const keywords = Array.isArray(constraint.trigger_keywords)
    ? constraint.trigger_keywords
    : [];
  for (const kw of keywords) {
    const kwLow = String(kw || '').trim().toLowerCase();
    if (!kwLow) continue;
    if (queryLow.includes(kwLow)) return true;
    for (const t of tokenize(kwLow)) {
      if (qTokens.has(t)) return true;
    }
  }
  return false;
}

function readJsonArray(filePath: string): Record<string, unknown>[] {
  if (!fs.existsSync(filePath)) return [];
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  return Array.isArray(parsed) ? parsed : [];
}

function getActiveVersion(wsDir: string): string {
  const activeFile = path.join(wsDir, 'active.json');
  if (!fs.existsSync(activeFile)) return 'uninitialized';
  const parsed = JSON.parse(fs.readFileSync(activeFile, 'utf-8')) as {
    active_version?: string;
    version?: string;
  };
  return String(parsed.active_version || parsed.version || 'uninitialized');
}

function listAvailableVersions(wsDir: string): string[] {
  const versionsDir = path.join(wsDir, 'versions');
  if (!fs.existsSync(versionsDir)) return [];
  return fs
    .readdirSync(versionsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && SAFE_VERSION_RE.test(d.name))
    .map((d) => d.name)
    .sort((a, b) => {
      const ma = a.match(/^v(\d+)$/);
      const mb = b.match(/^v(\d+)$/);
      if (ma && mb) return Number(mb[1]) - Number(ma[1]);
      return b.localeCompare(a);
    });
}

function loadRawRecords(
  wsDir: string,
  requestedVersion?: string
): {
  version: string;
  availableVersions: string[];
  records: Record<EvoFamily, Record<string, unknown>[]>;
} {
  const availableVersions = listAvailableVersions(wsDir);
  const ver = safeVersion(requestedVersion || getActiveVersion(wsDir));
  const empty: Record<EvoFamily, Record<string, unknown>[]> = {
    terms: [],
    mappings: [],
    relations: [],
    constraints: [],
    evidence: [],
  };
  if (ver === 'uninitialized') {
    return { version: ver, availableVersions, records: empty };
  }
  const vDir = path.resolve(wsDir, 'versions', ver);
  if (!vDir.startsWith(path.resolve(wsDir) + path.sep)) {
    throw new Error('本体版本路径越界');
  }
  const records: Record<EvoFamily, Record<string, unknown>[]> = {
    terms: readJsonArray(path.join(vDir, VERSION_FILES.terms)),
    mappings: readJsonArray(path.join(vDir, VERSION_FILES.mappings)),
    relations: readJsonArray(path.join(vDir, VERSION_FILES.relations)),
    constraints: readJsonArray(path.join(vDir, VERSION_FILES.constraints)),
    evidence: readJsonArray(path.join(vDir, VERSION_FILES.evidence)),
  };
  return { version: ver, availableVersions, records };
}

function filterRecordsForUser(
  records: Record<EvoFamily, Record<string, unknown>[]>,
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  domainConfig?: DomainConfig | null
): { filtered: Record<EvoFamily, Record<string, unknown>[]>; hiddenCount: number } {
  if (user.role === 'admin') {
    return { filtered: records, hiddenCount: 0 };
  }

  const effectiveDomainConfig = domainConfig ?? loadState().domainConfig;
  let hiddenCount = 0;

  // Infer each term's domain from its mapped physical tables first
  // (prefer explicitly bound tables, then majority domain, then term.scope).
  const tableDomStatsByTerm = new Map<
    string,
    { explicitCounts: Map<string, number>; inferredCounts: Map<string, number> }
  >();
  for (const m of records.mappings) {
    const tid = String(m.term_id || m.target_term || '').trim();
    const tbl = String(m.table || '').trim();
    if (!tid || !tbl) continue;
    const resolvedTbl = resolveTableDomain(tbl, effectiveDomainConfig);
    if (!resolvedTbl.domain) continue;
    let bucket = tableDomStatsByTerm.get(tid);
    if (!bucket) {
      bucket = { explicitCounts: new Map(), inferredCounts: new Map() };
      tableDomStatsByTerm.set(tid, bucket);
    }
    const targetMap = resolvedTbl.explicit ? bucket.explicitCounts : bucket.inferredCounts;
    targetMap.set(resolvedTbl.domain, (targetMap.get(resolvedTbl.domain) || 0) + 1);
  }

  const pickTopDomain = (counts: Map<string, number>): string => {
    let best = '';
    let bestCount = -1;
    for (const [dom, cnt] of counts.entries()) {
      if (cnt > bestCount || (cnt === bestCount && dom.localeCompare(best) < 0)) {
        best = dom;
        bestCount = cnt;
      }
    }
    return best;
  };

  const termDomainById = new Map<string, string>();
  const termDomainIsExplicit = new Set<string>();
  for (const t of records.terms) {
    const tid = String(t.id || '').trim();
    if (!tid) continue;
    const scope = String(t.scope || '').trim();
    const scopeFallback = scope && scope.toLowerCase() !== 'global' ? scope : '';
    const bucket = tableDomStatsByTerm.get(tid);
    const tblExplicitDom = bucket ? pickTopDomain(bucket.explicitCounts) : '';
    const tblInferredDom = bucket ? pickTopDomain(bucket.inferredCounts) : '';
    const fallback = tblExplicitDom || tblInferredDom || scopeFallback;
    const resolved = resolveEntityDomain(tid, fallback, effectiveDomainConfig);
    if (resolved.domain) {
      termDomainById.set(tid, resolved.domain);
      if (resolved.explicit || Boolean(tblExplicitDom)) {
        termDomainIsExplicit.add(tid);
      }
    }
  }

  const allTermIdsWithMapping = new Set<string>();
  const allowedTermIds = new Set<string>();
  const allowedMappings: Record<string, unknown>[] = [];

  for (const m of records.mappings) {
    const termId = String(m.term_id || m.target_term || '');
    if (termId) allTermIdsWithMapping.add(termId);
    const tbl = String(m.table || '').trim();
    const resolvedTbl = resolveTableDomain(tbl, effectiveDomainConfig);
    const col = String(m.column || '').trim().toLowerCase();

    // L1: Domain policy denial cascades to all mappings under that domain
    const domCandidates =
      resolvedTbl.explicit || termDomainIsExplicit.has(termId)
        ? [resolvedTbl.domain]
        : [resolvedTbl.domain, termDomainById.get(termId)];
    if (isDomainDenied(user, ...domCandidates)) {
      hiddenCount += 1;
      continue;
    }

    // L2: Explicit entity/term denial hides its physical mappings
    if (termId && isEntityDenied(user, termId)) {
      hiddenCount += 1;
      continue;
    }

    // L5: Physical table visibility & column ACL
    const policy = tbl ? lookupTablePolicy(user.policies, tbl) : null;
    if (!policy || !policy.visible) {
      hiddenCount += 1;
      continue;
    }

    const colAccess = col ? policy.columns?.[col] || 'allow' : 'allow';
    if (col && options.hideDeniedColumns && colAccess === 'deny') {
      hiddenCount += 1;
      continue;
    }

    const copy: Record<string, unknown> = { ...m };
    if (colAccess === 'mask') {
      copy.masked_for_user = true;
      delete copy.sample_values;
    } else if (options.disableSensitiveSamples && col && isSensitiveCol(col)) {
      delete copy.sample_values;
    } else if (!policy.allowSampleValues) {
      delete copy.sample_values;
    }
    allowedMappings.push(copy);
    if (termId) allowedTermIds.add(termId);
  }

  const blockedTermIds = new Set<string>();
  for (const tid of allTermIdsWithMapping) {
    if (!allowedTermIds.has(tid)) blockedTermIds.add(tid);
  }

  const entitiesWithVisibleProps = new Set<string>();
  for (const r of records.relations) {
    const rtype = String(r.relation_type || '').trim().toLowerCase();
    const src = String(r.source || r.from_term || '').trim();
    const dst = String(r.target || r.to_term || '').trim();
    if (rtype === 'has_property' && src && allowedTermIds.has(dst)) {
      entitiesWithVisibleProps.add(src);
    }
  }

  const allowedEvidenceRefs = new Set<string>();
  const allowedTerms: Record<string, unknown>[] = [];
  for (const t of records.terms) {
    const tid = String(t.id || '');
    const scope = String(t.scope || '').trim();
    const isUnmapped = !allTermIdsWithMapping.has(tid);
    const isGlobalScope = scope.toLowerCase() === 'global';
    const isVisibleEntity =
      String(t.type || '').trim().toLowerCase() === 'entity' &&
      entitiesWithVisibleProps.has(tid);
    const effectiveTermDomain = termDomainById.get(tid) || (isGlobalScope ? '' : scope);

    if (
      (effectiveTermDomain && isDomainDenied(user, effectiveTermDomain)) ||
      (tid && isEntityDenied(user, tid)) ||
      blockedTermIds.has(tid) ||
      (isUnmapped && !isGlobalScope && !isVisibleEntity)
    ) {
      hiddenCount += 1;
      continue;
    }
    allowedTerms.push({ ...t });
    const refs = (t.evidence_refs || t.evidence || []) as unknown[];
    for (const ref of refs) allowedEvidenceRefs.add(String(ref));
  }

  for (const m of allowedMappings) {
    const refs = (m.evidence_refs || []) as unknown[];
    for (const ref of refs) allowedEvidenceRefs.add(String(ref));
    const validation = m.validation as { evidence?: unknown[] } | undefined;
    if (validation && Array.isArray(validation.evidence)) {
      for (const ref of validation.evidence) allowedEvidenceRefs.add(String(ref));
    }
  }

  const validTermIds = new Set(allowedTerms.map((t) => String(t.id || '')));

  const allowedRelations = records.relations.filter((r) => {
    const relId = String(r.id || '');
    // L3: Explicit relation denial hides the link
    if (relId && isRelationDenied(user, relId)) return false;
    const src = String(r.source || r.from_term || '');
    const dst = String(r.target || r.to_term || '');
    return validTermIds.has(src) && validTermIds.has(dst);
  });
  hiddenCount += records.relations.length - allowedRelations.length;

  const allowedConstraints = records.constraints.filter((c) => {
    const scope = String(c.scope || '').trim();
    if (scope && isDomainDenied(user, scope)) return false;
    const target = c.target ? String(c.target) : '';
    if (target) return validTermIds.has(target);
    return (
      scope.toLowerCase() === 'global' ||
      String(c.constraint_type || '').toLowerCase() === 'security'
    );
  });
  hiddenCount += records.constraints.length - allowedConstraints.length;

  const allowedEvidence: Record<string, unknown>[] = [];
  for (const ev of records.evidence) {
    if (!allowedEvidenceRefs.has(String(ev.id || ''))) {
      hiddenCount += 1;
      continue;
    }
    const copy: Record<string, unknown> = { ...ev };
    if (options.disableSensitiveSamples) {
      copy.result = '[redacted_for_policy]';
    }
    allowedEvidence.push(copy);
  }

  return {
    filtered: {
      terms: allowedTerms,
      mappings: allowedMappings,
      relations: allowedRelations,
      constraints: allowedConstraints,
      evidence: allowedEvidence,
    },
    hiddenCount,
  };
}

export function getLocalWorkspaceSnapshot(
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  version?: string
): EvoWorkspaceSnapshot {
  const wsDir = resolveWorkspaceDir();
  const { version: ver, availableVersions, records } = loadRawRecords(wsDir, version);
  const { filtered, hiddenCount } = filterRecordsForUser(records, user, options);
  return {
    version: ver,
    available_versions: availableVersions,
    terms: filtered.terms,
    mappings: filtered.mappings,
    relations: filtered.relations,
    constraints: filtered.constraints,
    evidence: filtered.evidence,
    counts: {
      terms: filtered.terms.length,
      mappings: filtered.mappings.length,
      relations: filtered.relations.length,
      constraints: filtered.constraints.length,
      evidence: filtered.evidence.length,
    },
    hidden_items_for_caller: hiddenCount,
    source: 'local_workspace',
  };
}

export function getLocalManifest(
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean }
) {
  const snap = getLocalWorkspaceSnapshot(user, options);
  return {
    version: snap.version,
    available_versions: snap.available_versions,
    counts: snap.counts,
    hidden_items_for_caller: snap.hidden_items_for_caller,
    tools: [
      'list_metrics',
      'query_metric',
      'browse_semantics',
      'resolve_semantics',
      'reason_over_ontology',
      'find_ontology_paths',
      'project_objects',
      'check_consistency',
      'get_my_permissions',
      'execute_sql',
    ],
    source: 'local_workspace',
  };
}

export function browseLocalSemantics(
  query: string,
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  params: { kind?: string; limit?: number; version?: string } = {}
) {
  const snap = getLocalWorkspaceSnapshot(user, options, params.version);
  const queryLow = String(query || '').trim().toLowerCase();
  const qTokens = tokenize(query);
  const maxItems = Math.max(1, Math.min(Number(params.limit || 12), 24));
  const kind = params.kind || 'all';
  const families: Exclude<EvoFamily, 'evidence'>[] =
    kind === 'term' || kind === 'mapping' || kind === 'relation' || kind === 'constraint'
      ? [`${kind}s` as Exclude<EvoFamily, 'evidence'>]
      : ['terms', 'mappings', 'relations', 'constraints'];

  const wsDir = resolveWorkspaceDir();
  registerRuntimeCustomSynonyms(loadCustomSynonyms(wsDir));
  const expandedQTokens = expandSynonyms(query);

  const scored: { score: number; kind: string; item: Record<string, unknown> }[] = [];
  for (const fam of families) {
    for (const item of snap[fam]) {
      const hayParts = [
        String(item.id || ''),
        String(item.name || ''),
        String(item.definition || ''),
        String(item.description || ''),
        String(item.table || ''),
        String(item.column || ''),
        ...(Array.isArray(item.aliases) ? item.aliases.map(String) : []),
      ];
      const hay = hayParts.join(' ').toLowerCase();
      const iTokens = tokenize(hay);
      let score = 0;
      if (!queryLow) {
        score = 1;
      } else {
        const sim = hybridSimilarity(queryLow, hayParts.join(' '));
        const nameSim = hybridSimilarity(queryLow, String(item.name || item.id || ''));
        for (const t of expandedQTokens) {
          if (iTokens.has(t)) score += 0.6;
        }
        if (hay.includes(queryLow)) score += 2;
        if (sim >= 0.35 || nameSim >= 0.35) {
          score += Math.max(sim, nameSim) * 4;
        }
      }
      if (!queryLow || score >= 0.6 || (queryLow && hay.includes(queryLow))) {
        scored.push({ score, kind: fam.slice(0, -1), item });
      }
    }
  }
  scored.sort(
    (a, b) => b.score - a.score || String(a.item.id || '').localeCompare(String(b.item.id || ''))
  );
  const topItems = scored.slice(0, maxItems);

  // Graph closure: automatically attach mappings, relations, and constraints
  // connected to any matched term/mapping, plus keyword-triggered constraints.
  const seedTermIds = new Set<string>();
  for (const entry of topItems) {
    if (entry.kind === 'term') {
      const tid = String(entry.item.id || '').trim();
      if (tid) seedTermIds.add(tid);
    } else if (entry.kind === 'mapping') {
      const tid = String(entry.item.term_id || entry.item.target_term || '').trim();
      if (tid) seedTermIds.add(tid);
    } else if (entry.kind === 'relation') {
      const src = String(entry.item.source || '').trim();
      const dst = String(entry.item.target || '').trim();
      if (src) seedTermIds.add(src);
      if (dst) seedTermIds.add(dst);
    } else if (entry.kind === 'constraint') {
      const target = String(entry.item.target || '').trim();
      if (target) seedTermIds.add(target);
    }
  }

  const closureTerms = snap.terms.filter((t) => seedTermIds.has(String(t.id || '').trim()));
  const closureMappings = snap.mappings.filter((m) =>
    seedTermIds.has(String(m.term_id || m.target_term || '').trim())
  );
  const closureRelations = snap.relations.filter(
    (r) =>
      seedTermIds.has(String(r.source || '').trim()) ||
      seedTermIds.has(String(r.target || '').trim())
  );
  const closureConstraints = snap.constraints.filter((c) => {
    const target = String(c.target || '').trim();
    const isGlobal =
      !target &&
      (String(c.scope || '').trim().toLowerCase() === 'global' ||
        String(c.constraint_type || '').trim().toLowerCase() === 'security');
    return (
      (target && seedTermIds.has(target)) ||
      isGlobal ||
      (queryLow.length > 0 && matchesTriggerKeywords(c, queryLow, qTokens))
    );
  });

  return {
    version: snap.version,
    query,
    items: topItems.map((s) => ({ kind: s.kind, ...s.item })),
    closure: {
      terms: closureTerms,
      mappings: closureMappings,
      relations: closureRelations,
      constraints: closureConstraints,
    },
    hidden_items_for_caller: snap.hidden_items_for_caller,
    source: 'local_workspace',
  };
}

export function resolveLocalSemantics(
  mentions: string[],
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  params: { context?: string; version?: string } = {}
) {
  const snap = getLocalWorkspaceSnapshot(user, options, params.version);
  const contextLow = String(params.context || '').trim().toLowerCase();
  const contextTokens = tokenize(contextLow);

  const wsDir = resolveWorkspaceDir();
  registerRuntimeCustomSynonyms(loadCustomSynonyms(wsDir));

  const resolved = mentions.slice(0, 8).flatMap((mention) => {
    const mLow = String(mention || '').trim().toLowerCase();
    if (!mLow) return [];
    const mTokens = tokenize(mLow);
    const expandedMTokens = expandSynonyms(mLow);

    let matchedTerms = snap.terms.filter((t) => {
      const name = String(t.name || '').toLowerCase();
      const id = String(t.id || '').toLowerCase();
      const aliases = Array.isArray(t.aliases) ? t.aliases : [];
      return (
        name.includes(mLow) ||
        id.includes(mLow) ||
        aliases.some((a) => String(a).toLowerCase().includes(mLow))
      );
    });
    let matchMode: 'exact_substring' | 'hybrid_synonym' | 'bigram_overlap' = 'exact_substring';

    // Hybrid bilingual synonym + n-gram vector fallback when exact substring misses
    if (matchedTerms.length === 0) {
      const ranked = snap.terms
        .map((t) => {
          const hayParts = [
            t.name,
            t.id,
            t.definition,
            ...(Array.isArray(t.aliases) ? t.aliases : []),
          ]
            .filter(Boolean)
            .map(String);
          const hay = hayParts.join(' ');
          const sim = Math.max(
            hybridSimilarity(mLow, String(t.name || '')),
            hybridSimilarity(mLow, hay),
            ...(Array.isArray(t.aliases)
              ? t.aliases.map((a) => hybridSimilarity(mLow, String(a)))
              : [])
          );
          const tTokens = tokenize(hay.toLowerCase());
          let overlap = 0;
          for (const tok of expandedMTokens) {
            if (tTokens.has(tok)) overlap += 1;
          }
          const score = sim * 2 + overlap * 0.4;
          return { term: t, sim, overlap, score };
        })
        .filter((x) => x.sim >= 0.35 || x.overlap > 0)
        .sort((a, b) => b.score - a.score);
      if (ranked.length > 0) {
        matchMode = ranked[0].sim >= 0.35 ? 'hybrid_synonym' : 'bigram_overlap';
        matchedTerms = ranked.slice(0, 5).map((x) => x.term);
      }
    }

    const termIds = new Set(matchedTerms.map((t) => String(t.id || '')));
    const combinedLow = contextLow ? `${mLow} ${contextLow}` : mLow;
    const combinedTokens = new Set([...mTokens, ...contextTokens]);

    return [
      {
        mention,
        match_mode: matchMode,
        terms: matchedTerms,
        mappings: snap.mappings.filter((m) =>
          termIds.has(String(m.term_id || m.target_term || ''))
        ),
        relations: snap.relations.filter(
          (r) => termIds.has(String(r.source || '')) || termIds.has(String(r.target || ''))
        ),
        constraints: snap.constraints.filter((c) => {
          const target = String(c.target || '').trim();
          const isGlobal =
            !target &&
            (String(c.scope || '').trim().toLowerCase() === 'global' ||
              String(c.constraint_type || '').trim().toLowerCase() === 'security');
          return (
            (target && termIds.has(target)) ||
            isGlobal ||
            matchesTriggerKeywords(c, combinedLow, combinedTokens)
          );
        }),
      },
    ];
  });
  return {
    version: snap.version,
    context: params.context || '',
    resolved,
    hidden_items_for_caller: snap.hidden_items_for_caller,
    source: 'local_workspace',
  };
}

export function listLocalProposals(): EvoProposal[] {
  const pDir = path.join(resolveWorkspaceDir(), 'evolution_proposals');
  if (!fs.existsSync(pDir)) return [];
  const files = fs
    .readdirSync(pDir)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .reverse();
  const out: EvoProposal[] = [];
  for (const f of files) {
    try {
      out.push(JSON.parse(fs.readFileSync(path.join(pDir, f), 'utf-8')) as EvoProposal);
    } catch {
      // skip corrupt file
    }
  }
  return out;
}

export function stageLocalProposal(
  user: ServerUserRecord,
  body: {
    family: string;
    operation: string;
    record: Record<string, unknown>;
    reason?: string;
  }
): EvoProposal {
  if (!['terms', 'mappings', 'relations', 'constraints'].includes(body.family)) {
    throw new Error(`不支持的本体类型: ${body.family}`);
  }
  if (!['upsert', 'delete'].includes(body.operation)) {
    throw new Error(`不支持的操作类型: ${body.operation}`);
  }
  if (!body.record || !String(body.record.id || '').trim()) {
    throw new Error('record.id 不能为空');
  }

  const wsDir = resolveWorkspaceDir();
  const pDir = path.join(wsDir, 'evolution_proposals');
  fs.mkdirSync(pDir, { recursive: true });
  const id = crypto.randomUUID();
  const proposal: EvoProposal = {
    id,
    status: 'pending',
    base_version: getActiveVersion(wsDir),
    family: body.family as Exclude<EvoFamily, 'evidence'>,
    operation: body.operation as 'upsert' | 'delete',
    record: body.record,
    reason: String(body.reason || '').slice(0, 400),
    proposed_by: user.delegationUid,
    created_at: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(pDir, `${id}.json`), JSON.stringify(proposal, null, 2), 'utf-8');
  return proposal;
}

export function publishLocalProposal(
  proposalId: string,
  adminUid: string,
  opts?: { enforceEvalGate?: boolean }
): EvoProposal {
  if (!SAFE_VERSION_RE.test(proposalId)) {
    throw new Error('非法的 proposalId');
  }
  const wsDir = resolveWorkspaceDir();
  const pDir = path.resolve(wsDir, 'evolution_proposals');
  const pFile = path.resolve(pDir, `${proposalId}.json`);
  if (!pFile.startsWith(pDir + path.sep) || !fs.existsSync(pFile)) {
    const err = new Error(`提案 ${proposalId} 不存在`) as Error & { status?: number };
    err.status = 404;
    throw err;
  }

  const proposal = JSON.parse(fs.readFileSync(pFile, 'utf-8')) as EvoProposal;
  if (proposal.status !== 'pending') {
    throw new Error(`该提案已处于 ${proposal.status} 状态`);
  }

  const { version: curVer, records } = loadRawRecords(wsDir);
  const baseRecordsSnapshot = {
    terms: [...records.terms],
    mappings: [...records.mappings],
    relations: [...records.relations],
    constraints: [...records.constraints],
    evidence: [...records.evidence],
  };
  const gate = validateEvolutionCandidate(
    {
      family: proposal.family,
      operation: proposal.operation,
      record: proposal.record,
    },
    records
  );
  if (!gate.passed) {
    const err = new Error(
      `验证门未通过，已阻止发布提案：${gate.blockers.join('；')}`
    ) as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const recId = String(proposal.record.id || '');
  const list = records[proposal.family].filter((item) => String(item.id || '') !== recId);
  if (proposal.operation === 'upsert') {
    list.push(proposal.record);
  }
  records[proposal.family] = list;

  // Optional Golden Eval regression gate before bumping active version
  if (opts?.enforceEvalGate) {
    const evalCases = loadGoldenEvalCases(wsDir);
    if (evalCases.length > 0) {
      const reg = runEvalRegression(wsDir, 'candidate', records, curVer, baseRecordsSnapshot);
      if (reg.regressions.length > 0 || (reg.deltaPassRate !== null && reg.deltaPassRate < 0)) {
        const err = new Error(
          `黄金回归评估门禁拦截：存在退化用例 ${reg.regressions.join('、') || '通过率下降'}（${reg.base?.passRate ?? 0}% → ${reg.target.passRate}%）`
        ) as Error & { status?: number };
        err.status = 409;
        throw err;
      }
    }
  }

  const nextVer = bumpVersion(curVer);
  const nextDir = path.join(wsDir, 'versions', nextVer);
  fs.mkdirSync(nextDir, { recursive: true });
  (Object.keys(VERSION_FILES) as EvoFamily[]).forEach((fam) => {
    fs.writeFileSync(
      path.join(nextDir, VERSION_FILES[fam]),
      JSON.stringify(records[fam], null, 2),
      'utf-8'
    );
  });
  fs.writeFileSync(
    path.join(wsDir, 'active.json'),
    JSON.stringify({ active_version: nextVer }, null, 2),
    'utf-8'
  );

  proposal.status = 'published';
  proposal.published_version = nextVer;
  proposal.published_by = adminUid;
  proposal.published_at = new Date().toISOString();
  fs.writeFileSync(pFile, JSON.stringify(proposal, null, 2), 'utf-8');
  return proposal;
}

export function rejectLocalProposal(proposalId: string, adminUid: string): EvoProposal {
  if (!SAFE_VERSION_RE.test(proposalId)) {
    throw new Error('非法的 proposalId');
  }
  const wsDir = resolveWorkspaceDir();
  const pDir = path.resolve(wsDir, 'evolution_proposals');
  const pFile = path.resolve(pDir, `${proposalId}.json`);
  if (!pFile.startsWith(pDir + path.sep) || !fs.existsSync(pFile)) {
    const err = new Error(`提案 ${proposalId} 不存在`) as Error & { status?: number };
    err.status = 404;
    throw err;
  }

  const proposal = JSON.parse(fs.readFileSync(pFile, 'utf-8')) as EvoProposal;
  if (proposal.status !== 'pending') {
    throw new Error(`该提案已处于 ${proposal.status} 状态`);
  }
  proposal.status = 'rejected';
  proposal.rejected_by = adminUid;
  proposal.rejected_at = new Date().toISOString();
  fs.writeFileSync(pFile, JSON.stringify(proposal, null, 2), 'utf-8');
  return proposal;
}

export function commitLocalBundle(
  bundle: {
    terms: Record<string, unknown>[];
    mappings: Record<string, unknown>[];
    relations: Record<string, unknown>[];
    constraints: Record<string, unknown>[];
    evidence: Record<string, unknown>[];
    disambiguation_candidates?: unknown[];
  },
  adminUid: string,
  opts?: { skipValidation?: boolean }
): {
  base_version: string;
  published_version: string;
  published_by: string;
  merged_counts: Record<EvoFamily, number>;
  disambiguation_candidates_saved?: number;
} {
  const wsDir = resolveWorkspaceDir();
  const { version: curVer, records } = loadRawRecords(wsDir);
  const beforeSummary = checkConsistency(records).summary;
  const families: EvoFamily[] = ['terms', 'mappings', 'relations', 'constraints', 'evidence'];
  const mergedCounts: Record<EvoFamily, number> = {
    terms: 0,
    mappings: 0,
    relations: 0,
    constraints: 0,
    evidence: 0,
  };

  for (const fam of families) {
    const incoming = Array.isArray(bundle[fam]) ? bundle[fam] : [];
    const byId = new Map<string, Record<string, unknown>>();
    for (const item of records[fam]) {
      const id = String(item.id || '');
      if (id) byId.set(id, item);
    }
    for (const item of incoming) {
      const id = String(item.id || '');
      if (!id) continue;
      byId.set(id, item);
      mergedCounts[fam] += 1;
    }
    records[fam] = Array.from(byId.values());
  }

  if (!opts?.skipValidation) {
    const afterReport = checkConsistency(records);
    const newErrors = afterReport.summary.errors - beforeSummary.errors;
    if (newErrors > 0) {
      const errMsgs = afterReport.issues
        .filter((i) => i.severity === 'error')
        .slice(0, 5)
        .map((i) => i.message)
        .join('；');
      const err = new Error(
        `统一写入门禁拦截：批量提交将引入 ${newErrors} 个新的一致性错误（${errMsgs}）`
      ) as Error & { status?: number };
      err.status = 400;
      throw err;
    }
  }

  const nextVer = bumpVersion(curVer);
  const nextDir = path.join(wsDir, 'versions', nextVer);
  fs.mkdirSync(nextDir, { recursive: true });
  for (const fam of families) {
    fs.writeFileSync(
      path.join(nextDir, VERSION_FILES[fam]),
      JSON.stringify(records[fam], null, 2),
      'utf-8'
    );
  }
  let disambigSaved = 0;
  if (Array.isArray(bundle.disambiguation_candidates)) {
    fs.writeFileSync(
      path.join(nextDir, 'disambiguation.json'),
      JSON.stringify(bundle.disambiguation_candidates, null, 2),
      'utf-8'
    );
    disambigSaved = bundle.disambiguation_candidates.length;
  }
  fs.writeFileSync(
    path.join(wsDir, 'active.json'),
    JSON.stringify({ active_version: nextVer }, null, 2),
    'utf-8'
  );

  return {
    base_version: curVer,
    published_version: nextVer,
    published_by: adminUid,
    merged_counts: mergedCounts,
    disambiguation_candidates_saved: disambigSaved,
  };
}

export function commitLocalChangesAtomic(
  changes: {
    family: Exclude<EvoFamily, 'evidence'>;
    operation: 'upsert' | 'delete';
    record: Record<string, unknown>;
  }[],
  adminUid: string,
  opts?: { baseVersion?: string }
): {
  base_version: string;
  published_version: string;
  published_by: string;
  applied_count: number;
} {
  const wsDir = resolveWorkspaceDir();
  const { version: curVer, records } = loadRawRecords(wsDir);
  if (opts?.baseVersion && opts.baseVersion !== curVer) {
    const err = new Error(
      `本体版本已变更（当前基线 ${curVer}，请求基于 ${opts.baseVersion}），请刷新并重新运行分析后再发布。`
    ) as Error & { status?: number };
    err.status = 409;
    throw err;
  }

  const beforeSummary = checkConsistency(records).summary;
  const families: EvoFamily[] = ['terms', 'mappings', 'relations', 'constraints', 'evidence'];
  const maps: Record<EvoFamily, Map<string, Record<string, unknown>>> = {
    terms: new Map(),
    mappings: new Map(),
    relations: new Map(),
    constraints: new Map(),
    evidence: new Map(),
  };
  for (const fam of families) {
    for (const item of records[fam]) {
      const id = String(item.id || '');
      if (id) maps[fam].set(id, item);
    }
  }
  for (const ch of changes) {
    const id = String(ch.record?.id || '').trim();
    if (!id) continue;
    if (ch.operation === 'delete') maps[ch.family].delete(id);
    else maps[ch.family].set(id, ch.record);
  }
  for (const fam of families) {
    records[fam] = Array.from(maps[fam].values());
  }

  const afterReport = checkConsistency(records);
  const newErrors = afterReport.summary.errors - beforeSummary.errors;
  if (newErrors > 0) {
    const errMsgs = afterReport.issues
      .filter((i) => i.severity === 'error')
      .slice(0, 5)
      .map((i) => i.message)
      .join('；');
    const err = new Error(
      `统一写入门禁拦截：批量提交将引入 ${newErrors} 个新的一致性错误（${errMsgs}）`
    ) as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const nextVer = bumpVersion(curVer);
  const nextDir = path.join(wsDir, 'versions', nextVer);
  fs.mkdirSync(nextDir, { recursive: true });
  for (const fam of families) {
    fs.writeFileSync(
      path.join(nextDir, VERSION_FILES[fam]),
      JSON.stringify(records[fam], null, 2),
      'utf-8'
    );
  }
  fs.writeFileSync(
    path.join(wsDir, 'active.json'),
    JSON.stringify({ active_version: nextVer }, null, 2),
    'utf-8'
  );

  return {
    base_version: curVer,
    published_version: nextVer,
    published_by: adminUid,
    applied_count: changes.length,
  };
}

export function loadLocalDisambiguationCandidates(version?: string): {
  version: string;
  candidates: Record<string, unknown>[];
} {
  const wsDir = resolveWorkspaceDir();
  const ver = safeVersion(version || getActiveVersion(wsDir));
  if (ver === 'uninitialized') {
    return { version: ver, candidates: [] };
  }
  const vDir = path.resolve(wsDir, 'versions', ver);
  if (!vDir.startsWith(path.resolve(wsDir) + path.sep)) {
    throw new Error('本体版本路径越界');
  }
  return {
    version: ver,
    candidates: readJsonArray(path.join(vDir, 'disambiguation.json')),
  };
}

export function diffLocalVersions(
  baseVersion: string,
  targetVersion: string,
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean }
): OntologyVersionDiff {
  const wsDir = resolveWorkspaceDir();
  const baseLoaded = loadRawRecords(wsDir, baseVersion);
  const targetLoaded = loadRawRecords(wsDir, targetVersion);
  const baseView =
    user.role === 'admin'
      ? baseLoaded.records
      : filterRecordsForUser(baseLoaded.records, user, options).filtered;
  const targetView =
    user.role === 'admin'
      ? targetLoaded.records
      : filterRecordsForUser(targetLoaded.records, user, options).filtered;
  return diffOntologyVersions(
    baseLoaded.version,
    baseView,
    targetLoaded.version,
    targetView
  );
}

export function analyzeLocalImpact(
  family: ImpactFamily,
  id: string,
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  version?: string
): OntologyImpactReport {
  const wsDir = resolveWorkspaceDir();
  const loaded = loadRawRecords(wsDir, version);
  const view =
    user.role === 'admin'
      ? loaded.records
      : filterRecordsForUser(loaded.records, user, options).filtered;
  const users = user.role === 'admin' ? loadState().users : [];
  const evalCases = loadGoldenEvalCases(wsDir);
  return analyzeOntologyImpact(view, family, id, users, evalCases);
}

export function getLocalSynonyms(): { builtin: string[][]; custom: string[][] } {
  return getEffectiveSynonymGroups(resolveWorkspaceDir());
}

export function updateLocalSynonyms(groups: string[][]): { builtin: string[][]; custom: string[][] } {
  const custom = saveCustomSynonyms(resolveWorkspaceDir(), groups);
  return { ...getEffectiveSynonymGroups(), custom };
}

export function listLocalEvalCases(): GoldenEvalCase[] {
  return loadGoldenEvalCases(resolveWorkspaceDir());
}

export function createLocalEvalCase(input: {
  question: string;
  expectedTerms: string[];
  expectedConstraints?: string[];
  pathSource?: string;
  pathTarget?: string;
  expectMetricFilter?: string;
  expectMaskedColumn?: string;
  expectDerivedFormula?: string;
}): GoldenEvalCase {
  return addGoldenEvalCase(resolveWorkspaceDir(), input);
}

export function removeLocalEvalCase(id: string): boolean {
  return deleteGoldenEvalCase(resolveWorkspaceDir(), id);
}

export function runLocalEvalRegression(
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  targetVersion?: string,
  baseVersion?: string
): EvalRegressionReport {
  const wsDir = resolveWorkspaceDir();
  const targetLoaded = loadRawRecords(wsDir, targetVersion);
  const targetView =
    user.role === 'admin'
      ? targetLoaded.records
      : filterRecordsForUser(targetLoaded.records, user, options).filtered;
  if (!baseVersion) {
    return runEvalRegression(wsDir, targetLoaded.version, targetView);
  }
  const baseLoaded = loadRawRecords(wsDir, baseVersion);
  const baseView =
    user.role === 'admin'
      ? baseLoaded.records
      : filterRecordsForUser(baseLoaded.records, user, options).filtered;
  return runEvalRegression(
    wsDir,
    targetLoaded.version,
    targetView,
    baseLoaded.version,
    baseView
  );
}

export function exportRawVersion(requestedVersion?: string): {
  version: string;
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  evidence: Record<string, unknown>[];
} {
  const wsDir = resolveWorkspaceDir();
  const { version, records } = loadRawRecords(wsDir, requestedVersion);
  return {
    version,
    ...records,
  };
}

export function checkLocalConsistency(
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  version?: string
): ConsistencyReport {
  const wsDir = resolveWorkspaceDir();
  const { version: resolvedVer, records } = loadRawRecords(wsDir, version);
  const { filtered, hiddenCount } =
    user.role === 'admin'
      ? { filtered: records, hiddenCount: 0 }
      : filterRecordsForUser(records, user, options);
  return {
    ...checkConsistency(filtered),
    version: resolvedVer,
    hidden_items_for_caller: hiddenCount,
  };
}

export function findLocalOntologyPaths(
  source: string,
  target: string,
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  maxHops = 4,
  version?: string
): OntologyPathResult {
  const wsDir = resolveWorkspaceDir();
  const { version: resolvedVer, records } = loadRawRecords(wsDir, version);
  const { filtered, hiddenCount } =
    user.role === 'admin'
      ? { filtered: records, hiddenCount: 0 }
      : filterRecordsForUser(records, user, options);
  return {
    ...findOntologyPaths(filtered, source, target, maxHops),
    version: resolvedVer,
    hidden_items_for_caller: hiddenCount,
  };
}

export function reasonLocalOntology(
  query: string,
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  params: {
    source?: string;
    target?: string;
    facts?: string[] | Record<string, unknown>;
    includeConsistency?: boolean;
    maxHops?: number;
    version?: string;
  } = {}
): ReasoningResult {
  const wsDir = resolveWorkspaceDir();
  const { version: resolvedVer, records } = loadRawRecords(wsDir, params.version);
  const { filtered, hiddenCount } =
    user.role === 'admin'
      ? { filtered: records, hiddenCount: 0 }
      : filterRecordsForUser(records, user, options);
  return {
    ...reasonOverOntology(filtered, {
      ontologyVersion: resolvedVer,
      query,
      source: params.source,
      target: params.target,
      facts: params.facts,
      includeConsistency: params.includeConsistency,
      maxHops: params.maxHops,
    }),
    hidden_items_for_caller: hiddenCount,
  };
}

export function switchLocalActiveVersion(
  targetVersion: string,
  adminUid: string
): {
  previous_version: string;
  active_version: string;
  switched_by: string;
  switched_at: string;
} {
  const ver = safeVersion(targetVersion);
  if (!ver || ver === 'uninitialized') {
    const err = new Error('目标版本号不能为空或 uninitialized') as Error & { status?: number };
    err.status = 400;
    throw err;
  }
  const wsDir = resolveWorkspaceDir();
  const available = listAvailableVersions(wsDir);
  if (!available.includes(ver)) {
    const err = new Error(`本体版本 ${ver} 不存在`) as Error & { status?: number };
    err.status = 404;
    throw err;
  }
  const previous = getActiveVersion(wsDir);
  const switchedAt = new Date().toISOString();
  fs.mkdirSync(wsDir, { recursive: true });
  fs.writeFileSync(
    path.join(wsDir, 'active.json'),
    JSON.stringify(
      {
        active_version: ver,
        previous_version: previous,
        switched_by: adminUid,
        switched_at: switchedAt,
      },
      null,
      2
    ),
    'utf-8'
  );
  return {
    previous_version: previous,
    active_version: ver,
    switched_by: adminUid,
    switched_at: switchedAt,
  };
}

export function buildLocalFromSchema(
  schemaBundle: RawSchemaBundleInput,
  user: ServerUserRecord,
  opts: {
    mode?: 'dry_run' | 'propose' | 'commit';
    sourceName?: string;
    minConfidence?: number;
  } = {}
): {
  mode: 'dry_run' | 'propose' | 'commit';
  bundle: ConstructedOntologyBundle;
  staged_proposals: EvoProposal[];
  committed: ReturnType<typeof commitLocalBundle> | null;
} {
  const mode = opts.mode || 'propose';
  if (mode === 'commit' && user.role !== 'admin') {
    const err = new Error('仅管理员允许直接 commit 本体构建结果（v0）') as Error & {
      status?: number;
    };
    err.status = 403;
    throw err;
  }
  const wsDir = resolveWorkspaceDir();
  const { records } = loadRawRecords(wsDir);
  const bundle = buildOntologyFromSchema(schemaBundle, {
    existingTerms: records.terms,
    sourceName: opts.sourceName,
    minConfidence: opts.minConfidence,
    documentText: schemaBundle.document_text,
    joinHints: schemaBundle.join_hints,
  });

  const stagedProposals: EvoProposal[] = [];
  let committed: ReturnType<typeof commitLocalBundle> | null = null;
  if (mode === 'commit') {
    committed = commitLocalBundle(
      {
        terms: bundle.terms,
        mappings: bundle.mappings,
        relations: bundle.relations,
        constraints: bundle.constraints,
        evidence: bundle.evidence,
        disambiguation_candidates: bundle.disambiguation_candidates,
      },
      user.delegationUid
    );
  } else if (mode === 'propose') {
    const fams: Exclude<EvoFamily, 'evidence'>[] = [
      'terms',
      'mappings',
      'relations',
      'constraints',
    ];
    for (const fam of fams) {
      for (const rec of bundle[fam]) {
        if (stagedProposals.length >= 20) break;
        if (!String(rec.id || '').trim()) continue;
        stagedProposals.push(
          stageLocalProposal(user, {
            family: fam,
            operation: 'upsert',
            record: rec,
            reason: `Schema 自动构建候选（confidence=${rec.confidence ?? 'n/a'}）`,
          })
        );
      }
      if (stagedProposals.length >= 20) break;
    }
  }
  return {
    mode,
    bundle,
    staged_proposals: stagedProposals,
    committed,
  };
}

export function proposeLocalFromTrajectories(
  user: ServerUserRecord,
  trajectories: QueryTrajectory[],
  minOccurrences = 2,
  stage = true
): {
  trajectories_analyzed: number;
  candidates: RuleEvolutionCandidate[];
  recommended_count: number;
  staged_proposals: EvoProposal[];
} {
  const wsDir = resolveWorkspaceDir();
  const { records } = loadRawRecords(wsDir);
  const mined = proposeEvolutionFromTrajectories(trajectories, records, minOccurrences);
  const stagedProposals: EvoProposal[] = [];
  if (stage) {
    for (const cand of mined.candidates) {
      if (!cand.gate.passed) continue;
      stagedProposals.push(
        stageLocalProposal(user, {
          family: cand.family,
          operation: cand.operation,
          record: cand.record,
          reason: `${cand.reason} [gate_score=${cand.gate.score}]`,
        })
      );
    }
  }
  return {
    ...mined,
    staged_proposals: stagedProposals,
  };
}

export interface PolicyOntologyMeta {
  version: string;
  domains: {
    id: string;
    label: string;
    description: string;
    isCustom: boolean;
    tableCount: number;
    entityCount: number;
  }[];
  tableBindings: Record<string, string>;
  entityBindings: Record<string, string>;
  entities: {
    id: string;
    name: string;
    type: string;
    domain: string;
    inferredDomain: string;
    isCustomBound: boolean;
    mappingCount: number;
  }[];
  relations: {
    id: string;
    source: string;
    sourceName: string;
    relationType: string;
    target: string;
    targetName: string;
    description: string;
  }[];
}

export function getPolicyOntologyMeta(
  user: ServerUserRecord,
  options: { hideDeniedColumns: boolean; disableSensitiveSamples: boolean },
  domainConfig?: DomainConfig | null
): PolicyOntologyMeta {
  const effectiveDomainConfig = domainConfig ?? loadState().domainConfig;
  const wsDir = resolveWorkspaceDir();
  const { version, records } = loadRawRecords(wsDir);
  const view =
    user.role === 'admin'
      ? records
      : filterRecordsForUser(records, user, options, effectiveDomainConfig).filtered;

  const customById = new Map<string, { id: string; label: string; description: string }>();
  const domainStats = new Map<string, { tables: Set<string>; entities: Set<string> }>();
  const ensureDomain = (raw: string) => {
    const d = raw.trim();
    if (!d) return null;
    if (!domainStats.has(d)) domainStats.set(d, { tables: new Set(), entities: new Set() });
    return domainStats.get(d)!;
  };

  for (const cd of effectiveDomainConfig?.domains || []) {
    const id = String(cd.id || '').trim();
    if (!id) continue;
    customById.set(id.toLowerCase(), {
      id,
      label: String(cd.label || id).trim() || id,
      description: String(cd.description || '').trim(),
    });
    ensureDomain(id);
  }

  const termMappingsCount = new Map<string, number>();
  const termTableDomStats = new Map<
    string,
    { explicitCounts: Map<string, number>; inferredCounts: Map<string, number> }
  >();
  const termNameById = new Map<string, string>();

  for (const m of view.mappings) {
    const tid = String(m.term_id || m.target_term || '').trim();
    const tbl = String(m.table || '').trim();
    const resolvedTbl = resolveTableDomain(tbl, effectiveDomainConfig);
    const d = resolvedTbl.domain;
    if (d) {
      const st = ensureDomain(d);
      if (st && tbl) st.tables.add(tbl.toLowerCase());
      if (st && tid) st.entities.add(tid);
      if (tid) {
        let bucket = termTableDomStats.get(tid);
        if (!bucket) {
          bucket = { explicitCounts: new Map(), inferredCounts: new Map() };
          termTableDomStats.set(tid, bucket);
        }
        const map = resolvedTbl.explicit ? bucket.explicitCounts : bucket.inferredCounts;
        map.set(d, (map.get(d) || 0) + 1);
      }
    }
    if (tid) {
      termMappingsCount.set(tid, (termMappingsCount.get(tid) || 0) + 1);
    }
  }

  const pickTopDomain = (counts: Map<string, number>): string => {
    let best = '';
    let bestCount = -1;
    for (const [dom, cnt] of counts.entries()) {
      if (cnt > bestCount || (cnt === bestCount && dom.localeCompare(best) < 0)) {
        best = dom;
        bestCount = cnt;
      }
    }
    return best;
  };

  const entities: PolicyOntologyMeta['entities'] = [];
  for (const t of view.terms) {
    const id = String(t.id || '').trim();
    if (!id) continue;
    const name = String(t.name || id).trim();
    const type = String(t.type || 'entity').trim();
    const scope = String(t.scope || '').trim();
    const bucket = termTableDomStats.get(id);
    const tblDom =
      (bucket ? pickTopDomain(bucket.explicitCounts) : '') ||
      (bucket ? pickTopDomain(bucket.inferredCounts) : '');
    const inferredDomain = tblDom || (scope && scope.toLowerCase() !== 'global' ? scope : '');
    const resolved = resolveEntityDomain(id, inferredDomain, effectiveDomainConfig);
    const domain = resolved.domain;
    if (domain) {
      const st = ensureDomain(domain);
      if (st) st.entities.add(id);
    }
    termNameById.set(id, name);
    entities.push({
      id,
      name,
      type,
      domain,
      inferredDomain,
      isCustomBound: resolved.explicit,
      mappingCount: termMappingsCount.get(id) || 0,
    });
  }

  const relations: PolicyOntologyMeta['relations'] = view.relations
    .map((r) => {
      const id = String(r.id || '').trim();
      const source = String(r.source || r.from_term || '').trim();
      const target = String(r.target || r.to_term || '').trim();
      return {
        id,
        source,
        sourceName: termNameById.get(source) || source,
        relationType: String(r.relation_type || 'related_to').trim(),
        target,
        targetName: termNameById.get(target) || target,
        description: String(r.description || '').trim(),
      };
    })
    .filter((r) => Boolean(r.id));

  const domains = Array.from(domainStats.entries())
    .map(([id, st]) => {
      const custom = customById.get(id.toLowerCase());
      return {
        id,
        label: custom?.label || id,
        description: custom?.description || '',
        isCustom: Boolean(custom),
        tableCount: st.tables.size,
        entityCount: st.entities.size,
      };
    })
    .sort((a, b) => {
      if (a.isCustom !== b.isCustom) return a.isCustom ? -1 : 1;
      return a.id.localeCompare(b.id);
    });

  return {
    version,
    domains,
    tableBindings: { ...(effectiveDomainConfig?.tableBindings || {}) },
    entityBindings: { ...(effectiveDomainConfig?.entityBindings || {}) },
    entities: entities.sort((a, b) => a.name.localeCompare(b.name)),
    relations: relations.sort((a, b) => a.id.localeCompare(b.id)),
  };
}

export function listDynamicOntologyTables(
  baseTables: OntologyTableDef[],
  domainConfig?: DomainConfig | null
): OntologyTableDef[] {
  const effectiveDomainConfig = domainConfig ?? loadState().domainConfig;
  const wsDir = resolveWorkspaceDir();
  const { records } = loadRawRecords(wsDir);
  const byFull = new Map<string, OntologyTableDef>();
  const byShort = new Map<string, OntologyTableDef>();

  for (const t of baseTables) {
    byFull.set(t.fullName.toLowerCase(), t);
    byShort.set(t.id.toLowerCase(), t);
    byShort.set(t.tableName.toLowerCase(), t);
  }

  const termById = new Map<string, Record<string, unknown>>();
  for (const t of records.terms) {
    const id = String(t.id || '');
    if (id) termById.set(id, t);
  }

  const grouped = new Map<string, Record<string, unknown>[]>();
  for (const m of records.mappings) {
    const full = String(m.table || '').trim();
    const col = String(m.column || '').trim();
    if (!full || !col) continue;
    const list = grouped.get(full) || [];
    list.push(m);
    grouped.set(full, list);
  }

  const merged: OntologyTableDef[] = baseTables.map((t) => ({
    ...t,
    domain: resolveTableDomain(t.fullName, effectiveDomainConfig, t.id).domain || t.domain,
    columns: [...t.columns],
    terms: [...t.terms],
  }));

  for (const [fullName, maps] of grouped.entries()) {
    const lowFull = fullName.toLowerCase();
    const parts = fullName.split('.');
    const schemaName = parts.length > 1 ? parts[0] : 'public';
    const tableName = parts.length > 1 ? parts[parts.length - 1] : fullName;
    const existing = byFull.get(lowFull) || byShort.get(tableName.toLowerCase());

    if (existing) {
      // Skip duplicating baseline demo tables (still enrich missing columns if any)
      const target = merged.find((t) => t.id === existing.id);
      if (target) {
        for (const m of maps) {
          const colName = String(m.column || '').trim();
          if (!colName || target.columns.some((c) => c.name.toLowerCase() === colName.toLowerCase())) {
            continue;
          }
          const term = termById.get(String(m.term_id || ''));
          target.columns.push({
            name: colName,
            label: String(term?.name || colName),
            type: String(term?.type || 'attribute'),
            sensitive: isSensitiveCol(colName),
            sampleValues: [],
            description: String(term?.definition || `来自本体映射 ${fullName}.${colName}`),
          });
        }
      }
      continue;
    }

    const columns: TableColumnDef[] = [];
    const termLabels: string[] = [];
    const seenCols = new Set<string>();
    for (const m of maps) {
      const colName = String(m.column || '').trim();
      if (!colName || seenCols.has(colName.toLowerCase())) continue;
      seenCols.add(colName.toLowerCase());
      const term = termById.get(String(m.term_id || ''));
      const label = String(term?.name || colName);
      if (term?.name) termLabels.push(String(term.name));
      columns.push({
        name: colName,
        label,
        type: String(term?.type || 'attribute'),
        sensitive: isSensitiveCol(colName),
        sampleValues: [],
        description: String(term?.definition || `来自本体映射 ${fullName}.${colName}`),
      });
    }

    const id = `${schemaName}_${tableName}`.toLowerCase().replace(/[^a-z0-9_]+/g, '_');
    const source = String(maps[0]?.database_source || 'postgresql');
    const resolvedDomain = resolveTableDomain(fullName, effectiveDomainConfig, id).domain || schemaName;
    merged.push({
      id,
      catalog: source,
      project: schemaName,
      tableName,
      fullName,
      displayName: `${tableName}`,
      domain: resolvedDomain,
      description: `从本体工作区自动同步的表（数据源：${source}，共 ${columns.length} 列）。`,
      terms: termLabels.slice(0, 8),
      disableSelectStar: true,
      columns,
      rows: [],
    });
  }

  return merged;
}
