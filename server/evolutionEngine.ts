import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { AuditLogEntry } from '../src/types/governance.ts';
import type { ServerUserRecord } from './store.ts';
import {
  commitLocalBundle,
  exportRawVersion,
  stageLocalProposal,
  type EvoFamily,
} from './evoWorkspace.ts';
import {
  critiqueEvolutionCandidates,
  isLlmConfigured,
  mineTrajectoryEvolutionRound,
  type EvolutionCandidate,
  type VerifiedEvolutionCandidate,
} from './llmService.ts';

export interface QueryTrajectory {
  id: string;
  sourceId?: string;
  timestamp: string;
  origin: 'ai_ask' | 'mcp_query' | 'audit_sync' | 'imported';
  role: string;
  question: string;
  sql: string;
  targetTables: string[];
  usedTerms: string[];
  executionMode: string;
  decision: 'allow' | 'filtered' | 'deny' | 'error' | 'clarification';
  httpStatus: number;
  returnedRows: number;
  maskedColumns: string[];
  summary: string;
}

export interface TrajectoryStats {
  total: number;
  allowCount: number;
  filteredCount: number;
  denyCount: number;
  errorOrClarifyCount: number;
  topTables: { table: string; count: number }[];
  frequentWhereClauses: { clause: string; count: number }[];
  frequentJoinPairs: { pair: string; count: number }[];
  recent: QueryTrajectory[];
}

export interface EvolutionRoundReport {
  round: number;
  trajectoriesAnalyzed: number;
  minerSummary: string;
  criticSummary: string;
  proposedCount: number;
  acceptedCount: number;
  revisedCount: number;
  rejectedCount: number;
  durationMs: number;
  candidates: VerifiedEvolutionCandidate[];
}

export interface EvolutionRunReport {
  id: string;
  startedAt: string;
  finishedAt: string;
  triggeredBy: string;
  baseVersion: string;
  publishedVersion: string | null;
  mode: 'stage_proposals' | 'auto_publish';
  roundsRequested: number;
  minConfidence: number;
  trajectoriesConsidered: number;
  stagedProposalIds: string[];
  totalAccepted: number;
  totalRejected: number;
  status: 'completed' | 'completed_no_changes';
  rounds: EvolutionRoundReport[];
}

const MAX_IMPORT_BYTES = 2 * 1024 * 1024;
const MAX_IMPORT_RECORDS = 500;
const MAX_STORED_TRAJECTORIES = 2000;
const MAX_RUN_HISTORY = 30;
const SAFE_ID_RE = /^[A-Za-z0-9_.\-]+$/;

function resolveWorkspaceDir(): string {
  const fromEnv = (process.env.EVO_WORKSPACE_PATH || '').trim();
  if (fromEnv) return path.resolve(fromEnv);

  const containerPath = '/app/workspace/.evoontology';
  if (fs.existsSync(containerPath)) return containerPath;

  return path.resolve(process.cwd(), 'evo-ontology-lite/sample-workspace/.evoontology');
}

function getTrajectoriesFile(): string {
  return path.join(resolveWorkspaceDir(), 'trajectories', 'trajectories.jsonl');
}

function getRunsDir(): string {
  return path.join(resolveWorkspaceDir(), 'evolution_runs');
}

function redactPii(input: string): string {
  return String(input || '')
    // Redact email addresses
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email]')
    // Redact mainland mobile numbers
    .replace(/(?<!\d)1[3-9]\d{9}(?!\d)/g, '[phone]')
    // Redact 18-char ID card numbers
    .replace(/(?<!\d)\d{17}[\dXx](?!\d)/g, '[id_card]')
    // Redact potential bearer/api keys
    .replace(/\b(?:sk|pk|evo)-[A-Za-z0-9_\-]{12,}\b/g, '[redacted_key]');
}

function extractTablesFromSql(sql: string): string[] {
  if (!sql) return [];
  const found = new Set<string>();
  const re = /\b(?:from|join)\s+([`"]?[A-Za-z_][A-Za-z0-9_$.]*[`"]?)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(sql)) !== null) {
    const raw = m[1].replace(/[`"]/g, '').trim();
    if (!raw || raw.toLowerCase() === 'select' || raw.toLowerCase() === 'unnest') continue;
    found.add(raw);
  }
  return Array.from(found).slice(0, 12);
}

function extractWhereHints(sql: string): string[] {
  const hints: string[] = [];
  const normalized = sql.replace(/\s+/g, ' ');
  const whereMatch = normalized.match(/\bwhere\b\s+(.+?)(?:\bgroup\s+by\b|\border\s+by\b|\bhaving\b|\blimit\b|;|$)/i);
  if (!whereMatch) return hints;
  const parts = whereMatch[1].split(/\band\b/i);
  for (const part of parts) {
    const cleaned = part.trim().slice(0, 80);
    if (!cleaned || cleaned.length < 4) continue;
    // Only keep structural predicate patterns like `status = 'paid'`, `is_deleted = 0`, `col IS NOT NULL`
    if (/^[A-Za-z_][A-Za-z0-9_.]*\s*(=|!=|<>|>=|<=|>|<|is\s+not\s+null|is\s+null|in\s*\(|like\s+)/i.test(cleaned)) {
      hints.push(redactPii(cleaned));
    }
  }
  return hints.slice(0, 5);
}

function extractJoinPairs(sql: string): string[] {
  const tables = extractTablesFromSql(sql);
  if (tables.length < 2) return [];
  const pairs: string[] = [];
  for (let i = 0; i < tables.length - 1; i++) {
    const sorted = [tables[i], tables[i + 1]].sort();
    pairs.push(`${sorted[0]} ⋈ ${sorted[1]}`);
  }
  return pairs.slice(0, 4);
}

export function loadTrajectories(): QueryTrajectory[] {
  const file = getTrajectoriesFile();
  if (!fs.existsSync(file)) return [];
  const lines = fs.readFileSync(file, 'utf-8').split(/\r?\n/).filter(Boolean);
  const items: QueryTrajectory[] = [];
  for (const line of lines) {
    try {
      const parsed = JSON.parse(line) as QueryTrajectory;
      if (parsed && parsed.id) items.push(parsed);
    } catch {
      // Skip malformed lines
    }
  }
  return items.sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)));
}

function saveTrajectories(items: QueryTrajectory[]): void {
  const file = getTrajectoriesFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const capped = items.slice(0, MAX_STORED_TRAJECTORIES);
  fs.writeFileSync(
    file,
    capped.map((x) => JSON.stringify(x)).join('\n') + (capped.length ? '\n' : ''),
    'utf-8'
  );
}

export function recordQueryTrajectory(input: {
  sourceId?: string;
  origin: QueryTrajectory['origin'];
  role: string;
  question: string;
  sql?: string;
  targetTables?: string[];
  usedTerms?: string[];
  executionMode: string;
  decision: QueryTrajectory['decision'];
  httpStatus?: number;
  returnedRows?: number;
  maskedColumns?: string[];
  summary?: string;
  timestamp?: string;
}): QueryTrajectory {
  const cleanSql = redactPii(String(input.sql || '').trim()).slice(0, 1500);
  const tables =
    Array.isArray(input.targetTables) && input.targetTables.length > 0
      ? input.targetTables.slice(0, 12)
      : extractTablesFromSql(cleanSql);

  const entry: QueryTrajectory = {
    id: `trj_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
    sourceId: input.sourceId,
    timestamp: input.timestamp || new Date().toISOString(),
    origin: input.origin,
    role: String(input.role || 'viewer'),
    question: redactPii(String(input.question || '').trim()).slice(0, 500),
    sql: cleanSql,
    targetTables: tables,
    usedTerms: Array.isArray(input.usedTerms) ? input.usedTerms.slice(0, 12).map(String) : [],
    executionMode: String(input.executionMode || 'unknown'),
    decision: input.decision,
    httpStatus: Number(input.httpStatus || 200),
    returnedRows: Math.max(0, Number(input.returnedRows || 0)),
    maskedColumns: Array.isArray(input.maskedColumns)
      ? input.maskedColumns.slice(0, 15).map(String)
      : [],
    summary: redactPii(String(input.summary || '').trim()).slice(0, 400),
  };

  try {
    const existing = loadTrajectories();
    if (entry.sourceId && existing.some((e) => e.sourceId === entry.sourceId)) {
      return entry;
    }
    saveTrajectories([entry, ...existing]);
  } catch {
    // Non-fatal: trajectory logging should never break live Q&A
  }
  return entry;
}

export function syncTrajectoriesFromAuditLogs(logs: AuditLogEntry[]): {
  added: number;
  total: number;
} {
  const existing = loadTrajectories();
  const seenSources = new Set(existing.map((t) => t.sourceId).filter(Boolean));
  const additions: QueryTrajectory[] = [];

  for (const log of logs) {
    const sourceId = `audit:${log.id}`;
    if (seenSources.has(sourceId)) continue;
    seenSources.add(sourceId);
    const cleanSql = redactPii(String(log.sql || '').trim()).slice(0, 1500);
    const tables =
      Array.isArray(log.targetTables) && log.targetTables.length > 0
        ? log.targetTables.slice(0, 12)
        : extractTablesFromSql(cleanSql);

    additions.push({
      id: `trj_aud_${crypto.randomBytes(4).toString('hex')}`,
      sourceId,
      timestamp: log.timestamp ? log.timestamp.replace(' ', 'T') + (log.timestamp.includes('Z') ? '' : 'Z') : new Date().toISOString(),
      origin: 'audit_sync',
      role: log.role || 'viewer',
      question: redactPii(log.question || '').slice(0, 500),
      sql: cleanSql,
      targetTables: tables,
      usedTerms: [],
      executionMode: log.delegationEnabled ? 'delegated_sql' : 'local_policy_engine',
      decision: log.decision === 'deny' ? 'deny' : log.decision === 'filtered' ? 'filtered' : 'allow',
      httpStatus: Number(log.httpStatus || 200),
      returnedRows: Number(log.returnedRows || 0),
      maskedColumns: [],
      summary: redactPii(log.summary || '').slice(0, 400),
    });
  }

  if (additions.length > 0) {
    saveTrajectories([...additions, ...existing]);
  }
  return { added: additions.length, total: existing.length + additions.length };
}

export function importExternalTrajectories(rawContent: string): {
  added: number;
  total: number;
  skipped: number;
} {
  if (typeof rawContent !== 'string' || !rawContent.trim()) {
    throw new Error('请上传或粘贴查询轨迹文件（JSON 或 JSONL）。');
  }
  if (Buffer.byteLength(rawContent, 'utf-8') > MAX_IMPORT_BYTES) {
    throw new Error('轨迹文件大小不能超过 2MB。');
  }

  const trimmed = rawContent.trim();
  let rawItems: unknown[] = [];
  if (trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) throw new Error('JSON 轨迹文件应为数组格式。');
    rawItems = parsed;
  } else if (trimmed.startsWith('{') && !trimmed.includes('\n')) {
    const parsed = JSON.parse(trimmed) as { trajectories?: unknown[]; items?: unknown[] };
    if (Array.isArray(parsed.trajectories)) rawItems = parsed.trajectories;
    else if (Array.isArray(parsed.items)) rawItems = parsed.items;
    else rawItems = [parsed];
  } else {
    rawItems = trimmed
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  }

  if (rawItems.length > MAX_IMPORT_RECORDS) {
    rawItems = rawItems.slice(0, MAX_IMPORT_RECORDS);
  }

  const existing = loadTrajectories();
  const additions: QueryTrajectory[] = [];
  let skipped = 0;

  for (const item of rawItems) {
    if (!item || typeof item !== 'object') {
      skipped++;
      continue;
    }
    const r = item as Record<string, unknown>;
    const question = redactPii(String(r.question || r.query || r.prompt || '').trim()).slice(0, 500);
    const sql = redactPii(String(r.sql || r.statement || '').trim()).slice(0, 1500);
    if (!question && !sql) {
      skipped++;
      continue;
    }
    const tables = Array.isArray(r.targetTables)
      ? r.targetTables.map(String).slice(0, 12)
      : extractTablesFromSql(sql);

    const rawDecision = String(r.decision || r.status || 'allow').toLowerCase();
    let decision: QueryTrajectory['decision'] = 'allow';
    if (rawDecision.includes('deny') || rawDecision.includes('block')) decision = 'deny';
    else if (rawDecision.includes('filter') || rawDecision.includes('mask')) decision = 'filtered';
    else if (rawDecision.includes('clarif')) decision = 'clarification';
    else if (rawDecision.includes('err') || rawDecision.includes('fail')) decision = 'error';

    additions.push({
      id: `trj_imp_${crypto.randomBytes(4).toString('hex')}`,
      timestamp: String(r.timestamp || new Date().toISOString()),
      origin: 'imported',
      role: String(r.role || 'viewer'),
      question,
      sql,
      targetTables: tables,
      usedTerms: Array.isArray(r.usedTerms) ? r.usedTerms.map(String).slice(0, 12) : [],
      executionMode: String(r.executionMode || 'imported'),
      decision,
      httpStatus: Number(r.httpStatus || (decision === 'deny' ? 403 : decision === 'error' ? 400 : 200)),
      returnedRows: Math.max(0, Number(r.returnedRows || r.rows || 0)),
      maskedColumns: Array.isArray(r.maskedColumns) ? r.maskedColumns.map(String).slice(0, 15) : [],
      summary: redactPii(String(r.summary || r.error || '')).slice(0, 400),
    });
  }

  if (additions.length > 0) {
    saveTrajectories([...additions, ...existing]);
  }
  return { added: additions.length, total: existing.length + additions.length, skipped };
}

export function clearTrajectories(): void {
  const file = getTrajectoriesFile();
  if (fs.existsSync(file)) {
    fs.writeFileSync(file, '', 'utf-8');
  }
}

export function computeTrajectoryStats(): TrajectoryStats {
  const all = loadTrajectories();
  const tableCounts = new Map<string, number>();
  const whereCounts = new Map<string, number>();
  const joinCounts = new Map<string, number>();

  let allowCount = 0;
  let filteredCount = 0;
  let denyCount = 0;
  let errorOrClarifyCount = 0;

  for (const t of all) {
    if (t.decision === 'allow') allowCount++;
    else if (t.decision === 'filtered') filteredCount++;
    else if (t.decision === 'deny') denyCount++;
    else errorOrClarifyCount++;

    for (const tbl of t.targetTables) {
      const k = tbl.toLowerCase();
      tableCounts.set(k, (tableCounts.get(k) || 0) + 1);
    }
    for (const w of extractWhereHints(t.sql)) {
      whereCounts.set(w, (whereCounts.get(w) || 0) + 1);
    }
    for (const j of extractJoinPairs(t.sql)) {
      joinCounts.set(j, (joinCounts.get(j) || 0) + 1);
    }
  }

  return {
    total: all.length,
    allowCount,
    filteredCount,
    denyCount,
    errorOrClarifyCount,
    topTables: Array.from(tableCounts.entries())
      .map(([table, count]) => ({ table, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10),
    frequentWhereClauses: Array.from(whereCounts.entries())
      .map(([clause, count]) => ({ clause, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10),
    frequentJoinPairs: Array.from(joinCounts.entries())
      .map(([pair, count]) => ({ pair, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10),
    recent: all.slice(0, 40),
  };
}

export function listEvolutionRuns(): EvolutionRunReport[] {
  const dir = getRunsDir();
  if (!fs.existsSync(dir)) return [];
  const runs: EvolutionRunReport[] = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.json') || !SAFE_ID_RE.test(name)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf-8')) as EvolutionRunReport;
      if (parsed && parsed.id) runs.push(parsed);
    } catch {
      // Skip corrupt run file
    }
  }
  return runs.sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
}

function saveEvolutionRun(run: EvolutionRunReport): void {
  const dir = getRunsDir();
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${run.id}.json`), JSON.stringify(run, null, 2), 'utf-8');

  // Trim old runs beyond MAX_RUN_HISTORY
  const all = listEvolutionRuns();
  for (const old of all.slice(MAX_RUN_HISTORY)) {
    const f = path.join(dir, `${old.id}.json`);
    if (fs.existsSync(f)) {
      fs.unlinkSync(f);
    }
  }
}

function selectPrioritizedTrajectories(all: QueryTrajectory[], maxCount: number): QueryTrajectory[] {
  // Prioritize failures/clarifications/denials/filtered queries so the Miner Agent focuses on gaps first
  const priority = (t: QueryTrajectory): number => {
    if (t.decision === 'error' || t.decision === 'clarification') return 0;
    if (t.decision === 'deny' || t.decision === 'filtered') return 1;
    if (t.sql) return 2;
    return 3;
  };
  return [...all]
    .sort((a, b) => {
      const diff = priority(a) - priority(b);
      if (diff !== 0) return diff;
      return String(b.timestamp).localeCompare(String(a.timestamp));
    })
    .slice(0, maxCount);
}

function normalizeCandidateRecord(
  candidate: EvolutionCandidate,
  round: number
): Record<string, unknown> {
  const rec = { ...(candidate.record || {}) } as Record<string, unknown>;
  const safeSlug = (v: string) =>
    v
      .toLowerCase()
      .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 40) || `item_${crypto.randomBytes(2).toString('hex')}`;

  if (!rec.id || typeof rec.id !== 'string') {
    const prefix =
      candidate.family === 'terms'
        ? 'term_evo'
        : candidate.family === 'mappings'
          ? 'map_evo'
          : candidate.family === 'relations'
            ? 'rel_evo'
            : 'cst_evo';
    const label = String(rec.name || rec.column || rec.target || rec.source || `r${round}`);
    rec.id = `${prefix}_${safeSlug(label)}`;
  }

  rec.lifecycle = {
    state: 'active',
    origin: 'offline_evolution',
    round,
  };
  if (candidate.evidence_trajectory_ids.length > 0 && !Array.isArray(rec.evidence_refs)) {
    rec.evidence_refs = candidate.evidence_trajectory_ids.map((tid) => `ev_${tid}`);
  }
  return rec;
}

export async function runOfflineEvolutionLoop(params: {
  adminUser: ServerUserRecord;
  rounds: number;
  minConfidence: number;
  maxTrajectories: number;
  mode: 'stage_proposals' | 'auto_publish';
}): Promise<EvolutionRunReport> {
  if (!isLlmConfigured()) {
    const err = new Error(
      '尚未配置并启用 OpenAI 兼容大模型接口，请先在「大模型配置」页面配置并测试连通后再启动离线自进化。'
    ) as Error & { status?: number };
    err.status = 503;
    throw err;
  }

  const allTrajectories = loadTrajectories();
  if (allTrajectories.length === 0) {
    const err = new Error(
      '当前轨迹库为空。请先点击「从审计记录同步」或导入历史查询轨迹 JSON/JSONL，或在「智能问答」中产生查询记录后再运行自进化。'
    ) as Error & { status?: number };
    err.status = 400;
    throw err;
  }

  const totalRounds = Math.max(1, Math.min(Math.floor(params.rounds || 2), 5));
  const minConfidence = Math.max(0.4, Math.min(Number(params.minConfidence ?? 0.7), 0.95));
  const maxTrajectories = Math.max(5, Math.min(Math.floor(params.maxTrajectories || 40), 120));
  const selected = selectPrioritizedTrajectories(allTrajectories, maxTrajectories);
  const batchSize = Math.max(5, Math.ceil(selected.length / totalRounds));

  const startedAt = new Date().toISOString();
  const baseSnapshot = exportRawVersion();
  const working: Record<EvoFamily, Record<string, unknown>[]> = {
    terms: [...baseSnapshot.terms],
    mappings: [...baseSnapshot.mappings],
    relations: [...baseSnapshot.relations],
    constraints: [...baseSnapshot.constraints],
    evidence: [...baseSnapshot.evidence],
  };

  const acceptedBundle: Record<EvoFamily, Record<string, unknown>[]> = {
    terms: [],
    mappings: [],
    relations: [],
    constraints: [],
    evidence: [],
  };
  const acceptedProposals: { family: Exclude<EvoFamily, 'evidence'>; record: Record<string, unknown>; reason: string }[] = [];
  const rounds: EvolutionRoundReport[] = [];
  const previousFindings: string[] = [];

  for (let round = 1; round <= totalRounds; round++) {
    const roundStart = Date.now();
    const startIdx = (round - 1) * batchSize;
    let slice = selected.slice(startIdx, startIdx + batchSize);
    if (slice.length === 0) {
      // Final refinement round revisits the full prioritized slice with previous discoveries folded in
      slice = selected.slice(0, Math.min(25, selected.length));
    }

    const mined = await mineTrajectoryEvolutionRound({
      round,
      totalRounds,
      ontology: {
        version: baseSnapshot.version,
        terms: working.terms,
        mappings: working.mappings,
        relations: working.relations,
        constraints: working.constraints,
      },
      trajectories: slice,
      previousFindings,
    });

    const normalizedCandidates: EvolutionCandidate[] = mined.candidates.slice(0, 12).map((c) => ({
      ...c,
      record: normalizeCandidateRecord(c, round),
    }));

    let verified: VerifiedEvolutionCandidate[] = [];
    let criticSummary = '本轮未发现可提交审校的新本体演进项。';

    if (normalizedCandidates.length > 0) {
      const critique = await critiqueEvolutionCandidates({
        round,
        ontology: {
          version: baseSnapshot.version,
          terms: working.terms,
          mappings: working.mappings,
          relations: working.relations,
          constraints: working.constraints,
        },
        candidates: normalizedCandidates,
        trajectories: slice,
      });
      verified = critique.verified;
      criticSummary = critique.summary;
    }

    let acceptedCount = 0;
    let revisedCount = 0;
    let rejectedCount = 0;

    for (const v of verified) {
      const meetsThreshold = v.confidence >= minConfidence;
      if (v.verdict === 'accept' && meetsThreshold) {
        acceptedCount++;
      } else if (v.verdict === 'revise' && meetsThreshold) {
        revisedCount++;
      } else {
        rejectedCount++;
        previousFindings.push(`[R${round} 驳回] ${v.family}:${String(v.record.id || '')} - ${v.critique}`);
        continue;
      }

      const finalRec = normalizeCandidateRecord(
        {
          family: v.family,
          operation: 'upsert',
          record: v.record,
          reason: v.reason,
          evidence_trajectory_ids: v.evidence_trajectory_ids,
        },
        round
      );

      // Update in-memory working ontology so subsequent rounds see & build upon this discovery
      const famList = working[v.family].filter((item) => String(item.id || '') !== String(finalRec.id || ''));
      famList.push(finalRec);
      working[v.family] = famList;

      // Record evidence item linking discovery back to sanitized query trajectories
      const evId = `ev_evo_r${round}_${crypto.randomBytes(3).toString('hex')}`;
      const evRecord: Record<string, unknown> = {
        id: evId,
        type: 'trajectory_evolution',
        round,
        target_family: v.family,
        target_id: finalRec.id,
        confidence: v.confidence,
        summary: `${v.reason}（Critic: ${v.critique}）`,
        trajectory_ids: v.evidence_trajectory_ids.slice(0, 10),
        created_at: new Date().toISOString(),
      };
      finalRec.evidence_refs = [evId];

      acceptedBundle[v.family].push(finalRec);
      acceptedBundle.evidence.push(evRecord);
      acceptedProposals.push({
        family: v.family,
        record: finalRec,
        reason: `[轨迹自进化 R${round} · 置信度 ${Math.round(v.confidence * 100)}%] ${v.reason}（审校：${v.critique}）`,
      });
      previousFindings.push(
        `[R${round} 采纳] ${v.family}:${String(finalRec.id || '')} (${Math.round(v.confidence * 100)}%) - ${v.reason}`
      );
    }

    rounds.push({
      round,
      trajectoriesAnalyzed: slice.length,
      minerSummary: mined.summary,
      criticSummary,
      proposedCount: normalizedCandidates.length,
      acceptedCount,
      revisedCount,
      rejectedCount,
      durationMs: Date.now() - roundStart,
      candidates: verified,
    });
  }

  let publishedVersion: string | null = null;
  const stagedProposalIds: string[] = [];

  if (acceptedProposals.length > 0) {
    if (params.mode === 'auto_publish') {
      const committed = commitLocalBundle(acceptedBundle, params.adminUser.delegationUid);
      publishedVersion = committed.published_version;
    } else {
      for (const p of acceptedProposals) {
        const staged = stageLocalProposal(params.adminUser, {
          family: p.family,
          operation: 'upsert',
          record: p.record,
          reason: p.reason,
        });
        stagedProposalIds.push(staged.id);
      }
    }
  }

  const runReport: EvolutionRunReport = {
    id: `run_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
    startedAt,
    finishedAt: new Date().toISOString(),
    triggeredBy: params.adminUser.delegationUid,
    baseVersion: baseSnapshot.version,
    publishedVersion,
    mode: params.mode,
    roundsRequested: totalRounds,
    minConfidence,
    trajectoriesConsidered: selected.length,
    stagedProposalIds,
    totalAccepted: acceptedProposals.length,
    totalRejected: rounds.reduce((acc, r) => acc + r.rejectedCount, 0),
    status: acceptedProposals.length > 0 ? 'completed' : 'completed_no_changes',
    rounds,
  };

  saveEvolutionRun(runReport);
  return runReport;
}
