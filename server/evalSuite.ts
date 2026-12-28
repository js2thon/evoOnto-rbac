import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import {
  checkConsistency,
  explainConstraints,
  findOntologyPaths,
  type OntologyRecordsMap,
} from './reasoningEngine.ts';
import { hybridSimilarity } from './ontologyRag.ts';

export interface GoldenEvalCase {
  id: string;
  question: string;
  expectedTerms: string[];
  expectedConstraints: string[];
  pathSource?: string;
  pathTarget?: string;
  expectMetricFilter?: string;
  expectMaskedColumn?: string;
  expectDerivedFormula?: string;
  createdAt: string;
}

export interface EvalCaseOutcome {
  id: string;
  question: string;
  passed: boolean;
  termRecall: number;
  constraintRecall: number;
  pathOk: boolean;
  metricFilterOk: boolean;
  maskingOk: boolean;
  formulaOk: boolean;
  missingTerms: string[];
  missingConstraints: string[];
}

export interface EvalVersionReport {
  version: string;
  totalCases: number;
  passedCases: number;
  passRate: number;
  avgTermRecall: number;
  avgConstraintRecall: number;
  consistent: boolean;
  errors: number;
  cases: EvalCaseOutcome[];
}

export interface EvalRegressionReport {
  target: EvalVersionReport;
  base: EvalVersionReport | null;
  deltaPassRate: number | null;
  regressions: string[];
  improvements: string[];
}

function evalFilePath(wsDir: string): string {
  return path.join(wsDir, 'golden_eval.json');
}

export function loadGoldenEvalCases(wsDir: string): GoldenEvalCase[] {
  const file = evalFilePath(wsDir);
  if (!fs.existsSync(file)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf-8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveGoldenEvalCases(wsDir: string, cases: GoldenEvalCase[]): void {
  fs.mkdirSync(wsDir, { recursive: true });
  fs.writeFileSync(evalFilePath(wsDir), JSON.stringify(cases, null, 2), 'utf-8');
}

export function addGoldenEvalCase(
  wsDir: string,
  input: {
    question: string;
    expectedTerms: string[];
    expectedConstraints?: string[];
    pathSource?: string;
    pathTarget?: string;
    expectMetricFilter?: string;
    expectMaskedColumn?: string;
    expectDerivedFormula?: string;
  }
): GoldenEvalCase {
  const q = String(input.question || '').trim();
  if (!q) throw new Error('评估问题不能为空');
  const next: GoldenEvalCase = {
    id: `eval_${crypto.randomUUID().slice(0, 8)}`,
    question: q.slice(0, 300),
    expectedTerms: (input.expectedTerms || []).map((s) => String(s).trim()).filter(Boolean),
    expectedConstraints: (input.expectedConstraints || [])
      .map((s) => String(s).trim())
      .filter(Boolean),
    pathSource: input.pathSource?.trim() || undefined,
    pathTarget: input.pathTarget?.trim() || undefined,
    expectMetricFilter: input.expectMetricFilter?.trim() || undefined,
    expectMaskedColumn: input.expectMaskedColumn?.trim() || undefined,
    expectDerivedFormula: input.expectDerivedFormula?.trim() || undefined,
    createdAt: new Date().toISOString(),
  };
  const list = loadGoldenEvalCases(wsDir);
  list.unshift(next);
  saveGoldenEvalCases(wsDir, list.slice(0, 200));
  return next;
}

export function deleteGoldenEvalCase(wsDir: string, id: string): boolean {
  const list = loadGoldenEvalCases(wsDir);
  const next = list.filter((c) => c.id !== id);
  if (next.length === list.length) return false;
  saveGoldenEvalCases(wsDir, next);
  return true;
}

function buildStarterCasesFromOntology(records: OntologyRecordsMap): GoldenEvalCase[] {
  const starter: GoldenEvalCase[] = [];
  for (const t of (records.terms || []).slice(0, 5)) {
    const name = String(t.name || t.id || '').trim();
    if (!name) continue;
    const tid = String(t.id || name);
    const linkedConstraint = (records.constraints || [])
      .filter((c) => String(c.target || '').trim() === tid)
      .map((c) => String(c.id || ''))
      .filter(Boolean);
    starter.push({
      id: `starter_${tid}`,
      question: `查询${name}相关口径与约束`,
      expectedTerms: [tid],
      expectedConstraints: linkedConstraint,
      createdAt: new Date().toISOString(),
    });
  }
  const rel = (records.relations || [])[0];
  if (rel?.source && rel?.target) {
    starter.push({
      id: `starter_path_${String(rel.id || '0')}`,
      question: `关联 ${String(rel.source)} 与 ${String(rel.target)}`,
      expectedTerms: [String(rel.source), String(rel.target)],
      expectedConstraints: [],
      pathSource: String(rel.source),
      pathTarget: String(rel.target),
      createdAt: new Date().toISOString(),
    });
  }
  return starter;
}

export function evaluateOntologyVersion(
  version: string,
  records: OntologyRecordsMap,
  cases: GoldenEvalCase[]
): EvalVersionReport {
  const effectiveCases = cases.length > 0 ? cases : buildStarterCasesFromOntology(records);
  const terms = records.terms || [];
  const consistency = checkConsistency(records);

  const outcomes: EvalCaseOutcome[] = effectiveCases.map((c) => {
    const matchedIds = new Set<string>();
    const matchedNames = new Set<string>();
    for (const t of terms) {
      const tid = String(t.id || '').trim();
      const name = String(t.name || '').trim();
      const aliases = Array.isArray(t.aliases) ? t.aliases.map(String) : [];
      const hay = [tid, name, ...aliases].join(' ');
      if (hybridSimilarity(c.question, hay) >= 0.25) {
        if (tid) matchedIds.add(tid.toLowerCase());
        if (name) matchedNames.add(name.toLowerCase());
      }
    }

    const missingTerms = c.expectedTerms.filter((exp) => {
      const low = exp.toLowerCase();
      return !matchedIds.has(low) && !matchedNames.has(low);
    });
    const termRecall =
      c.expectedTerms.length === 0
        ? 1
        : (c.expectedTerms.length - missingTerms.length) / c.expectedTerms.length;

    const triggered = explainConstraints(records, c.question, matchedIds);
    const trigIds = new Set(triggered.map((x) => x.id.toLowerCase()));
    const missingConstraints = c.expectedConstraints.filter(
      (exp) => !trigIds.has(exp.toLowerCase())
    );
    const constraintRecall =
      c.expectedConstraints.length === 0
        ? 1
        : (c.expectedConstraints.length - missingConstraints.length) /
          c.expectedConstraints.length;

    const pathOk =
      c.pathSource && c.pathTarget
        ? findOntologyPaths(records, c.pathSource, c.pathTarget, 4).join_path_found
        : true;

    const metricFilterOk = c.expectMetricFilter
      ? (records.constraints || []).some((con) => {
          const flt = String(con.sql_filter || con.default_where || '').trim().toLowerCase();
          return flt.includes(c.expectMetricFilter!.trim().toLowerCase());
        })
      : true;

    const maskingOk = c.expectMaskedColumn
      ? (records.constraints || []).some((con) => {
          const ctype = String(con.constraint_type || '').toLowerCase();
          const tgt = String(con.target || '').toLowerCase();
          const desc = String(con.description || '').toLowerCase();
          const colLow = c.expectMaskedColumn!.trim().toLowerCase();
          return (
            (ctype === 'privacy' || ctype === 'security') &&
            (tgt.includes(colLow) || desc.includes(colLow))
          );
        }) ||
        (records.mappings || []).some(
          (m) =>
            String(m.column || '').toLowerCase() === c.expectMaskedColumn!.trim().toLowerCase() &&
            m.masked_for_user === true
        )
      : true;

    const formulaOk = c.expectDerivedFormula
      ? terms.some(
          (t) =>
            typeof t.formula === 'string' &&
            t.formula.toLowerCase().includes(c.expectDerivedFormula!.trim().toLowerCase())
        )
      : true;

    const passed =
      termRecall === 1 &&
      constraintRecall === 1 &&
      pathOk &&
      metricFilterOk &&
      maskingOk &&
      formulaOk;
    return {
      id: c.id,
      question: c.question,
      passed,
      termRecall: Number(termRecall.toFixed(2)),
      constraintRecall: Number(constraintRecall.toFixed(2)),
      pathOk,
      metricFilterOk,
      maskingOk,
      formulaOk,
      missingTerms,
      missingConstraints,
    };
  });

  const passedCases = outcomes.filter((o) => o.passed).length;
  const total = outcomes.length || 1;
  return {
    version,
    totalCases: outcomes.length,
    passedCases,
    passRate: Number(((passedCases / total) * 100).toFixed(1)),
    avgTermRecall: Number(
      (outcomes.reduce((s, o) => s + o.termRecall, 0) / total).toFixed(2)
    ),
    avgConstraintRecall: Number(
      (outcomes.reduce((s, o) => s + o.constraintRecall, 0) / total).toFixed(2)
    ),
    consistent: consistency.consistent,
    errors: consistency.summary.errors,
    cases: outcomes,
  };
}

export function runEvalRegression(
  wsDir: string,
  targetVersion: string,
  targetRecords: OntologyRecordsMap,
  baseVersion?: string,
  baseRecords?: OntologyRecordsMap
): EvalRegressionReport {
  const cases = loadGoldenEvalCases(wsDir);
  const target = evaluateOntologyVersion(targetVersion, targetRecords, cases);
  if (!baseVersion || !baseRecords || baseVersion === targetVersion) {
    return {
      target,
      base: null,
      deltaPassRate: null,
      regressions: [],
      improvements: [],
    };
  }
  const base = evaluateOntologyVersion(baseVersion, baseRecords, cases);
  const baseById = new Map(base.cases.map((c) => [c.id, c]));
  const regressions: string[] = [];
  const improvements: string[] = [];
  for (const tc of target.cases) {
    const bc = baseById.get(tc.id);
    if (!bc) continue;
    if (bc.passed && !tc.passed) regressions.push(tc.id);
    if (!bc.passed && tc.passed) improvements.push(tc.id);
  }
  return {
    target,
    base,
    deltaPassRate: Number((target.passRate - base.passRate).toFixed(1)),
    regressions,
    improvements,
  };
}
