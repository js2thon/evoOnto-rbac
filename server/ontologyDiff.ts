import { checkConsistency, type OntologyRecordsMap } from './reasoningEngine.ts';

export type DiffFamily = 'terms' | 'mappings' | 'relations' | 'constraints' | 'evidence';

export interface ModifiedRecordDiff {
  id: string;
  changedFields: string[];
  before: Record<string, unknown>;
  after: Record<string, unknown>;
}

export interface FamilyDiff {
  added: Record<string, unknown>[];
  removed: Record<string, unknown>[];
  modified: ModifiedRecordDiff[];
}

export interface OntologyVersionDiff {
  baseVersion: string;
  targetVersion: string;
  families: Record<DiffFamily, FamilyDiff>;
  summary: {
    added: number;
    removed: number;
    modified: number;
    totalChanges: number;
    byFamily: Record<DiffFamily, { added: number; removed: number; modified: number }>;
  };
  consistencyDelta: {
    baseErrors: number;
    targetErrors: number;
    errorDelta: number;
    baseWarnings: number;
    targetWarnings: number;
    warningDelta: number;
  };
}

function stableStringify(val: unknown): string {
  if (val === null || val === undefined) return String(val);
  if (typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(stableStringify).join(',')}]`;
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',')}}`;
}

function diffFamilyList(
  beforeList: Record<string, unknown>[],
  afterList: Record<string, unknown>[]
): FamilyDiff {
  const beforeById = new Map<string, Record<string, unknown>>();
  const afterById = new Map<string, Record<string, unknown>>();
  for (const item of beforeList) {
    const id = String(item.id || '').trim();
    if (id) beforeById.set(id, item);
  }
  for (const item of afterList) {
    const id = String(item.id || '').trim();
    if (id) afterById.set(id, item);
  }

  const added: Record<string, unknown>[] = [];
  const removed: Record<string, unknown>[] = [];
  const modified: ModifiedRecordDiff[] = [];

  for (const [id, after] of afterById.entries()) {
    const before = beforeById.get(id);
    if (!before) {
      added.push(after);
      continue;
    }
    const allKeys = new Set([...Object.keys(before), ...Object.keys(after)]);
    const changedFields: string[] = [];
    for (const k of allKeys) {
      if (stableStringify(before[k]) !== stableStringify(after[k])) {
        changedFields.push(k);
      }
    }
    if (changedFields.length > 0) {
      modified.push({ id, changedFields: changedFields.sort(), before, after });
    }
  }

  for (const [id, before] of beforeById.entries()) {
    if (!afterById.has(id)) {
      removed.push(before);
    }
  }

  return { added, removed, modified };
}

export function diffOntologyVersions(
  baseVersion: string,
  baseRecords: OntologyRecordsMap & { evidence?: Record<string, unknown>[] },
  targetVersion: string,
  targetRecords: OntologyRecordsMap & { evidence?: Record<string, unknown>[] }
): OntologyVersionDiff {
  const fams: DiffFamily[] = ['terms', 'mappings', 'relations', 'constraints', 'evidence'];
  const families = {} as Record<DiffFamily, FamilyDiff>;
  const byFamily = {} as Record<DiffFamily, { added: number; removed: number; modified: number }>;

  let totalAdded = 0;
  let totalRemoved = 0;
  let totalModified = 0;

  for (const fam of fams) {
    const d = diffFamilyList(baseRecords[fam] || [], targetRecords[fam] || []);
    families[fam] = d;
    byFamily[fam] = {
      added: d.added.length,
      removed: d.removed.length,
      modified: d.modified.length,
    };
    totalAdded += d.added.length;
    totalRemoved += d.removed.length;
    totalModified += d.modified.length;
  }

  const baseCheck = checkConsistency(baseRecords).summary;
  const targetCheck = checkConsistency(targetRecords).summary;

  return {
    baseVersion,
    targetVersion,
    families,
    summary: {
      added: totalAdded,
      removed: totalRemoved,
      modified: totalModified,
      totalChanges: totalAdded + totalRemoved + totalModified,
      byFamily,
    },
    consistencyDelta: {
      baseErrors: baseCheck.errors,
      targetErrors: targetCheck.errors,
      errorDelta: targetCheck.errors - baseCheck.errors,
      baseWarnings: baseCheck.warnings,
      targetWarnings: targetCheck.warnings,
      warningDelta: targetCheck.warnings - baseCheck.warnings,
    },
  };
}
