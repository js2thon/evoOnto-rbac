import crypto from 'node:crypto';
import { hybridSimilarity } from './ontologyRag.ts';

export type ObjectRoleKind = 'entity' | 'event_fact' | 'dimension' | 'bridge' | 'summary';

export interface RawSchemaColumn {
  name: string;
  type?: string;
  data_type?: string;
  comment?: string;
  is_pk?: boolean;
  primary_key?: boolean;
  is_unique?: boolean;
  unique?: boolean;
  not_null?: boolean;
  nullable?: boolean;
  enum_values?: string[];
  sample_values?: unknown[];
}

export interface RawSchemaTable {
  schema?: string;
  name?: string;
  table?: string;
  comment?: string;
  system_source?: string;
  system?: string;
  columns: RawSchemaColumn[];
}

export interface RawSchemaForeignKey {
  schema?: string;
  target_schema?: string;
  source_table: string;
  source_column: string;
  target_table: string;
  target_column: string;
}

export interface RawJoinHint {
  schema?: string;
  source_table: string;
  source_column: string;
  target_table: string;
  target_column: string;
  confidence?: number;
}

export interface RawSchemaBundleInput {
  schema?: string;
  tables?: RawSchemaTable[];
  foreign_keys?: RawSchemaForeignKey[];
  join_hints?: RawJoinHint[];
  document_text?: string;
  terms?: Record<string, unknown>[];
  mappings?: Record<string, unknown>[];
  relations?: Record<string, unknown>[];
  constraints?: Record<string, unknown>[];
  evidence?: Record<string, unknown>[];
}

export interface DisambiguationCandidate {
  left_id: string;
  left_name: string;
  left_table: string;
  right_id: string;
  right_name: string;
  right_table: string;
  classification: 'same_object_high_conf' | 'homonym_conflict' | 'synonym_candidate';
  composite_score: number;
  name_similarity: number;
  schema_jaccard: number;
  sample_overlap: number;
  doc_equivalence: boolean;
  suggestion: string;
}

export interface ConstructedOntologyBundle {
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  evidence: Record<string, unknown>[];
  alignment_hints: {
    candidate_id: string;
    candidate_name: string;
    existing_id: string;
    existing_name: string;
    similarity: number;
    suggestion: string;
  }[];
  disambiguation_candidates: DisambiguationCandidate[];
  low_confidence_ids: string[];
  stats: {
    terms: number;
    mappings: number;
    relations: number;
    constraints: number;
    evidence: number;
    alignment_hints: number;
    disambiguation_candidates: number;
    low_confidence: number;
    object_roles: Record<string, number>;
  };
}

const PII_HINTS = [
  'phone',
  'mobile',
  'tel',
  'id_card',
  'idcard',
  'ssn',
  'email',
  'mail',
  'salary',
  'payroll',
  'wage',
  'bank',
  'card_no',
  'password',
  'secret',
  'token',
];
const METRIC_TYPES = ['int', 'numeric', 'decimal', 'real', 'double', 'float', 'money'];
const METRIC_NAMES = [
  'amount',
  'amt',
  'price',
  'cost',
  'fee',
  'gmv',
  'revenue',
  'salary',
  'pay',
  'margin',
  'rate',
  'ratio',
  'count',
  'cnt',
  'qty',
  'quantity',
  'total',
  'balance',
];
const TIME_TYPES = ['date', 'time', 'timestamp'];
const TIME_NAMES = ['_at', '_time', '_date', '_dt', 'created', 'updated', 'paid', 'event_time', 'biz_date', 'ds'];
const STATUS_NAMES = ['status', 'state', 'stage', 'phase', 'step', 'lifecycle'];
const BUSINESS_KEY_HINTS = ['_no', '_code', '_num', '_number', '_sku', '_key', 'email', 'mobile', 'phone', 'uuid', 'biz_id', 'external_id'];
const SURROGATE_KEY_NAMES = new Set(['id', 'row_id', 'pk', 'pk_id', 'auto_id', 'seq_id']);

const DW_PREFIX_RE = /^(?:ods|dwd|dws|dim|ads|stg|tmp|temp|mid|tbl|t|biz|crm|erp|wms|oms|pay)_+/i;
const SHARD_SUFFIX_RE =
  /(?:_(?:20\d{2}(?:\d{2})?(?:\d{2})?|df|di|hi|hh|snap|snapshot|ext|extra|extend|attr|v\d+|bak|backup|archive|arch|copy|new|old|tmp))+$/i;
const SUB_ENTITY_SUFFIX_RE = /_(?:item|items|detail|details|line|lines|entry|entries|sub|child|node|step|steps)$/i;
const BRIDGE_NAME_RE = /(?:^(?:rel|link|map|xref|assoc)_|_(?:rel|link|map|mapping|xref|assoc|binding|relations?)$)/i;
const SUMMARY_NAME_RE = /(?:^(?:dws|ads|rpt|agg|summary|stat|stats|mart)_|_(?:agg|summary|stat|stats|daily|weekly|monthly|yearly|report|rpt|wide|cube)$)/i;
const DIM_NAME_RE = /(?:^(?:dim|dict|enum|lu|lookup|ref)_|_(?:dim|dict|type|types|category|categories|lookup|enum|config|cfg|def|meta)$)/i;
const FACT_NAME_RE = /(?:^(?:dwd|fct|fact|evt|event|log)_|_(?:fact|log|logs|event|events|txn|txns|record|records|history|hist|trace|flow|ledger)$)/i;

function slug(value: string): string {
  return String(value || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'item';
}

function singular(word: string): string {
  const w = word.toLowerCase().replace(/^_+|_+$/g, '');
  if (w.length > 4 && w.endsWith('ies')) return `${w.slice(0, -3)}y`;
  if (w.length > 3 && /(?:ses|xes|zes|ches|shes)$/.test(w)) return w.slice(0, -2);
  if (w.length > 3 && w.endsWith('s') && !w.endsWith('ss')) return w.slice(0, -1);
  return w;
}

function normalizeTableCore(tableName: string): string {
  let raw = String(tableName || '').trim().toLowerCase();
  if (raw.includes('.')) raw = raw.split('.').pop() || raw;
  let core = raw;
  for (let i = 0; i < 3; i++) {
    const next = core.replace(DW_PREFIX_RE, '');
    if (next === core) break;
    core = next;
  }
  core = core.replace(SHARD_SUFFIX_RE, '').replace(/^_+|_+$/g, '');
  return slug(core || raw);
}

function isSubEntityName(tableName: string, parentCore: string): boolean {
  const core = normalizeTableCore(tableName);
  if (!parentCore || core === parentCore) return false;
  const m = core.match(SUB_ENTITY_SUFFIX_RE);
  if (!m || m.index === undefined) return false;
  const prefix = singular(core.slice(0, m.index).replace(/_+$/g, ''));
  return prefix === singular(parentCore);
}

function isPiiCol(name: string): boolean {
  const low = name.toLowerCase();
  return PII_HINTS.some((h) => low.includes(h));
}

function isMetricCol(name: string, type: string): boolean {
  const low = name.toLowerCase();
  return (
    low !== 'id' &&
    !low.endsWith('_id') &&
    METRIC_TYPES.some((t) => type.toLowerCase().includes(t)) &&
    METRIC_NAMES.some((n) => low.includes(n))
  );
}

function isTimeCol(name: string, type: string): boolean {
  const low = name.toLowerCase();
  const tl = type.toLowerCase();
  return TIME_TYPES.some((t) => tl.includes(t)) || TIME_NAMES.some((n) => low.endsWith(n) || low.includes(n));
}

function isStatusCol(name: string): boolean {
  const low = name.toLowerCase();
  return STATUS_NAMES.some((h) => low === h || low.endsWith(`_${h}`) || low.includes(h));
}

function isBusinessKeyCol(name: string, isUnique: boolean): boolean {
  const low = name.toLowerCase();
  if (SURROGATE_KEY_NAMES.has(low)) return false;
  if (BUSINESS_KEY_HINTS.some((h) => low.endsWith(h) || low === h)) return true;
  return isUnique && !low.endsWith('_id');
}

function similarity(a: string, b: string): number {
  return hybridSimilarity(a, b);
}

function cleanColKey(cname: string): string {
  return String(cname || '').trim().toLowerCase().replace(/^(?:f_|dim_|col_|c_)/, '');
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter += 1;
  return inter / (a.size + b.size - inter);
}

function sampleOverlapRatio(srcVals: unknown[], dstVals: unknown[]): number {
  const ss = new Set(srcVals.filter((v) => v != null && String(v).trim() !== '').map((v) => String(v).trim().toLowerCase()));
  const ds = new Set(dstVals.filter((v) => v != null && String(v).trim() !== '').map((v) => String(v).trim().toLowerCase()));
  if (ss.size === 0 || ds.size === 0) return 0;
  let inter = 0;
  for (const x of ss) if (ds.has(x)) inter += 1;
  return inter / ss.size;
}

export interface DocumentConcepts {
  aliases: Record<string, string[]>;
  lifecycle_flows: { subject: string; states: string[] }[];
  identity_hints: string[];
  raw_pairs: [string, string][];
}

export function extractDocumentConcepts(documentText: string): DocumentConcepts {
  const text = String(documentText || '').trim();
  if (!text) return { aliases: {}, lifecycle_flows: [], identity_hints: [], raw_pairs: [] };

  const aliases = new Map<string, Set<string>>();
  const rawPairs: [string, string][] = [];
  const lifecycleFlows: { subject: string; states: string[] }[] = [];
  const identityHints = new Set<string>();

  const addAlias = (a: string, b: string) => {
    const ka = a.toLowerCase();
    const kb = b.toLowerCase();
    if (!aliases.has(ka)) aliases.set(ka, new Set());
    if (!aliases.has(kb)) aliases.set(kb, new Set());
    aliases.get(ka)!.add(b);
    aliases.get(kb)!.add(a);
    rawPairs.push([a, b]);
  };

  const parenRe = /([\u4e00-\u9fffA-Za-z_]{2,20})\s*[（(]\s*(?:又称|别名|简称|即|亦称|alias[:：]?)\s*([^）)]{2,60})[）)]/gi;
  let m: RegExpExecArray | null;
  while ((m = parenRe.exec(text)) !== null) {
    const base = m[1].trim();
    const alts = m[2].split(/[/、,，;；|\s]+/).map((x) => x.trim()).filter((x) => x.length >= 2);
    for (const alt of alts) addAlias(base, alt);
  }

  const eqRe = /([\u4e00-\u9fffA-Za-z_]{2,18})\s*(?:等同于|等价于|相当于|即|别名[:：]?|=)\s*([\u4e00-\u9fffA-Za-z_]{2,18})/g;
  while ((m = eqRe.exec(text)) !== null) {
    const a = m[1].trim();
    const b = m[2].trim();
    if (a.toLowerCase() !== b.toLowerCase()) addAlias(a, b);
  }

  const flowRe = /([\u4e00-\u9fffA-Za-z_]{2,16}?)(?:状态|生命周期|流转|阶段)?\s*[:：]\s*([\u4e00-\u9fffA-Za-z0-9_]{2,12}(?:\s*(?:->|→|=>|＞|>)\s*[\u4e00-\u9fffA-Za-z0-9_]{2,12}){1,8})/g;
  while ((m = flowRe.exec(text)) !== null) {
    const subject = m[1].trim();
    const states = m[2].split(/\s*(?:->|→|=>|＞|>)\s*/).map((s) => s.trim()).filter(Boolean);
    if (states.length >= 2) lifecycleFlows.push({ subject, states });
  }

  const idRe = /(?:唯一标识|业务主键|主标识|业务编码)\s*(?:为|是|:|：)\s*([A-Za-z][A-Za-z0-9_]{1,40})/g;
  while ((m = idRe.exec(text)) !== null) {
    identityHints.add(m[1].trim().toLowerCase());
  }

  const aliasObj: Record<string, string[]> = {};
  for (const [k, v] of aliases.entries()) aliasObj[k] = Array.from(v).sort();
  return {
    aliases: aliasObj,
    lifecycle_flows: lifecycleFlows.slice(0, 20),
    identity_hints: Array.from(identityHints).sort(),
    raw_pairs: rawPairs.slice(0, 40),
  };
}

export function classifyTableRole(
  tableName: string,
  columns: RawSchemaColumn[],
  opts: { fkCount?: number; pkCols?: string[]; fkCols?: Set<string> } = {}
): { object_kind: ObjectRoleKind; confidence: number; reasons: string[] } {
  const short = String(tableName || '').trim().toLowerCase().split('.').pop() || '';
  const fkCount = opts.fkCount ?? 0;
  const pkCols = opts.pkCols || columns.filter((c) => c.is_pk || c.primary_key).map((c) => String(c.name));
  const pkSet = new Set(pkCols.map((x) => x.toLowerCase()));
  const fkSet = new Set(Array.from(opts.fkCols || []).map((x) => x.toLowerCase()));

  const metricCols = columns.filter((c) => isMetricCol(String(c.name || ''), String(c.type || c.data_type || 'text')));
  const timeCols = columns.filter((c) => isTimeCol(String(c.name || ''), String(c.type || c.data_type || 'text')));
  const nonKeyCols = columns.filter((c) => {
    const cl = String(c.name || '').toLowerCase();
    return !fkSet.has(cl) && !pkSet.has(cl) && !['created_at', 'updated_at', 'create_time', 'update_time'].includes(cl);
  });
  const reasons: string[] = [];

  if (fkCount >= 2 && (nonKeyCols.length <= 2 || BRIDGE_NAME_RE.test(short))) {
    if (BRIDGE_NAME_RE.test(short)) reasons.push('表名符合关联表命名模式');
    reasons.push(`包含 ${fkCount} 个外键且非键属性仅 ${nonKeyCols.length} 个`);
    return { object_kind: 'bridge', confidence: BRIDGE_NAME_RE.test(short) ? 0.9 : 0.82, reasons };
  }
  if (SUMMARY_NAME_RE.test(short) || (metricCols.length >= 3 && pkCols.length === 0 && timeCols.length > 0)) {
    if (SUMMARY_NAME_RE.test(short)) reasons.push('表名符合汇总/报表宽表命名模式');
    if (metricCols.length >= 3) reasons.push(`包含 ${metricCols.length} 个数值指标列`);
    return { object_kind: 'summary', confidence: SUMMARY_NAME_RE.test(short) ? 0.88 : 0.72, reasons };
  }
  if (
    DIM_NAME_RE.test(short) ||
    (fkCount === 0 && metricCols.length === 0 && columns.length <= 10 && columns.some((c) => Array.isArray(c.enum_values) && c.enum_values.length > 0))
  ) {
    reasons.push(DIM_NAME_RE.test(short) ? '表名符合维度/字典表命名模式' : '无指标列且包含枚举属性，符合维度表特征');
    return { object_kind: 'dimension', confidence: DIM_NAME_RE.test(short) ? 0.88 : 0.7, reasons };
  }
  if (FACT_NAME_RE.test(short) || (metricCols.length >= 1 && timeCols.length >= 1 && fkCount >= 1)) {
    if (FACT_NAME_RE.test(short)) reasons.push('表名符合事实/流水/日志表命名模式');
    if (metricCols.length >= 1 && timeCols.length >= 1) {
      reasons.push(`同时具备时间列(${timeCols[0].name})、指标列(${metricCols[0].name})和外键引用`);
    }
    return { object_kind: 'event_fact', confidence: FACT_NAME_RE.test(short) ? 0.86 : 0.74, reasons };
  }

  reasons.push('默认识别为核心业务实体对象');
  return { object_kind: 'entity', confidence: 0.72, reasons };
}

function extractObjectSemantics(
  tableName: string,
  tableComment: string,
  columns: RawSchemaColumn[],
  opts: {
    objectKind: ObjectRoleKind;
    docConcepts?: DocumentConcepts;
    systemSource?: string;
    physicalTables?: string[];
    aggregateRoot?: string;
  }
) {
  const pkCols: string[] = [];
  const surrogateKeys: string[] = [];
  const businessKeys: string[] = [];
  const docIdHints = new Set(opts.docConcepts?.identity_hints || []);

  for (const c of columns) {
    const cname = String(c.name || '').trim();
    const cl = cname.toLowerCase();
    const isPk = Boolean(c.is_pk || c.primary_key);
    const isUnique = Boolean(c.is_unique || c.unique);
    if (isPk) {
      pkCols.push(cname);
      if (SURROGATE_KEY_NAMES.has(cl) || (cl.endsWith('_id') && pkCols.length === 1 && !cl.includes('_no') && !cl.includes('_code') && !cl.includes('_sku'))) {
        surrogateKeys.push(cname);
      } else {
        businessKeys.push(cname);
      }
    } else if (isBusinessKeyCol(cname, isUnique) || docIdHints.has(cl)) {
      businessKeys.push(cname);
    }
  }

  let businessLifecycle: { status_column: string | null; states: string[]; source: string } | null = null;
  for (const c of columns) {
    const cname = String(c.name || '').trim();
    if (!isStatusCol(cname)) continue;
    const enumVals = (c.enum_values || []).map((v) => String(v).trim()).filter(Boolean);
    const sampleVals = (c.sample_values || []).filter((v) => v != null && String(v).trim() !== '').map((v) => String(v).trim());
    if (enumVals.length > 0) {
      businessLifecycle = { status_column: cname, states: enumVals.slice(0, 16), source: 'schema_enum' };
      break;
    }
    if (sampleVals.length > 0 && !isPiiCol(cname)) {
      const uniq = Array.from(new Set(sampleVals));
      if (uniq.length >= 1 && uniq.length <= 12) {
        businessLifecycle = { status_column: cname, states: uniq, source: 'sample_values' };
        break;
      }
    }
    if (!businessLifecycle) {
      businessLifecycle = { status_column: cname, states: [], source: 'column_name' };
    }
  }

  if (opts.docConcepts && opts.docConcepts.lifecycle_flows.length > 0) {
    const probes = [tableName.toLowerCase(), normalizeTableCore(tableName)];
    if (tableComment) probes.push(tableComment.toLowerCase());
    for (const flow of opts.docConcepts.lifecycle_flows) {
      const subj = flow.subject.toLowerCase();
      if (probes.some((p) => p && (similarity(subj, p) >= 0.55 || p.includes(subj) || subj.includes(p)))) {
        if (!businessLifecycle) {
          businessLifecycle = { status_column: null, states: flow.states, source: 'document_flow' };
        } else {
          businessLifecycle = {
            status_column: businessLifecycle.status_column,
            states: Array.from(new Set([...businessLifecycle.states, ...flow.states])).slice(0, 20),
            source: `${businessLifecycle.source}+document_flow`,
          };
        }
        break;
      }
    }
  }

  const boundary: Record<string, unknown> = {
    role: opts.aggregateRoot ? 'sub_entity' : opts.objectKind === 'entity' ? 'aggregate_root' : opts.objectKind,
    physical_tables: opts.physicalTables || [tableName],
  };
  if (opts.systemSource) boundary.system_source = opts.systemSource;
  if (opts.aggregateRoot) boundary.aggregate_root = opts.aggregateRoot;

  return {
    identity: {
      primary_keys: pkCols,
      business_keys: Array.from(new Set(businessKeys)),
      surrogate_keys: Array.from(new Set(surrogateKeys)),
    },
    business_lifecycle: businessLifecycle,
    boundary,
  };
}

interface InternalFk {
  schema: string;
  target_schema: string;
  source_table: string;
  source_column: string;
  target_table: string;
  target_column: string;
  source_kind: string;
  sample_overlap?: number | null;
  confidence: number;
}

function inferLogicalFks(
  tables: { schema: string; name: string; columns: RawSchemaColumn[] }[],
  existingFks: InternalFk[],
  joinHints: RawJoinHint[]
): InternalFk[] {
  const existingPairs = new Set(existingFks.map((f) => `${f.source_table.toLowerCase()}.${f.source_column.toLowerCase()}`));
  const tableMap = new Map<string, { schema: string; name: string; columns: RawSchemaColumn[] }>();
  const coreToTables = new Map<string, { schema: string; name: string; columns: RawSchemaColumn[] }[]>();

  for (const t of tables) {
    tableMap.set(t.name.toLowerCase(), t);
    tableMap.set(`${t.schema}.${t.name}`.toLowerCase(), t);
    const core = singular(normalizeTableCore(t.name));
    coreToTables.set(core, [...(coreToTables.get(core) || []), t]);
  }

  const findKeyCol = (t: { name: string; columns: RawSchemaColumn[] }, preferred = ''): RawSchemaColumn | null => {
    if (preferred) {
      const hit = t.columns.find((c) => c.name.toLowerCase() === preferred.toLowerCase());
      if (hit) return hit;
    }
    const pks = t.columns.filter((c) => c.is_pk || c.primary_key);
    if (pks.length === 1) return pks[0];
    const idCol = t.columns.find((c) => c.name.toLowerCase() === 'id');
    return idCol || pks[0] || null;
  };

  const inferred: InternalFk[] = [];
  const seen = new Set<string>();

  for (const jh of joinHints) {
    if (!jh.source_table || !jh.source_column || !jh.target_table || !jh.target_column) continue;
    const st = jh.source_table.split('.').pop() || jh.source_table;
    const dt = jh.target_table.split('.').pop() || jh.target_table;
    if (existingPairs.has(`${st.toLowerCase()}.${jh.source_column.toLowerCase()}`)) continue;
    const key = `${st.toLowerCase()}.${jh.source_column.toLowerCase()}->${dt.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const srcObj = tableMap.get(jh.source_table.toLowerCase()) || tableMap.get(st.toLowerCase());
    const dstObj = tableMap.get(jh.target_table.toLowerCase()) || tableMap.get(dt.toLowerCase());
    inferred.push({
      schema: srcObj?.schema || jh.schema || 'public',
      target_schema: dstObj?.schema || srcObj?.schema || jh.schema || 'public',
      source_table: st,
      source_column: jh.source_column,
      target_table: dt,
      target_column: jh.target_column,
      source_kind: 'inferred_join_hint',
      confidence: Math.min(0.92, Number(jh.confidence ?? 0.85)),
    });
  }

  for (const t of tables) {
    const srcCore = singular(normalizeTableCore(t.name));
    for (const col of t.columns) {
      const cname = String(col.name || '').trim();
      const cl = cname.toLowerCase();
      if (!cname || col.is_pk || col.primary_key) continue;
      if (existingPairs.has(`${t.name.toLowerCase()}.${cl}`)) continue;
      const m = cl.match(/^([a-z0-9_]+?)_(id|no|code|key)$/);
      if (!m) continue;
      const prefix = m[1];
      const suffix = m[2];
      const prefSing = singular(prefix);
      if (prefSing === srcCore) continue;

      let cands = coreToTables.get(prefSing) || [];
      if (cands.length === 0) {
        for (const [coreK, list] of coreToTables.entries()) {
          if (coreK !== srcCore && similarity(prefSing, coreK) >= 0.82) {
            cands = list;
            break;
          }
        }
      }
      if (cands.length === 0) continue;
      const sameSchema = cands.filter((c) => c.schema === t.schema);
      const tgt = (sameSchema.length > 0 ? sameSchema : cands)[0];
      if (tgt.name.toLowerCase() === t.name.toLowerCase()) continue;
      const dstCol = findKeyCol(tgt, cname) || findKeyCol(tgt, `${prefSing}_${suffix}`);
      if (!dstCol) continue;

      const key = `${t.name.toLowerCase()}.${cl}->${tgt.name.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const srcSamples = col.sample_values || [];
      const dstSamples = dstCol.sample_values || [];
      const overlap =
        srcSamples.length > 0 && dstSamples.length > 0 && !isPiiCol(cname)
          ? sampleOverlapRatio(srcSamples, dstSamples)
          : null;
      let conf = 0.72;
      if (tgt.schema === t.schema) conf += 0.05;
      if (overlap !== null) {
        if (overlap >= 0.6) conf = Math.min(0.9, conf + 0.14);
        else conf = Math.max(0.52, conf - 0.15);
      }
      inferred.push({
        schema: t.schema,
        target_schema: tgt.schema,
        source_table: t.name,
        source_column: cname,
        target_table: tgt.name,
        target_column: dstCol.name,
        source_kind: overlap !== null && overlap >= 0.6 ? 'inferred_fk_sample' : 'inferred_fk_name',
        sample_overlap: overlap !== null ? Number(overlap.toFixed(2)) : null,
        confidence: Number(conf.toFixed(2)),
      });
    }
  }
  return inferred;
}

function buildProfileSummary(values: unknown[], isPii: boolean) {
  const total = values.length;
  const nonNull = values.filter((v) => v !== null && v !== undefined && String(v).trim() !== '').map((v) => String(v));
  const distinct = new Set(nonNull.map((v) => v.toLowerCase()));
  const lengths = nonNull.map((v) => v.length);
  const summary: Record<string, unknown> = {
    sample_count: total,
    distinct_count: distinct.size,
    null_rate: total > 0 ? Number(((total - nonNull.length) / total).toFixed(2)) : 0,
    min_length: lengths.length > 0 ? Math.min(...lengths) : 0,
    max_length: lengths.length > 0 ? Math.max(...lengths) : 0,
    has_pii_pattern: isPii,
  };
  if (!isPii && distinct.size > 0) {
    summary.value_fingerprints = Array.from(distinct)
      .slice(0, 8)
      .map((v) => crypto.createHash('sha256').update(v, 'utf8').digest('hex').slice(0, 10));
  }
  return summary;
}

export function buildOntologyFromSchema(
  schemaBundle: RawSchemaBundleInput,
  options: {
    existingTerms?: Record<string, unknown>[];
    sourceName?: string;
    minConfidence?: number;
    enableObjectClustering?: boolean;
    inferLogicalFks?: boolean;
    persistRawSamples?: boolean;
    documentText?: string;
    joinHints?: RawJoinHint[];
  } = {}
): ConstructedOntologyBundle {
  const nowIso = new Date().toISOString();
  const sourceName = options.sourceName || 'schema_introspection';
  const minConf = Math.max(0, Math.min(Number(options.minConfidence ?? 0.5), 1));
  const enableClustering = options.enableObjectClustering !== false;
  const doInferFks = options.inferLogicalFks !== false;
  const persistRawSamples = options.persistRawSamples === true;
  const docText = String(options.documentText ?? schemaBundle.document_text ?? '');
  const docConcepts = extractDocumentConcepts(docText);
  const joinHints = options.joinHints ?? schemaBundle.join_hints ?? [];

  const terms: Record<string, unknown>[] = [];
  const mappings: Record<string, unknown>[] = [];
  const relations: Record<string, unknown>[] = [];
  const constraints: Record<string, unknown>[] = [];
  const evidence: Record<string, unknown>[] = [];
  const disambiguationCandidates: DisambiguationCandidate[] = [];

  if (Array.isArray(schemaBundle.tables) && schemaBundle.tables.length > 0) {
    const rawTables = schemaBundle.tables
      .map((t) => {
        const name = String(t.name || t.table || '').trim();
        if (!name) return null;
        return {
          schema: String(t.schema || schemaBundle.schema || 'public').trim(),
          name,
          comment: String(t.comment || '').trim(),
          system_source: String(t.system_source || t.system || sourceName).trim(),
          columns: Array.isArray(t.columns) ? t.columns : [],
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    const physicalFks: InternalFk[] = (schemaBundle.foreign_keys || [])
      .filter((fk) => fk.source_table && fk.source_column && fk.target_table && fk.target_column)
      .map((fk) => {
        const srcSchema = String(fk.schema || schemaBundle.schema || 'public').trim();
        return {
          schema: srcSchema,
          target_schema: String(fk.target_schema || srcSchema).trim(),
          source_table: String(fk.source_table).split('.').pop() || fk.source_table,
          source_column: String(fk.source_column).trim(),
          target_table: String(fk.target_table).split('.').pop() || fk.target_table,
          target_column: String(fk.target_column).trim(),
          source_kind: 'schema_fk',
          confidence: 0.95,
        };
      });

    const inferredFks = doInferFks ? inferLogicalFks(rawTables, physicalFks, joinHints) : [];
    const allFks = [...physicalFks, ...inferredFks];

    const fksBySrcTbl = new Map<string, InternalFk[]>();
    for (const fk of allFks) {
      const k = `${fk.schema}.${fk.source_table}`.toLowerCase();
      fksBySrcTbl.set(k, [...(fksBySrcTbl.get(k) || []), fk]);
    }

    interface TableMeta {
      tblObj: (typeof rawTables)[number];
      schema: string;
      name: string;
      fullTbl: string;
      systemSource: string;
      core: string;
      coreSingular: string;
      cols: RawSchemaColumn[];
      pkCols: string[];
      uniqueCols: Set<string>;
      fks: InternalFk[];
      roleInfo: { object_kind: ObjectRoleKind; confidence: number; reasons: string[] };
      objectKind: ObjectRoleKind;
      colNamesClean: Set<string>;
    }

    const tableMeta = new Map<string, TableMeta>();
    for (const t of rawTables) {
      const fullKey = `${t.schema}.${t.name}`.toLowerCase();
      const pkCols = t.columns.filter((c) => c.is_pk || c.primary_key).map((c) => String(c.name));
      const uniqueCols = new Set(
        t.columns
          .filter((c) => c.is_unique || c.unique || c.is_pk || c.primary_key)
          .map((c) => String(c.name).toLowerCase())
      );
      const tblFks = fksBySrcTbl.get(fullKey) || [];
      const fkCols = new Set(tblFks.map((f) => f.source_column.toLowerCase()));
      const roleInfo = classifyTableRole(t.name, t.columns, { fkCount: tblFks.length, pkCols, fkCols });
      const core = normalizeTableCore(t.name);
      tableMeta.set(fullKey, {
        tblObj: t,
        schema: t.schema,
        name: t.name,
        fullTbl: `${t.schema}.${t.name}`,
        systemSource: t.system_source,
        core,
        coreSingular: singular(core),
        cols: t.columns,
        pkCols,
        uniqueCols,
        fks: tblFks,
        roleInfo,
        objectKind: roleInfo.object_kind,
        colNamesClean: new Set(t.columns.map((c) => cleanColKey(c.name)).filter(Boolean)),
      });
    }

    // Cluster compatible tables under the same (schema, systemSource, coreSingular)
    const clusterKeyToObjId = new Map<string, string>();
    const fullKeyToObjId = new Map<string, string>();
    const objMembers = new Map<string, TableMeta[]>();
    const allMetas = Array.from(tableMeta.values());

    for (const [fullKey, meta] of tableMeta.entries()) {
      const canCluster = enableClustering && meta.objectKind !== 'bridge';
      const ckey = canCluster
        ? `${meta.schema.toLowerCase()}|${meta.systemSource.toLowerCase()}|${meta.coreSingular}`
        : fullKey;
      if (!clusterKeyToObjId.has(ckey)) {
        const peerCount = canCluster
          ? allMetas.filter(
              (m) =>
                m.schema.toLowerCase() === meta.schema.toLowerCase() &&
                m.systemSource.toLowerCase() === meta.systemSource.toLowerCase() &&
                m.coreSingular === meta.coreSingular &&
                m.objectKind !== 'bridge'
            ).length
          : 1;
        let objId = peerCount > 1
          ? `obj_${slug(meta.schema)}_${slug(meta.coreSingular)}`
          : `obj_${slug(meta.schema)}_${slug(meta.name)}`;
        if (objMembers.has(objId)) {
          objId = `obj_${slug(meta.schema)}_${slug(meta.name)}`;
        }
        clusterKeyToObjId.set(ckey, objId);
        objMembers.set(objId, []);
      }
      const oid = clusterKeyToObjId.get(ckey)!;
      fullKeyToObjId.set(fullKey, oid);
      objMembers.get(oid)!.push(meta);
    }

    const resolveObjId = (schemaHint: string, tblName: string): string => {
      const lowFull = `${schemaHint}.${tblName}`.toLowerCase();
      if (fullKeyToObjId.has(lowFull)) return fullKeyToObjId.get(lowFull)!;
      const shortLow = (tblName.split('.').pop() || tblName).toLowerCase();
      const hits: string[] = [];
      for (const [fk, oid] of fullKeyToObjId.entries()) {
        if ((fk.split('.').pop() || '') === shortLow) hits.push(oid);
      }
      if (hits.length === 1) return hits[0];
      return `obj_${slug(schemaHint)}_${slug(tblName)}`;
    };

    const aggregateRootByObj = new Map<string, string>();
    for (const fk of allFks) {
      const srcOid = resolveObjId(fk.schema, fk.source_table);
      const dstOid = resolveObjId(fk.target_schema || fk.schema, fk.target_table);
      const dstList = objMembers.get(dstOid);
      if (srcOid === dstOid || !dstList || dstList.length === 0) continue;
      if (isSubEntityName(fk.source_table, dstList[0].coreSingular)) {
        aggregateRootByObj.set(srcOid, dstOid);
      }
    }

    let docEvId = '';
    if (docText.trim() || docConcepts.raw_pairs.length > 0 || docConcepts.lifecycle_flows.length > 0) {
      docEvId = `ev_doc_${slug(sourceName)}`;
      evidence.push({
        id: docEvId,
        source: `${sourceName}:document`,
        query: 'DOC_CONCEPT_EXTRACTION',
        result: `aliases=${docConcepts.raw_pairs.length}, lifecycles=${docConcepts.lifecycle_flows.length}`,
        validation_method: 'document_rule_extraction',
        timestamp: nowIso,
      });
    }

    const objTermById = new Map<string, Record<string, unknown>>();
    const emittedRelIds = new Set<string>();

    for (const [objId, members] of objMembers.entries()) {
      const primary = [...members].sort((a, b) => {
        const rank = (k: ObjectRoleKind) => (k === 'entity' ? 0 : k === 'event_fact' ? 1 : 2);
        return rank(a.objectKind) - rank(b.objectKind) || a.name.length - b.name.length;
      })[0];
      const allCols = members.flatMap((m) => m.cols);
      const allFullTbls = members.map((m) => m.fullTbl);
      const evIds = members.map((m) => `ev_ctor_${slug(m.schema)}_${slug(m.name)}`);
      if (docEvId) evIds.push(docEvId);

      const objName = primary.tblObj.comment || (members.length > 1 ? primary.core : primary.name);
      const aliasSet = new Set<string>();
      for (const m of members) {
        aliasSet.add(m.name);
        aliasSet.add(m.fullTbl);
      }
      for (const probe of [objName.toLowerCase(), primary.name.toLowerCase(), primary.coreSingular]) {
        for (const da of docConcepts.aliases[probe] || []) aliasSet.add(da);
      }
      aliasSet.delete(objName);

      const roleReasons = [...primary.roleInfo.reasons];
      if (members.length > 1) {
        roleReasons.push(`由 ${members.length} 张同源表聚类为统一业务对象: ${allFullTbls.join(', ')}`);
      }
      const semantics = extractObjectSemantics(primary.name, primary.tblObj.comment, allCols, {
        objectKind: primary.objectKind,
        docConcepts,
        systemSource: primary.systemSource,
        physicalTables: allFullTbls,
        aggregateRoot: aggregateRootByObj.get(objId),
      });

      let objConf = primary.tblObj.comment ? 0.9 : primary.roleInfo.confidence;
      if (
        docEvId &&
        [objName.toLowerCase(), primary.coreSingular].some((p) => Boolean(docConcepts.aliases[p]))
      ) {
        objConf = Math.min(0.96, objConf + 0.08);
      }

      const objTerm: Record<string, unknown> = {
        id: objId,
        name: objName,
        type: 'entity',
        object_kind: primary.objectKind,
        object_kind_reasons: roleReasons,
        definition: primary.tblObj.comment || `业务对象 ${objName}（物理表: ${allFullTbls.join(', ')}）`,
        scope: primary.schema,
        aliases: Array.from(aliasSet),
        source_tables: allFullTbls,
        canonical_table: primary.fullTbl,
        identity: semantics.identity,
        boundary: semantics.boundary,
        evidence_refs: evIds,
        confidence: Number(objConf.toFixed(2)),
        source: members.length > 1 ? 'schema+cluster' : 'schema+rule',
        lifecycle: { state: 'candidate' },
      };
      if (semantics.business_lifecycle) objTerm.business_lifecycle = semantics.business_lifecycle;
      terms.push(objTerm);
      objTermById.set(objId, objTerm);

      for (const m of members) {
        const evId = `ev_ctor_${slug(m.schema)}_${slug(m.name)}`;
        evidence.push({
          id: evId,
          source: sourceName,
          query: `SCHEMA_SCAN ${m.fullTbl}`,
          result: `${m.cols.length} columns scanned · role=${m.objectKind}`,
          validation_method: 'construction_engine_rule',
          timestamp: nowIso,
        });
        const fkColSet = new Set(m.fks.map((f) => f.source_column.toLowerCase()));
        for (const col of m.cols) {
          const cname = String(col.name || '').trim();
          if (!cname) continue;
          const ctype = String(col.type || col.data_type || 'text').trim();
          const comment = String(col.comment || '').trim();
          const isPk = Boolean(col.is_pk || col.primary_key);
          const isNotNull = Boolean(col.not_null || col.nullable === false);
          const isFkCol = fkColSet.has(cname.toLowerCase());
          const pii = isPiiCol(cname);
          const metric = isMetricCol(cname, ctype);
          const conf = comment ? 0.92 : isPk || metric || pii || isFkCol ? 0.8 : 0.62;
          if (conf < minConf) continue;

          const tid = `term_${slug(m.schema)}_${slug(m.name)}_${slug(cname)}`;
          const mid = `map_${slug(m.schema)}_${slug(m.name)}_${slug(cname)}`;
          const termRec: Record<string, unknown> = {
            id: tid,
            name: comment || `${m.name}.${cname}`,
            type: metric ? 'metric' : isPk ? 'entity_key' : 'attribute',
            definition: comment || `${m.fullTbl}.${cname} (${ctype})`,
            scope: pii ? `${m.schema}_pii` : m.schema,
            aliases: [cname, `${m.name}.${cname}`],
            evidence_refs: [evId],
            confidence: conf,
            source: 'schema+rule',
            lifecycle: { state: 'candidate' },
          };
          if (isFkCol) termRec.role = 'foreign_key';
          terms.push(termRec);

          const mapping: Record<string, unknown> = {
            id: mid,
            term_id: tid,
            database_source: m.systemSource,
            table: m.fullTbl,
            column: cname,
            data_type: ctype,
            validation: { confidence: conf >= 0.8 ? 'high' : 'medium', evidence: [evId] },
            confidence: conf,
            lifecycle: { state: 'candidate' },
          };
          if (metric) mapping.aggregation_semantics = `SUM(${cname})`;
          if (m.pkCols.length > 0) mapping.grain = m.pkCols.join(', ');
          if (Array.isArray(col.sample_values) && col.sample_values.length > 0) {
            mapping.profile_summary = buildProfileSummary(col.sample_values, pii);
            if (!pii && persistRawSamples) {
              mapping.sample_values = col.sample_values.slice(0, 5).map(String);
            }
          }
          mappings.push(mapping);

          const relId = `rel_has_${slug(objId)}_${slug(m.name)}_${slug(cname)}`;
          if (!emittedRelIds.has(relId)) {
            emittedRelIds.add(relId);
            relations.push({
              id: relId,
              source: objId,
              relation_type: 'has_property',
              target: tid,
              description: `${objName} (${m.fullTbl}) 包含属性 ${cname}`,
              evidence_refs: [evId],
              confidence: conf,
            });
          }

          if (pii) {
            constraints.push({
              id: `cst_pii_${slug(m.schema)}_${slug(m.name)}_${slug(cname)}`,
              target: tid,
              constraint_type: 'privacy',
              trigger_keywords: [cname, m.name],
              severity: 'warn',
              scope: 'output_masking',
              description: `检测到敏感字段 ${m.fullTbl}.${cname}，建议配置脱敏或限制可见性。`,
              evidence_refs: [evId],
              confidence: 0.9,
            });
          } else if (isNotNull && !isPk) {
            constraints.push({
              id: `cst_nn_${slug(m.schema)}_${slug(m.name)}_${slug(cname)}`,
              target: tid,
              constraint_type: 'data_quality',
              severity: 'info',
              scope: m.schema,
              description: `字段 ${m.fullTbl}.${cname} 定义为 NOT NULL。`,
              evidence_refs: [evId],
              confidence: 0.85,
            });
          }
          if (Array.isArray(col.enum_values) && col.enum_values.length > 0) {
            constraints.push({
              id: `cst_enum_${slug(m.schema)}_${slug(m.name)}_${slug(cname)}`,
              target: tid,
              constraint_type: 'domain_value',
              trigger_keywords: [cname],
              severity: 'info',
              scope: m.schema,
              description: `字段 ${m.fullTbl}.${cname} 枚举取值范围: ${col.enum_values.slice(0, 10).join(', ')}`,
              evidence_refs: [evId],
              confidence: 0.85,
            });
          }
        }
      }
    }

    // Lift physical & inferred FKs to business ObjectType relations
    const bridgeLinks = new Map<string, { targetOid: string; joinKey: Record<string, string>; confidence: number }[]>();
    for (const fk of allFks) {
      const srcOid = resolveObjId(fk.schema, fk.source_table);
      const dstOid = resolveObjId(fk.target_schema || fk.schema, fk.target_table);
      if (!objTermById.has(srcOid) || !objTermById.has(dstOid) || srcOid === dstOid) continue;

      const srcMeta = tableMeta.get(`${fk.schema}.${fk.source_table}`.toLowerCase());
      let isUniqueFk = Boolean(srcMeta && srcMeta.uniqueCols.has(fk.source_column.toLowerCase()));
      if (
        srcMeta &&
        srcMeta.pkCols.length > 1 &&
        srcMeta.pkCols.some((p) => p.toLowerCase() === fk.source_column.toLowerCase())
      ) {
        isUniqueFk = false;
      }
      const cardinality = isUniqueFk ? '1:1' : 'N:1';
      const isSubEntity = aggregateRootByObj.get(srcOid) === dstOid;
      const srcName = String(objTermById.get(srcOid)!.name || srcOid);
      const dstName = String(objTermById.get(dstOid)!.name || dstOid);
      const joinKey = {
        source_table: `${fk.schema}.${fk.source_table}`,
        source_column: fk.source_column,
        target_table: `${fk.target_schema}.${fk.target_table}`,
        target_column: fk.target_column,
      };
      const cond = `${joinKey.source_table}.${fk.source_column} = ${joinKey.target_table}.${fk.target_column}`;
      const relId = `rel_obj_${slug(srcOid)}_${slug(fk.source_column)}_${slug(dstOid)}`;
      if (!emittedRelIds.has(relId)) {
        emittedRelIds.add(relId);
        const rel: Record<string, unknown> = {
          id: relId,
          source: srcOid,
          relation_type: 'belongs_to',
          target: dstOid,
          domain: 'entity',
          range: 'entity',
          cardinality,
          join_keys: [joinKey],
          connection_condition: cond,
          description: `业务对象关联：${srcName} 属于 ${dstName}（映射键: ${fk.source_table}.${fk.source_column} -> ${fk.target_table}.${fk.target_column}）`,
          confidence: fk.confidence,
          source_kind: fk.source_kind,
        };
        if (fk.sample_overlap != null) rel.sample_overlap = fk.sample_overlap;
        if (isSubEntity) {
          rel.boundary_relation = 'part_of';
          rel.inverse_of = 'contains';
        }
        relations.push(rel);
      }

      if (isSubEntity) {
        const cRelId = `rel_contains_${slug(dstOid)}_${slug(srcOid)}`;
        if (!emittedRelIds.has(cRelId)) {
          emittedRelIds.add(cRelId);
          relations.push({
            id: cRelId,
            source: dstOid,
            relation_type: 'contains',
            target: srcOid,
            domain: 'entity',
            range: 'entity',
            cardinality: '1:N',
            inverse_of: 'belongs_to',
            join_keys: [
              {
                source_table: joinKey.target_table,
                source_column: fk.target_column,
                target_table: joinKey.source_table,
                target_column: fk.source_column,
              },
            ],
            connection_condition: `${joinKey.target_table}.${fk.target_column} = ${joinKey.source_table}.${fk.source_column}`,
            description: `聚合边界：${dstName} 包含子实体 ${srcName}`,
            confidence: fk.confidence,
            source_kind: 'aggregate_boundary',
            boundary_relation: 'aggregate_root',
          });
        }
      }

      if (srcMeta && srcMeta.objectKind === 'bridge') {
        bridgeLinks.set(srcOid, [
          ...(bridgeLinks.get(srcOid) || []),
          { targetOid: dstOid, joinKey, confidence: fk.confidence },
        ]);
      }
    }

    // Lift pure 2-FK bridge tables into direct N:M relations
    for (const [bOid, links] of bridgeLinks.entries()) {
      const seenT = new Set<string>();
      const uniq = links.filter((l) => {
        if (seenT.has(l.targetOid)) return false;
        seenT.add(l.targetOid);
        return true;
      });
      if (uniq.length === 2) {
        const [a, b] = uniq;
        const bridgeTbl = String(objTermById.get(bOid)!.canonical_table || bOid);
        const relNmId = `rel_nm_${slug(a.targetOid)}_${slug(b.targetOid)}_via_${slug(bOid)}`;
        if (!emittedRelIds.has(relNmId)) {
          emittedRelIds.add(relNmId);
          relations.push({
            id: relNmId,
            source: a.targetOid,
            relation_type: 'associated_with',
            target: b.targetOid,
            domain: 'entity',
            range: 'entity',
            cardinality: 'N:M',
            via_table: bridgeTbl,
            join_keys: [a.joinKey, b.joinKey],
            connection_condition:
              `${a.joinKey.target_table}.${a.joinKey.target_column} = ${a.joinKey.source_table}.${a.joinKey.source_column} ` +
              `AND ${b.joinKey.source_table}.${b.joinKey.source_column} = ${b.joinKey.target_table}.${b.joinKey.target_column}`,
            description: `多对多关联（由关联表 ${bridgeTbl} 提升）：${objTermById.get(a.targetOid)!.name} <-> ${objTermById.get(b.targetOid)!.name}`,
            confidence: Number(Math.min(a.confidence, b.confidence).toFixed(2)),
            source_kind: 'bridge_lift',
          });
        }
      }
    }

    // Cross-system entity disambiguation
    const objIds = Array.from(objMembers.keys());
    for (let i = 0; i < objIds.length; i++) {
      for (let j = i + 1; j < objIds.length; j++) {
        const oidA = objIds[i];
        const oidB = objIds[j];
        const ma = objMembers.get(oidA)![0];
        const mb = objMembers.get(oidB)![0];
        if (ma.objectKind === 'bridge' || mb.objectKind === 'bridge') continue;
        const sameOrigin =
          ma.schema.toLowerCase() === mb.schema.toLowerCase() &&
          ma.systemSource.toLowerCase() === mb.systemSource.toLowerCase();
        const nameA = String(objTermById.get(oidA)!.name || '');
        const nameB = String(objTermById.get(oidB)!.name || '');
        const nameSim = Math.max(similarity(nameA, nameB), similarity(ma.coreSingular, mb.coreSingular));
        const schemaJac = jaccard(ma.colNamesClean, mb.colNamesClean);
        let bestSampleOv = 0;
        for (const ca of ma.cols) {
          if (!Array.isArray(ca.sample_values) || ca.sample_values.length === 0 || isPiiCol(ca.name)) continue;
          for (const cb of mb.cols) {
            if (!Array.isArray(cb.sample_values) || cb.sample_values.length === 0 || isPiiCol(cb.name)) continue;
            if (cleanColKey(ca.name) === cleanColKey(cb.name) || (ca.is_pk && cb.is_pk)) {
              bestSampleOv = Math.max(bestSampleOv, sampleOverlapRatio(ca.sample_values, cb.sample_values));
            }
          }
        }
        const docEquiv = docConcepts.raw_pairs.some(
          ([p0, p1]) =>
            (similarity(p0, nameA) >= 0.7 && similarity(p1, nameB) >= 0.7) ||
            (similarity(p1, nameA) >= 0.7 && similarity(p0, nameB) >= 0.7)
        );
        const composite = Math.min(1, 0.4 * nameSim + 0.3 * schemaJac + 0.2 * bestSampleOv + (docEquiv ? 0.2 : 0));

        let classification: DisambiguationCandidate['classification'] | null = null;
        let suggestion = '';
        if ((nameSim >= 0.8 && (schemaJac >= 0.45 || bestSampleOv >= 0.5)) || docEquiv) {
          classification = 'same_object_high_conf';
          suggestion = 'merge_object_mappings';
        } else if (nameSim >= 0.8 && !sameOrigin && schemaJac < 0.2 && bestSampleOv < 0.1) {
          classification = 'homonym_conflict';
          suggestion = 'review_homonym_conflict';
        } else if (bestSampleOv >= 0.6 && nameSim < 0.8) {
          classification = 'synonym_candidate';
          suggestion = 'merge_alias_or_link_same_as';
        }
        if (classification) {
          disambiguationCandidates.push({
            left_id: oidA,
            left_name: nameA,
            left_table: ma.fullTbl,
            right_id: oidB,
            right_name: nameB,
            right_table: mb.fullTbl,
            classification,
            composite_score: Number(composite.toFixed(2)),
            name_similarity: Number(nameSim.toFixed(2)),
            schema_jaccard: Number(schemaJac.toFixed(2)),
            sample_overlap: Number(bestSampleOv.toFixed(2)),
            doc_equivalence: docEquiv,
            suggestion,
          });
        }
      }
    }
  } else {
    const pushAll = (
      src: Record<string, unknown>[] | undefined,
      dst: Record<string, unknown>[],
      defaultConf: number
    ) => {
      for (const rec of src || []) {
        const copy = { ...rec };
        if (copy.confidence === undefined) copy.confidence = defaultConf;
        if (copy.source === undefined) copy.source = sourceName;
        if (Number(copy.confidence) >= minConf) dst.push(copy);
      }
    };
    pushAll(schemaBundle.terms, terms, 0.78);
    pushAll(schemaBundle.mappings, mappings, 0.78);
    pushAll(schemaBundle.relations, relations, 0.85);
    pushAll(schemaBundle.constraints, constraints, 0.85);
    pushAll(schemaBundle.evidence, evidence, 0.9);
  }

  const alignmentHints: ConstructedOntologyBundle['alignment_hints'] = [];
  for (const cand of terms) {
    const cname = String(cand.name || '');
    for (const ex of options.existingTerms || []) {
      if (String(ex.id || '') === String(cand.id || '')) continue;
      const sim = similarity(cname, String(ex.name || ''));
      if (sim >= 0.65) {
        alignmentHints.push({
          candidate_id: String(cand.id || ''),
          candidate_name: cname,
          existing_id: String(ex.id || ''),
          existing_name: String(ex.name || ''),
          similarity: Number(sim.toFixed(2)),
          suggestion: 'merge_alias_or_review',
        });
      }
    }
  }

  const lowConfidenceIds = terms
    .filter((t) => Number(t.confidence ?? 1) < 0.7)
    .map((t) => String(t.id || ''));

  const objectRoles: Record<string, number> = {};
  for (const t of terms) {
    if (t.type === 'entity') {
      const rk = String(t.object_kind || 'entity');
      objectRoles[rk] = (objectRoles[rk] || 0) + 1;
    }
  }

  return {
    terms,
    mappings,
    relations,
    constraints,
    evidence,
    alignment_hints: alignmentHints.slice(0, 30),
    disambiguation_candidates: disambiguationCandidates.slice(0, 30),
    low_confidence_ids: lowConfidenceIds,
    stats: {
      terms: terms.length,
      mappings: mappings.length,
      relations: relations.length,
      constraints: constraints.length,
      evidence: evidence.length,
      alignment_hints: alignmentHints.length,
      disambiguation_candidates: disambiguationCandidates.length,
      low_confidence: lowConfidenceIds.length,
      object_roles: objectRoles,
    },
  };
}
