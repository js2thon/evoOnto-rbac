export interface RawSchemaColumn {
  name: string;
  type?: string;
  data_type?: string;
  comment?: string;
  is_pk?: boolean;
  primary_key?: boolean;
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
  columns: RawSchemaColumn[];
}

export interface RawSchemaBundleInput {
  schema?: string;
  tables?: RawSchemaTable[];
  foreign_keys?: {
    schema?: string;
    source_table: string;
    source_column: string;
    target_table: string;
    target_column: string;
  }[];
  terms?: Record<string, unknown>[];
  mappings?: Record<string, unknown>[];
  relations?: Record<string, unknown>[];
  constraints?: Record<string, unknown>[];
  evidence?: Record<string, unknown>[];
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
  low_confidence_ids: string[];
  stats: {
    terms: number;
    mappings: number;
    relations: number;
    constraints: number;
    evidence: number;
    alignment_hints: number;
    low_confidence: number;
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

function slug(value: string): string {
  return String(value || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '') || 'item';
}

function similarity(a: string, b: string): number {
  const sa = new Set((a.toLowerCase().replace(/_/g, ' ').match(/[a-z0-9\u4e00-\u9fff]{2,}/g) || []));
  const sb = new Set((b.toLowerCase().replace(/_/g, ' ').match(/[a-z0-9\u4e00-\u9fff]{2,}/g) || []));
  if (sa.size === 0 || sb.size === 0) return 0;
  let inter = 0;
  for (const x of sa) {
    if (sb.has(x)) inter++;
  }
  return inter / (sa.size + sb.size - inter);
}

export function buildOntologyFromSchema(
  bundle: RawSchemaBundleInput,
  options: {
    existingTerms?: Record<string, unknown>[];
    sourceName?: string;
    minConfidence?: number;
  } = {}
): ConstructedOntologyBundle {
  const nowIso = new Date().toISOString();
  const sourceName = options.sourceName || 'schema_introspection';
  const minConf = Math.max(0, Math.min(Number(options.minConfidence ?? 0.5), 1));
  const terms: Record<string, unknown>[] = [];
  const mappings: Record<string, unknown>[] = [];
  const relations: Record<string, unknown>[] = [];
  const constraints: Record<string, unknown>[] = [];
  const evidence: Record<string, unknown>[] = [];

  if (Array.isArray(bundle.tables) && bundle.tables.length > 0) {
    for (const tblObj of bundle.tables) {
      const schema = String(tblObj.schema || bundle.schema || 'public').trim();
      const tbl = String(tblObj.name || tblObj.table || '').trim();
      if (!tbl) continue;
      const tblComment = String(tblObj.comment || '').trim();
      const fullTbl = `${schema}.${tbl}`;
      const evId = `ev_ctor_${slug(schema)}_${slug(tbl)}`;
      const cols = Array.isArray(tblObj.columns) ? tblObj.columns : [];
      const pkCols = cols
        .filter((c) => Boolean(c.is_pk || c.primary_key))
        .map((c) => String(c.name));

      evidence.push({
        id: evId,
        source: sourceName,
        query: `SCHEMA_SCAN ${fullTbl}`,
        result: `${cols.length} columns scanned`,
        validation_method: 'construction_engine_rule',
        timestamp: nowIso,
      });

      const objTid = `obj_${slug(schema)}_${slug(tbl)}`;
      terms.push({
        id: objTid,
        name: tblComment || tbl,
        type: 'entity',
        definition: tblComment || `业务实体 ${fullTbl}`,
        scope: schema,
        aliases: [tbl, fullTbl],
        evidence_refs: [evId],
        confidence: tblComment ? 0.9 : 0.72,
        source: 'schema+rule',
        lifecycle: { state: 'candidate' },
      });

      for (const col of cols) {
        const cname = String(col.name || '').trim();
        if (!cname) continue;
        const ctype = String(col.type || col.data_type || 'text').trim();
        const comment = String(col.comment || '').trim();
        const isPk = Boolean(col.is_pk || col.primary_key);
        const isNotNull = Boolean(col.not_null || col.nullable === false);
        const cLow = cname.toLowerCase();
        const pii = PII_HINTS.some((h) => cLow.includes(h));
        const metric =
          cLow !== 'id' &&
          !cLow.endsWith('_id') &&
          METRIC_TYPES.some((t) => ctype.toLowerCase().includes(t)) &&
          METRIC_NAMES.some((n) => cLow.includes(n));
        const conf = comment ? 0.92 : isPk || metric || pii ? 0.8 : 0.62;
        if (conf < minConf) continue;

        const tid = `term_${slug(schema)}_${slug(tbl)}_${slug(cname)}`;
        const mid = `map_${slug(schema)}_${slug(tbl)}_${slug(cname)}`;
        terms.push({
          id: tid,
          name: comment || `${tbl}.${cname}`,
          type: metric ? 'metric' : isPk ? 'entity_key' : 'attribute',
          definition: comment || `${fullTbl}.${cname} (${ctype})`,
          scope: pii ? `${schema}_pii` : schema,
          aliases: [cname, `${tbl}.${cname}`],
          evidence_refs: [evId],
          confidence: conf,
          source: 'schema+rule',
          lifecycle: { state: 'candidate' },
        });
        const mapping: Record<string, unknown> = {
          id: mid,
          term_id: tid,
          database_source: sourceName,
          table: fullTbl,
          column: cname,
          validation: { confidence: conf >= 0.8 ? 'high' : 'medium', evidence: [evId] },
          confidence: conf,
          lifecycle: { state: 'candidate' },
        };
        if (metric) mapping.aggregation_semantics = `SUM(${cname})`;
        if (pkCols.length > 0) mapping.grain = pkCols.join(', ');
        if (!pii && Array.isArray(col.sample_values) && col.sample_values.length > 0) {
          mapping.sample_values = col.sample_values.slice(0, 5).map(String);
        }
        mappings.push(mapping);

        relations.push({
          id: `rel_has_${slug(schema)}_${slug(tbl)}_${slug(cname)}`,
          source: objTid,
          relation_type: 'has_property',
          target: tid,
          description: `${fullTbl} 包含属性 ${cname}`,
          evidence_refs: [evId],
          confidence: conf,
        });

        if (pii) {
          constraints.push({
            id: `cst_pii_${slug(schema)}_${slug(tbl)}_${slug(cname)}`,
            target: tid,
            constraint_type: 'privacy',
            trigger_keywords: [cname, tbl],
            severity: 'warn',
            scope: 'output_masking',
            description: `检测到敏感字段 ${fullTbl}.${cname}，建议配置脱敏或限制可见性。`,
            evidence_refs: [evId],
            confidence: 0.9,
          });
        } else if (isNotNull && !isPk) {
          constraints.push({
            id: `cst_nn_${slug(schema)}_${slug(tbl)}_${slug(cname)}`,
            target: tid,
            constraint_type: 'data_quality',
            severity: 'info',
            scope: schema,
            description: `字段 ${fullTbl}.${cname} 定义为 NOT NULL。`,
            evidence_refs: [evId],
            confidence: 0.85,
          });
        }
        if (Array.isArray(col.enum_values) && col.enum_values.length > 0) {
          constraints.push({
            id: `cst_enum_${slug(schema)}_${slug(tbl)}_${slug(cname)}`,
            target: tid,
            constraint_type: 'domain_value',
            trigger_keywords: [cname],
            severity: 'info',
            scope: schema,
            description: `字段 ${fullTbl}.${cname} 枚举取值范围: ${col.enum_values.slice(0, 10).join(', ')}`,
            evidence_refs: [evId],
            confidence: 0.85,
          });
        }
      }
    }

    for (const fk of bundle.foreign_keys || []) {
      const schema = String(fk.schema || bundle.schema || 'public').trim();
      relations.push({
        id: `rel_fk_${slug(fk.source_table)}_${slug(fk.source_column)}_${slug(fk.target_table)}`,
        source: `term_${slug(schema)}_${slug(fk.source_table)}_${slug(fk.source_column)}`,
        relation_type: 'belongs_to',
        target: `term_${slug(schema)}_${slug(fk.target_table)}_${slug(fk.target_column)}`,
        connection_condition: `${schema}.${fk.source_table}.${fk.source_column} = ${schema}.${fk.target_table}.${fk.target_column}`,
        description: `外键关联 ${fk.source_table}.${fk.source_column} -> ${fk.target_table}.${fk.target_column}`,
        confidence: 0.95,
        source_kind: 'schema_fk',
      });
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
    pushAll(bundle.terms, terms, 0.78);
    pushAll(bundle.mappings, mappings, 0.78);
    pushAll(bundle.relations, relations, 0.85);
    pushAll(bundle.constraints, constraints, 0.85);
    pushAll(bundle.evidence, evidence, 0.9);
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

  return {
    terms,
    mappings,
    relations,
    constraints,
    evidence,
    alignment_hints: alignmentHints.slice(0, 30),
    low_confidence_ids: lowConfidenceIds,
    stats: {
      terms: terms.length,
      mappings: mappings.length,
      relations: relations.length,
      constraints: constraints.length,
      evidence: evidence.length,
      alignment_hints: alignmentHints.length,
      low_confidence: lowConfidenceIds.length,
    },
  };
}
