export type ExternalOntologyFormat =
  | 'evo_json'
  | 'json_ld'
  | 'turtle'
  | 'yaml'
  | 'dbt_yaml'
  | 'openapi_json'
  | 'csv_dict'
  | 'auto';

export interface ParsedOntologyBundle {
  detected_format: Exclude<ExternalOntologyFormat, 'auto'>;
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  evidence: Record<string, unknown>[];
  warnings: string[];
}

const MAX_IMPORT_BYTES = 2 * 1024 * 1024; // 2MB
const MAX_ITEMS_PER_FAMILY = 500;

function slug(raw: string): string {
  const s = raw
    .toLowerCase()
    .replace(/[^a-z0-9\u4e00-\u9fa5]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  return s || 'item';
}

function asciiSlug(raw: string): string {
  const s = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  return s || 'term';
}

function shortIri(iri: string): string {
  const clean = iri.trim().replace(/^<|>$/g, '');
  const hashIdx = clean.lastIndexOf('#');
  if (hashIdx >= 0 && hashIdx < clean.length - 1) return clean.slice(hashIdx + 1);
  const slashIdx = clean.lastIndexOf('/');
  if (slashIdx >= 0 && slashIdx < clean.length - 1) return clean.slice(slashIdx + 1);
  const colonIdx = clean.lastIndexOf(':');
  if (colonIdx >= 0 && colonIdx < clean.length - 1) return clean.slice(colonIdx + 1);
  return clean;
}

function ensureRecordList(val: unknown): Record<string, unknown>[] {
  if (!Array.isArray(val)) return [];
  return val
    .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object' && !Array.isArray(item))
    .slice(0, MAX_ITEMS_PER_FAMILY);
}

function parseEvoJson(parsed: Record<string, unknown>, warnings: string[]): ParsedOntologyBundle {
  const terms = ensureRecordList(parsed.terms).map((t, i) => ({
    ...t,
    id: String(t.id || `term_imp_${i + 1}`),
  }));
  const mappings = ensureRecordList(parsed.mappings).map((m, i) => ({
    ...m,
    id: String(m.id || `map_imp_${i + 1}`),
  }));
  const relations = ensureRecordList(parsed.relations).map((r, i) => ({
    ...r,
    id: String(r.id || `rel_imp_${i + 1}`),
  }));
  const constraints = ensureRecordList(parsed.constraints).map((c, i) => ({
    ...c,
    id: String(c.id || `cst_imp_${i + 1}`),
  }));
  const evidence = ensureRecordList(parsed.evidence).map((e, i) => ({
    ...e,
    id: String(e.id || `ev_imp_${i + 1}`),
  }));

  if (terms.length + mappings.length + relations.length + constraints.length === 0) {
    warnings.push('JSON 中未发现 terms / mappings / relations / constraints 数组。');
  }

  return {
    detected_format: 'evo_json',
    terms,
    mappings,
    relations,
    constraints,
    evidence,
    warnings,
  };
}

function extractTextValue(val: unknown): string {
  if (typeof val === 'string') return val.trim();
  if (Array.isArray(val)) {
    for (const item of val) {
      const s = extractTextValue(item);
      if (s) return s;
    }
    return '';
  }
  if (val && typeof val === 'object') {
    const obj = val as Record<string, unknown>;
    if (typeof obj['@value'] === 'string') return obj['@value'].trim();
    if (typeof obj['@id'] === 'string') return shortIri(obj['@id']);
  }
  return '';
}

function parseJsonLd(parsed: unknown, warnings: string[]): ParsedOntologyBundle {
  const nodes: Record<string, unknown>[] = Array.isArray(parsed)
    ? ensureRecordList(parsed)
    : ensureRecordList((parsed as Record<string, unknown>)['@graph'] || [parsed]);

  const nowIso = new Date().toISOString();
  const evId = `ev_jsonld_${Date.now().toString(36)}`;
  const terms: Record<string, unknown>[] = [];
  const relations: Record<string, unknown>[] = [];
  const termIds = new Set<string>();

  for (const node of nodes) {
    const rawId = String(node['@id'] || node.id || '').trim();
    if (!rawId) continue;
    const local = shortIri(rawId);
    const id = `term_ext_${asciiSlug(local)}`;
    const rawType = Array.isArray(node['@type'])
      ? String(node['@type'][0] || '')
      : String(node['@type'] || '');
    const typeShort = shortIri(rawType).toLowerCase();
    const label =
      extractTextValue(node['rdfs:label'] || node.label || node['skos:prefLabel'] || node.name) ||
      local;
    const comment = extractTextValue(
      node['rdfs:comment'] || node.comment || node['skos:definition'] || node.description
    );

    terms.push({
      id,
      name: label,
      type: typeShort.includes('property') ? 'attribute' : 'entity',
      definition: comment || `从 JSON-LD 导入的本体概念：${local}`,
      scope: 'external',
      aliases: local !== label ? [local] : [],
      evidence_refs: [evId],
      lifecycle: { state: 'active' },
    });
    termIds.add(id);

    const subClass = node['rdfs:subClassOf'] || node.subClassOf;
    if (subClass) {
      const targets = Array.isArray(subClass) ? subClass : [subClass];
      for (const tgt of targets) {
        const tgtRaw =
          typeof tgt === 'string'
            ? tgt
            : tgt && typeof tgt === 'object'
              ? String((tgt as Record<string, unknown>)['@id'] || '')
              : '';
        if (!tgtRaw) continue;
        const dstId = `term_ext_${asciiSlug(shortIri(tgtRaw))}`;
        relations.push({
          id: `rel_ext_${asciiSlug(local)}_sub_${asciiSlug(shortIri(tgtRaw))}`,
          source: id,
          relation_type: 'subclass_of',
          target: dstId,
          description: `${label} 继承自 ${shortIri(tgtRaw)}`,
          evidence_refs: [evId],
          lifecycle: { state: 'active' },
        });
      }
    }

    const domain = node['rdfs:domain'] || node.domain;
    const range = node['rdfs:range'] || node.range;
    if (domain && range) {
      const dRaw = extractTextValue(domain);
      const rRaw = extractTextValue(range);
      if (dRaw && rRaw) {
        relations.push({
          id: `rel_ext_${asciiSlug(local)}_${asciiSlug(dRaw)}_${asciiSlug(rRaw)}`,
          source: `term_ext_${asciiSlug(dRaw)}`,
          relation_type: asciiSlug(local),
          target: `term_ext_${asciiSlug(rRaw)}`,
          description: comment || `${dRaw} --${local}--> ${rRaw}`,
          evidence_refs: [evId],
          lifecycle: { state: 'active' },
        });
      }
    }
  }

  const validRelations = relations.filter(
    (r) => termIds.has(String(r.source || '')) && termIds.has(String(r.target || ''))
  );
  if (relations.length > validRelations.length) {
    warnings.push(
      `已过滤 ${relations.length - validRelations.length} 条指向外部未定义 IRI 的关系。`
    );
  }

  return {
    detected_format: 'json_ld',
    terms: terms.slice(0, MAX_ITEMS_PER_FAMILY),
    mappings: [],
    relations: validRelations.slice(0, MAX_ITEMS_PER_FAMILY),
    constraints: [],
    evidence: [
      {
        id: evId,
        source: 'external_json_ld',
        query: 'JSON-LD @graph import',
        result: `${terms.length} terms, ${validRelations.length} relations parsed`,
        validation_method: 'schema_import',
        timestamp: nowIso,
      },
    ],
    warnings,
  };
}

function unquoteTtl(val: string): string {
  const s = val.trim().replace(/@[a-zA-Z\-]+$/, '').replace(/\^\^.+$/, '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1).replace(/\\"/g, '"');
  }
  return s;
}

function parseTurtle(content: string, warnings: string[]): ParsedOntologyBundle {
  const nowIso = new Date().toISOString();
  const evId = `ev_ttl_${Date.now().toString(36)}`;
  const subjects = new Map<
    string,
    { label?: string; comment?: string; type?: string; subClassOf: string[]; domain?: string; range?: string }
  >();

  // Strip prefix lines and comment lines, split into triple blocks terminated by '.'
  const bodyLines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#') && !/^@?(prefix|base)\b/i.test(line));

  const statements = bodyLines.join(' ').split(/\s+\.\s*|\.\s*$/);
  for (const stmt of statements) {
    const cleaned = stmt.trim();
    if (!cleaned) continue;
    const firstSpace = cleaned.search(/\s+/);
    if (firstSpace < 0) continue;
    const rawSubject = cleaned.slice(0, firstSpace).trim();
    if (rawSubject.startsWith('[')) continue;
    const subjectLocal = shortIri(rawSubject);
    if (!subjectLocal) continue;

    const entry = subjects.get(subjectLocal) || { subClassOf: [] };
    const rest = cleaned.slice(firstSpace).trim();
    const clauses = rest.split(/\s*;\s*/);
    for (const clause of clauses) {
      const m = clause.match(/^(\S+)\s+([\s\S]+)$/);
      if (!m) continue;
      const pred = shortIri(m[1]).toLowerCase();
      const obj = m[2].trim();
      if (pred === 'a' || pred === 'type') {
        entry.type = shortIri(obj.split(',')[0]).toLowerCase();
      } else if (pred === 'label' || pred === 'preflabel') {
        entry.label = unquoteTtl(obj.split(',')[0]);
      } else if (pred === 'comment' || pred === 'definition') {
        entry.comment = unquoteTtl(obj.split(',')[0]);
      } else if (pred === 'subclassof') {
        for (const item of obj.split(',')) {
          const tgt = shortIri(item.trim());
          if (tgt) entry.subClassOf.push(tgt);
        }
      } else if (pred === 'domain') {
        entry.domain = shortIri(obj.split(',')[0]);
      } else if (pred === 'range') {
        entry.range = shortIri(obj.split(',')[0]);
      }
    }
    subjects.set(subjectLocal, entry);
  }

  const terms: Record<string, unknown>[] = [];
  const relations: Record<string, unknown>[] = [];
  const termIds = new Set<string>();

  for (const [local, entry] of subjects.entries()) {
    const id = `term_ttl_${asciiSlug(local)}`;
    termIds.add(id);
    const name = entry.label || local;
    const isProp = (entry.type || '').includes('property');
    terms.push({
      id,
      name,
      type: isProp ? 'attribute' : 'entity',
      definition: entry.comment || `从 OWL/Turtle 导入的概念：${local}`,
      scope: 'external_owl',
      aliases: local !== name ? [local] : [],
      evidence_refs: [evId],
      lifecycle: { state: 'active' },
    });

    for (const parent of entry.subClassOf) {
      relations.push({
        id: `rel_ttl_${asciiSlug(local)}_sub_${asciiSlug(parent)}`,
        source: id,
        relation_type: 'subclass_of',
        target: `term_ttl_${asciiSlug(parent)}`,
        description: `${name} rdfs:subClassOf ${parent}`,
        evidence_refs: [evId],
        lifecycle: { state: 'active' },
      });
    }
    if (entry.domain && entry.range) {
      relations.push({
        id: `rel_ttl_${asciiSlug(local)}_${asciiSlug(entry.domain)}_${asciiSlug(entry.range)}`,
        source: `term_ttl_${asciiSlug(entry.domain)}`,
        relation_type: asciiSlug(local),
        target: `term_ttl_${asciiSlug(entry.range)}`,
        description: entry.comment || `${entry.domain} --${local}--> ${entry.range}`,
        evidence_refs: [evId],
        lifecycle: { state: 'active' },
      });
    }
  }

  const validRelations = relations.filter(
    (r) => termIds.has(String(r.source || '')) && termIds.has(String(r.target || ''))
  );
  if (terms.length === 0) {
    warnings.push('未能从 Turtle 内容中解析出有效的 owl:Class 或属性声明。');
  }

  return {
    detected_format: 'turtle',
    terms: terms.slice(0, MAX_ITEMS_PER_FAMILY),
    mappings: [],
    relations: validRelations.slice(0, MAX_ITEMS_PER_FAMILY),
    constraints: [],
    evidence: [
      {
        id: evId,
        source: 'external_turtle',
        query: 'OWL/RDF Turtle import',
        result: `${terms.length} terms, ${validRelations.length} relations parsed`,
        validation_method: 'turtle_import',
        timestamp: nowIso,
      },
    ],
    warnings,
  };
}

function parseSimpleYamlScalar(raw: string): unknown {
  const s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    return s
      .slice(1, -1)
      .split(',')
      .map((x) => parseSimpleYamlScalar(x))
      .filter((x) => x !== '');
  }
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  return s;
}

function parseSimpleYaml(content: string, warnings: string[]): ParsedOntologyBundle {
  const families: Record<string, Record<string, unknown>[]> = {
    terms: [],
    mappings: [],
    relations: [],
    constraints: [],
    evidence: [],
  };
  let curFamily: string | null = null;
  let curItem: Record<string, unknown> | null = null;

  for (const rawLine of content.split(/\r?\n/)) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const sectionMatch = rawLine.match(/^(terms|mappings|relations|constraints|evidence):\s*$/);
    if (sectionMatch) {
      curFamily = sectionMatch[1];
      curItem = null;
      continue;
    }
    if (!curFamily) continue;

    const itemStart = rawLine.match(/^\s*-\s+([A-Za-z0-9_]+):\s*(.*)$/);
    if (itemStart) {
      curItem = {};
      families[curFamily].push(curItem);
      curItem[itemStart[1]] = parseSimpleYamlScalar(itemStart[2]);
      continue;
    }
    const kv = rawLine.match(/^\s+([A-Za-z0-9_]+):\s*(.*)$/);
    if (kv && curItem) {
      curItem[kv[1]] = parseSimpleYamlScalar(kv[2]);
    }
  }

  for (const fam of Object.keys(families)) {
    families[fam] = families[fam]
      .slice(0, MAX_ITEMS_PER_FAMILY)
      .map((item, i) => ({
        ...item,
        id: String(item.id || `${fam.slice(0, 3)}_yml_${slug(String(item.name || i + 1))}`),
      }));
  }

  if (
    families.terms.length +
      families.mappings.length +
      families.relations.length +
      families.constraints.length ===
    0
  ) {
    warnings.push('YAML 中未解析到有效的 terms / mappings / relations / constraints 条目。');
  }

  return {
    detected_format: 'yaml',
    terms: families.terms,
    mappings: families.mappings,
    relations: families.relations,
    constraints: families.constraints,
    evidence: families.evidence,
    warnings,
  };
}

const PII_COL_RE = /(phone|mobile|tel|id_card|idcard|ssn|email|mail|salary|payroll|bank|password|secret|token)/i;

function parseDbtYaml(content: string, warnings: string[]): ParsedOntologyBundle {
  const terms: Record<string, unknown>[] = [];
  const mappings: Record<string, unknown>[] = [];
  const relations: Record<string, unknown>[] = [];
  const constraints: Record<string, unknown>[] = [];
  const evidence: Record<string, unknown>[] = [];
  const nowIso = new Date().toISOString();
  const evId = `ev_dbt_${Date.now().toString(36)}`;

  let section: string = '';
  let curModel = '';
  let curCol = '';
  let curMetric: Record<string, unknown> | null = null;
  let modelIndent = -1;
  let colIndent = -1;

  const ensureModelEntity = (name: string, desc = '') => {
    const tid = `obj_dbt_${asciiSlug(name)}`;
    if (!terms.some((t) => t.id === tid)) {
      terms.push({
        id: tid,
        name: desc ? `${name}` : name,
        type: 'entity',
        definition: desc || `来自 dbt 模型 ${name}`,
        scope: 'dbt',
        aliases: [name],
        evidence_refs: [evId],
        source: 'dbt_yaml',
      });
    }
    return tid;
  };

  const rawLines = content.split(/\r?\n/);
  // Pre-collect simple inline YAML anchors (&name value) for alias (*name) substitution
  const anchors = new Map<string, string>();
  for (const rl of rawLines) {
    const am = rl.match(/:\s*&([A-Za-z0-9_-]+)\s+(.+)$/);
    if (am) {
      anchors.set(am[1], am[2].trim());
    }
  }
  const expandAnchor = (rawVal: string): string => {
    const trimmed = rawVal.trim();
    const aliasMatch = trimmed.match(/^\*([A-Za-z0-9_-]+)$/);
    if (aliasMatch && anchors.has(aliasMatch[1])) {
      return anchors.get(aliasMatch[1])!;
    }
    return trimmed.replace(/^&[A-Za-z0-9_-]+\s+/, '');
  };

  let curSubSection = '';
  let i = 0;
  while (i < rawLines.length) {
    const rawLine = rawLines[i];
    i++;
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const indent = rawLine.match(/^\s*/)?.[0].length ?? 0;
    const trim = rawLine.trim();

    if (/^(models|semantic_models|metrics):\s*$/.test(trim) && indent === 0) {
      section = trim.replace(':', '');
      curSubSection = '';
      curModel = '';
      curCol = '';
      curMetric = null;
      continue;
    }

    if (section === 'metrics') {
      const mStart = trim.match(/^-\s+name:\s*(.+)$/);
      if (mStart) {
        const name = String(parseSimpleYamlScalar(expandAnchor(mStart[1])));
        curMetric = {
          id: `metric_dbt_${asciiSlug(name)}`,
          name,
          type: 'metric',
          definition: `来自 dbt metric: ${name}`,
          scope: 'dbt',
          aliases: [name],
          evidence_refs: [evId],
          source: 'dbt_yaml',
        };
        terms.push(curMetric);
        continue;
      }
      const kv = trim.match(/^([A-Za-z0-9_]+):\s*(.*)$/);
      if (kv && curMetric) {
        const key = kv[1];
        let val = expandAnchor(kv[2]);
        if (val === '|' || val === '>' || val === '|-' || val === '>-') {
          const folded: string[] = [];
          while (i < rawLines.length) {
            const nxt = rawLines[i];
            if (!nxt.trim()) {
              i++;
              continue;
            }
            const ni = nxt.match(/^\s*/)?.[0].length ?? 0;
            if (ni <= indent) break;
            folded.push(nxt.trim());
            i++;
          }
          val = folded.join(' ');
        } else {
          val = String(parseSimpleYamlScalar(val));
        }
        if (key === 'label') curMetric.name = val;
        else if (key === 'description') curMetric.definition = val;
        else if (key === 'expr' || key === 'calculation_method') curMetric.formula = val;
      }
      continue;
    }

    if (section === 'models' || section === 'semantic_models') {
      if (section === 'semantic_models' && /^(entities|measures|dimensions|columns):\s*$/.test(trim)) {
        curSubSection = trim.replace(':', '');
        colIndent = -1;
        continue;
      }
      const nameMatch = trim.match(/^-\s+name:\s*(.+)$/);
      if (nameMatch) {
        const nm = String(parseSimpleYamlScalar(expandAnchor(nameMatch[1])));
        if (!curModel || indent <= modelIndent) {
          curModel = nm;
          modelIndent = indent;
          curCol = '';
          curSubSection = '';
          colIndent = -1;
          ensureModelEntity(nm);
        } else if (colIndent === -1 || indent >= colIndent) {
          curCol = nm;
          colIndent = indent;
          const modelTid = ensureModelEntity(curModel);
          const tid = `term_dbt_${asciiSlug(curModel)}_${asciiSlug(nm)}`;
          const termType =
            curSubSection === 'measures'
              ? 'metric'
              : curSubSection === 'dimensions'
                ? 'dimension'
                : curSubSection === 'entities'
                  ? 'entity'
                  : 'attribute';
          if (!terms.some((t) => t.id === tid)) {
            terms.push({
              id: tid,
              name: `${curModel}.${nm}`,
              type: termType,
              definition: `dbt ${curSubSection || '字段'} ${curModel}.${nm}`,
              scope: 'dbt',
              aliases: [nm, `${curModel}.${nm}`],
              evidence_refs: [evId],
              source: 'dbt_yaml',
            });
            mappings.push({
              id: `map_dbt_${asciiSlug(curModel)}_${asciiSlug(nm)}`,
              term_id: tid,
              database_source: 'dbt',
              table: `dbt.${curModel}`,
              column: nm,
            });
            relations.push({
              id: `rel_dbt_${asciiSlug(curModel)}_${asciiSlug(nm)}`,
              source: modelTid,
              relation_type: curSubSection === 'entities' ? 'identifies' : 'has_property',
              target: tid,
              cardinality: '1:1',
              description: `${curModel} 包含 ${nm}`,
            });
            if (PII_COL_RE.test(nm)) {
              constraints.push({
                id: `cst_dbt_pii_${asciiSlug(curModel)}_${asciiSlug(nm)}`,
                target: tid,
                constraint_type: 'privacy',
                severity: 'warn',
                scope: 'output_masking',
                description: `dbt 字段 ${curModel}.${nm} 命中敏感列模式，建议配置脱敏。`,
              });
            }
          }
        }
        continue;
      }

      const descMatch = trim.match(/^description:\s*(.*)$/);
      if (descMatch && curModel) {
        let desc = expandAnchor(descMatch[1]);
        if (desc === '|' || desc === '>' || desc === '|-' || desc === '>-') {
          const folded: string[] = [];
          while (i < rawLines.length) {
            const nxt = rawLines[i];
            if (!nxt.trim()) {
              i++;
              continue;
            }
            const ni = nxt.match(/^\s*/)?.[0].length ?? 0;
            if (ni <= indent) break;
            folded.push(nxt.trim());
            i++;
          }
          desc = folded.join(' ');
        } else {
          desc = String(parseSimpleYamlScalar(desc));
        }
        const targetId = curCol
          ? `term_dbt_${asciiSlug(curModel)}_${asciiSlug(curCol)}`
          : `obj_dbt_${asciiSlug(curModel)}`;
        const t = terms.find((x) => x.id === targetId);
        if (t && desc) t.definition = desc;
        continue;
      }

      const exprMatch = trim.match(/^(expr|agg):\s*(.+)$/);
      if (exprMatch && curModel && curCol) {
        const targetId = `term_dbt_${asciiSlug(curModel)}_${asciiSlug(curCol)}`;
        const val = String(parseSimpleYamlScalar(expandAnchor(exprMatch[2])));
        const mapObj = mappings.find((m) => m.term_id === targetId);
        if (mapObj && exprMatch[1] === 'agg') {
          mapObj.aggregation_semantics = `${val.toUpperCase()}(${curCol})`;
        } else if (mapObj && exprMatch[1] === 'expr') {
          mapObj.derived_formula = val;
        }
      }
    }
  }

  evidence.push({
    id: evId,
    source: 'dbt_yaml',
    query: 'DBT_MODEL_IMPORT',
    result: `${terms.length} terms, ${mappings.length} mappings parsed`,
    validation_method: 'dbt_yaml_import',
    timestamp: nowIso,
  });

  if (terms.length === 0) {
    warnings.push('dbt YAML 中未解析到有效的 models / semantic_models / metrics。');
  }

  return {
    detected_format: 'dbt_yaml',
    terms: terms.slice(0, MAX_ITEMS_PER_FAMILY),
    mappings: mappings.slice(0, MAX_ITEMS_PER_FAMILY),
    relations: relations.slice(0, MAX_ITEMS_PER_FAMILY),
    constraints: constraints.slice(0, MAX_ITEMS_PER_FAMILY),
    evidence,
    warnings,
  };
}

function parseOpenApiJson(parsed: Record<string, unknown>, warnings: string[]): ParsedOntologyBundle {
  const schemas =
    ((parsed.components as Record<string, unknown> | undefined)?.schemas as
      | Record<string, Record<string, unknown>>
      | undefined) ||
    (parsed.definitions as Record<string, Record<string, unknown>> | undefined) ||
    {};

  const terms: Record<string, unknown>[] = [];
  const mappings: Record<string, unknown>[] = [];
  const relations: Record<string, unknown>[] = [];
  const constraints: Record<string, unknown>[] = [];
  const evId = `ev_oapi_${Date.now().toString(36)}`;

  for (const [schemaName, schemaObj] of Object.entries(schemas)) {
    if (!schemaObj || typeof schemaObj !== 'object') continue;
    const objTid = `obj_api_${asciiSlug(schemaName)}`;
    terms.push({
      id: objTid,
      name: schemaName,
      type: 'entity',
      definition: String(schemaObj.description || `OpenAPI Schema ${schemaName}`),
      scope: 'openapi',
      aliases: [schemaName],
      evidence_refs: [evId],
      source: 'openapi_json',
    });

    const requiredSet = new Set(
      Array.isArray(schemaObj.required) ? schemaObj.required.map(String) : []
    );
    const props = (schemaObj.properties as Record<string, Record<string, unknown>> | undefined) || {};
    for (const [propName, propObj] of Object.entries(props)) {
      const tid = `term_api_${asciiSlug(schemaName)}_${asciiSlug(propName)}`;
      terms.push({
        id: tid,
        name: `${schemaName}.${propName}`,
        type: 'attribute',
        definition: String(propObj?.description || `${schemaName}.${propName} (${String(propObj?.type || 'string')})`),
        scope: 'openapi',
        aliases: [propName],
        evidence_refs: [evId],
        source: 'openapi_json',
      });
      mappings.push({
        id: `map_api_${asciiSlug(schemaName)}_${asciiSlug(propName)}`,
        term_id: tid,
        database_source: 'openapi',
        table: `api.${schemaName}`,
        column: propName,
      });
      relations.push({
        id: `rel_api_${asciiSlug(schemaName)}_${asciiSlug(propName)}`,
        source: objTid,
        relation_type: 'has_property',
        target: tid,
        cardinality: '1:1',
        description: `${schemaName} 属性 ${propName}`,
      });
      if (PII_COL_RE.test(propName)) {
        constraints.push({
          id: `cst_api_pii_${asciiSlug(schemaName)}_${asciiSlug(propName)}`,
          target: tid,
          constraint_type: 'privacy',
          severity: 'warn',
          scope: 'output_masking',
          description: `OpenAPI 字段 ${schemaName}.${propName} 疑似敏感信息，建议脱敏。`,
        });
      } else if (requiredSet.has(propName)) {
        constraints.push({
          id: `cst_api_req_${asciiSlug(schemaName)}_${asciiSlug(propName)}`,
          target: tid,
          constraint_type: 'data_quality',
          severity: 'info',
          scope: 'openapi',
          description: `字段 ${schemaName}.${propName} 在 API 契约中为必填（required）。`,
        });
      }
      if (typeof propObj?.$ref === 'string') {
        const refName = shortIri(propObj.$ref);
        const refTid = `obj_api_${asciiSlug(refName)}`;
        relations.push({
          id: `rel_api_ref_${asciiSlug(schemaName)}_${asciiSlug(propName)}`,
          source: objTid,
          relation_type: 'references',
          target: refTid,
          cardinality: 'N:1',
          description: `${schemaName}.${propName} 引用 ${refName}`,
        });
      }
    }
  }

  const termIds = new Set(terms.map((t) => String(t.id)));
  const validRelations = relations.filter(
    (r) => termIds.has(String(r.source)) && termIds.has(String(r.target))
  );

  if (terms.length === 0) {
    warnings.push('OpenAPI JSON 中未发现 components.schemas 或 definitions。');
  }

  return {
    detected_format: 'openapi_json',
    terms: terms.slice(0, MAX_ITEMS_PER_FAMILY),
    mappings: mappings.slice(0, MAX_ITEMS_PER_FAMILY),
    relations: validRelations.slice(0, MAX_ITEMS_PER_FAMILY),
    constraints: constraints.slice(0, MAX_ITEMS_PER_FAMILY),
    evidence: [
      {
        id: evId,
        source: 'openapi_json',
        query: 'OPENAPI_SCHEMA_IMPORT',
        result: `${terms.length} terms parsed`,
        validation_method: 'openapi_import',
        timestamp: new Date().toISOString(),
      },
    ],
    warnings,
  };
}

function splitCsvLine(line: string, delim: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === delim && !inQuotes) {
      out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function parseCsvDictionary(content: string, warnings: string[]): ParsedOntologyBundle {
  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    warnings.push('CSV 数据字典至少需要表头行和一行数据。');
    return {
      detected_format: 'csv_dict',
      terms: [],
      mappings: [],
      relations: [],
      constraints: [],
      evidence: [],
      warnings,
    };
  }
  const delim = lines[0].includes('\t') ? '\t' : ',';
  const headers = splitCsvLine(lines[0], delim).map((h) => h.toLowerCase().trim());
  const colIdx = (aliases: string[]) => headers.findIndex((h) => aliases.includes(h));

  const tblI = colIdx(['table', 'table_name', '表名', '物理表']);
  const colI = colIdx(['column', 'column_name', 'field', '字段名', '列名']);
  const termI = colIdx(['term', 'term_name', 'label', '业务术语', '中文名', '名称']);
  const descI = colIdx(['description', 'comment', '定义', '备注', '说明']);
  const domI = colIdx(['domain', 'scope', '业务域', '域']);
  const piiI = colIdx(['sensitive', 'pii', '敏感', '是否敏感']);

  const terms: Record<string, unknown>[] = [];
  const mappings: Record<string, unknown>[] = [];
  const constraints: Record<string, unknown>[] = [];
  const seenTerms = new Set<string>();
  const evId = `ev_csv_${Date.now().toString(36)}`;

  for (const line of lines.slice(1, MAX_ITEMS_PER_FAMILY + 1)) {
    const cells = splitCsvLine(line, delim);
    const tbl = tblI >= 0 ? cells[tblI] || '' : '';
    const col = colI >= 0 ? cells[colI] || '' : '';
    const termName = (termI >= 0 ? cells[termI] : '') || col || tbl;
    if (!termName) continue;
    const desc = descI >= 0 ? cells[descI] || '' : '';
    const dom = domI >= 0 ? cells[domI] || 'default' : 'default';
    const rawPii = piiI >= 0 ? (cells[piiI] || '').toLowerCase() : '';
    const isPii = ['1', 'true', 'yes', 'y', '是'].includes(rawPii) || PII_COL_RE.test(col);

    const tid = `term_csv_${slug(tbl ? `${tbl}_${col || termName}` : termName)}`;
    if (!seenTerms.has(tid)) {
      seenTerms.add(tid);
      terms.push({
        id: tid,
        name: termName,
        type: 'attribute',
        definition: desc || `${tbl ? `${tbl}.${col}` : termName}`,
        scope: dom,
        aliases: col && col !== termName ? [col] : [],
        evidence_refs: [evId],
        source: 'csv_dict',
      });
    }
    if (tbl && col) {
      mappings.push({
        id: `map_csv_${slug(`${tbl}_${col}`)}`,
        term_id: tid,
        database_source: 'csv_dict',
        table: tbl,
        column: col,
      });
    }
    if (isPii) {
      constraints.push({
        id: `cst_csv_pii_${slug(tid)}`,
        target: tid,
        constraint_type: 'privacy',
        severity: 'warn',
        scope: 'output_masking',
        description: `数据字典标记 ${termName} 为敏感字段，建议配置脱敏策略。`,
      });
    }
  }

  return {
    detected_format: 'csv_dict',
    terms,
    mappings,
    relations: [],
    constraints,
    evidence: [
      {
        id: evId,
        source: 'csv_dict',
        query: 'CSV_DATA_DICTIONARY_IMPORT',
        result: `${terms.length} terms, ${mappings.length} mappings parsed`,
        validation_method: 'csv_dict_import',
        timestamp: new Date().toISOString(),
      },
    ],
    warnings,
  };
}

export function parseExternalOntology(
  rawContent: string,
  requestedFormat: ExternalOntologyFormat = 'auto'
): ParsedOntologyBundle {
  if (typeof rawContent !== 'string' || !rawContent.trim()) {
    throw new Error('请上传或粘贴本体文件内容。');
  }
  if (Buffer.byteLength(rawContent, 'utf-8') > MAX_IMPORT_BYTES) {
    throw new Error('本体文件大小不能超过 2MB。');
  }

  const trimmed = rawContent.trim();
  const warnings: string[] = [];
  let format = requestedFormat;

  if (format === 'auto') {
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (
        parsed &&
        typeof parsed === 'object' &&
        !Array.isArray(parsed) &&
        ('openapi' in parsed || 'swagger' in parsed)
      ) {
        return parseOpenApiJson(parsed as Record<string, unknown>, warnings);
      }
      if (
        Array.isArray(parsed) ||
        (parsed && typeof parsed === 'object' && ('@graph' in parsed || '@context' in parsed))
      ) {
        return parseJsonLd(parsed, warnings);
      }
      return parseEvoJson(parsed as Record<string, unknown>, warnings);
    }
    if (/^@(prefix|base)\b|\brdfs:|\bowl:/im.test(trimmed)) {
      format = 'turtle';
    } else if (/^(?:models|semantic_models|metrics):\s*$/m.test(trimmed)) {
      format = 'dbt_yaml';
    } else if (/^[^\n:]+[,|\t][^\n:]+/m.test(trimmed.split(/\r?\n/)[0] || '') && !trimmed.includes(': ')) {
      format = 'csv_dict';
    } else {
      format = 'yaml';
    }
  }

  if (format === 'evo_json') {
    return parseEvoJson(JSON.parse(trimmed) as Record<string, unknown>, warnings);
  }
  if (format === 'openapi_json') {
    return parseOpenApiJson(JSON.parse(trimmed) as Record<string, unknown>, warnings);
  }
  if (format === 'json_ld') {
    return parseJsonLd(JSON.parse(trimmed), warnings);
  }
  if (format === 'turtle') {
    return parseTurtle(trimmed, warnings);
  }
  if (format === 'dbt_yaml') {
    return parseDbtYaml(trimmed, warnings);
  }
  if (format === 'csv_dict') {
    return parseCsvDictionary(trimmed, warnings);
  }
  return parseSimpleYaml(trimmed, warnings);
}
