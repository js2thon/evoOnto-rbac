export type ExternalOntologyFormat = 'evo_json' | 'json_ld' | 'turtle' | 'yaml' | 'auto';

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
        Array.isArray(parsed) ||
        (parsed && typeof parsed === 'object' && ('@graph' in parsed || '@context' in parsed))
      ) {
        return parseJsonLd(parsed, warnings);
      }
      return parseEvoJson(parsed as Record<string, unknown>, warnings);
    }
    if (/^@(prefix|base)\b|\brdfs:|\bowl:/im.test(trimmed)) {
      format = 'turtle';
    } else {
      format = 'yaml';
    }
  }

  if (format === 'evo_json') {
    return parseEvoJson(JSON.parse(trimmed) as Record<string, unknown>, warnings);
  }
  if (format === 'json_ld') {
    return parseJsonLd(JSON.parse(trimmed), warnings);
  }
  if (format === 'turtle') {
    return parseTurtle(trimmed, warnings);
  }
  return parseSimpleYaml(trimmed, warnings);
}
