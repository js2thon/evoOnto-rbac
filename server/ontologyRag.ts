import type { OntologyRecordsMap } from './reasoningEngine.ts';

export const BUSINESS_SYNONYM_GROUPS: string[][] = [
  ['gmv', '成交额', '成交总额', '销售额', '销售总额', '营收', 'revenue', 'gross_sales', 'turnover'],
  ['客户', '用户', '会员', '买家', '顾客', 'customer', 'client', 'user', 'member', 'buyer'],
  ['订单', '交易', '单据', 'order', 'orders', 'transaction', 'txn'],
  ['手机号', '手机', '电话', '联系电话', 'mobile', 'phone', 'tel', 'cellphone'],
  ['身份证', '证件号', 'id_card', 'idcard', 'national_id', 'ssn'],
  ['邮箱', '电子邮件', 'email', 'mail', 'e_mail'],
  ['薪资', '工资', '薪酬', 'salary', 'payroll', 'wage', 'compensation'],
  ['毛利', '毛利润', 'gross_profit', 'margin_amount'],
  ['毛利率', 'gross_margin', 'margin_rate'],
  ['复购率', '回购率', 'repurchase_rate', 'repeat_rate', 'retention'],
  ['客单价', '平均订单金额', 'aov', 'avg_order_value'],
  ['金额', '总额', '费用', '价格', 'amount', 'amt', 'price', 'cost', 'fee', 'total'],
  ['地区', '大区', '区域', '省份', '城市', 'region', 'area', 'province', 'city', 'territory'],
  ['部门', '团队', '组织', 'department', 'dept', 'team', 'org'],
  ['状态', '阶段', 'status', 'state', 'stage'],
  ['时间', '日期', '下单时间', '创建时间', 'date', 'time', 'timestamp', 'created_at', 'order_date'],
  ['商品', '产品', 'sku', 'product', 'item', 'goods'],
  ['数量', '件数', '销量', 'qty', 'quantity', 'count', 'cnt', 'volume'],
];

const SYNONYM_LOOKUP = new Map<string, Set<string>>();
for (const group of BUSINESS_SYNONYM_GROUPS) {
  const normSet = new Set(group.map((w) => w.toLowerCase()));
  for (const w of normSet) {
    SYNONYM_LOOKUP.set(w, normSet);
  }
}

export function tokenizeHybrid(text: string): Set<string> {
  const norm = String(text || '').toLowerCase().replace(/_/g, ' ');
  const out = new Set<string>();
  const matches = norm.match(/[a-z0-9\u4e00-\u9fff]+/g) || [];
  for (const raw of matches) {
    if (raw.length <= 1) continue;
    out.add(raw);
    const cjkRuns = raw.match(/[\u4e00-\u9fff]+/g) || [];
    for (const run of cjkRuns) {
      if (run.length <= 2) {
        out.add(run);
      } else {
        for (let i = 0; i < run.length - 1; i++) {
          out.add(run.slice(i, i + 2));
        }
      }
    }
  }
  return out;
}

export function expandSynonyms(textOrTokens: string | Set<string>): Set<string> {
  const tokens =
    typeof textOrTokens === 'string' ? tokenizeHybrid(textOrTokens) : new Set(textOrTokens);
  const expanded = new Set<string>(tokens);
  const rawLow = typeof textOrTokens === 'string' ? textOrTokens.toLowerCase() : '';
  for (const [term, group] of SYNONYM_LOOKUP.entries()) {
    if (expanded.has(term) || (rawLow && rawLow.includes(term))) {
      for (const syn of group) {
        expanded.add(syn);
        for (const tk of tokenizeHybrid(syn)) expanded.add(tk);
      }
    }
  }
  return expanded;
}

/**
 * Lightweight zero-dependency character 2/3-gram hashed TF vector cosine similarity.
 * Captures morphological overlap and bilingual subword similarity without external APIs.
 */
function charNgramVector(text: string): Map<string, number> {
  const clean = String(text || '')
    .toLowerCase()
    .replace(/[\s_\-./]+/g, '');
  const vec = new Map<string, number>();
  if (!clean) return vec;
  if (clean.length === 1) {
    vec.set(clean, 1);
    return vec;
  }
  for (let i = 0; i < clean.length - 1; i++) {
    const bg = clean.slice(i, i + 2);
    vec.set(bg, (vec.get(bg) || 0) + 1);
    if (i < clean.length - 2) {
      const tg = clean.slice(i, i + 3);
      vec.set(tg, (vec.get(tg) || 0) + 0.6);
    }
  }
  return vec;
}

function cosineSim(a: Map<string, number>, b: Map<string, number>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (const [k, v] of a.entries()) {
    normA += v * v;
    const bv = b.get(k);
    if (bv) dot += v * bv;
  }
  for (const v of b.values()) {
    normB += v * v;
  }
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

export function hybridSimilarity(query: string, candidate: string): number {
  const qLow = String(query || '').trim().toLowerCase();
  const cLow = String(candidate || '').trim().toLowerCase();
  if (!qLow || !cLow) return 0;
  if (qLow === cLow) return 1;

  // Check exact synonym group match
  const qSyns = expandSynonyms(qLow);
  const cTokens = tokenizeHybrid(cLow);
  let synExact = false;
  for (const tk of cTokens) {
    const group = SYNONYM_LOOKUP.get(tk);
    if (group && qSyns.has(tk)) {
      synExact = true;
      break;
    }
  }

  let overlap = 0;
  if (cTokens.size > 0 && qSyns.size > 0) {
    let hit = 0;
    for (const tk of cTokens) {
      if (qSyns.has(tk)) hit++;
    }
    overlap = hit / Math.sqrt(cTokens.size * Math.max(1, tokenizeHybrid(qLow).size));
  }
  const vecSim = cosineSim(charNgramVector(qLow), charNgramVector(cLow));
  const substrBonus = qLow.includes(cLow) || cLow.includes(qLow) ? 0.25 : 0;
  const synBonus = synExact ? 0.6 : 0;
  return Math.min(1, Math.max(vecSim * 0.65 + overlap * 0.35, vecSim * 0.5 + synBonus) + substrBonus * 0.5);
}

export interface SubgraphSelectionOptions {
  queryText?: string;
  maxTerms?: number;
  maxMappings?: number;
  maxRelations?: number;
  maxConstraints?: number;
}

/**
 * Relevance-scored ontology subgraph retrieval with 1-hop graph closure.
 * Avoids silently truncating large ontologies by pulling relevant terms + connected
 * mappings, relations, and triggered/global constraints.
 */
export function selectOntologySubgraph(
  records: OntologyRecordsMap,
  options: SubgraphSelectionOptions = {}
): {
  terms: Record<string, unknown>[];
  mappings: Record<string, unknown>[];
  relations: Record<string, unknown>[];
  constraints: Record<string, unknown>[];
  stats: {
    totalTerms: number;
    selectedTerms: number;
    truncated: boolean;
    strategy: 'full' | 'hybrid_subgraph';
  };
} {
  const terms = records.terms || [];
  const mappings = records.mappings || [];
  const relations = records.relations || [];
  const constraints = records.constraints || [];

  const maxTerms = Math.max(10, Math.min(options.maxTerms ?? 80, 200));
  const maxMappings = Math.max(15, Math.min(options.maxMappings ?? 120, 300));
  const maxRelations = Math.max(10, Math.min(options.maxRelations ?? 60, 150));
  const maxConstraints = Math.max(10, Math.min(options.maxConstraints ?? 60, 150));

  const queryText = String(options.queryText || '').trim();
  const fitsAll =
    terms.length <= maxTerms &&
    mappings.length <= maxMappings &&
    relations.length <= maxRelations &&
    constraints.length <= maxConstraints;

  if (fitsAll || !queryText) {
    return {
      terms: terms.slice(0, maxTerms),
      mappings: mappings.slice(0, maxMappings),
      relations: relations.slice(0, maxRelations),
      constraints: constraints.slice(0, maxConstraints),
      stats: {
        totalTerms: terms.length,
        selectedTerms: Math.min(terms.length, maxTerms),
        truncated: !fitsAll,
        strategy: fitsAll ? 'full' : 'hybrid_subgraph',
      },
    };
  }

  const expandedQueryTokens = expandSynonyms(queryText);
  const scoredTerms = terms.map((t) => {
    const hay = [
      String(t.id || ''),
      String(t.name || ''),
      String(t.definition || ''),
      String(t.scope || ''),
      ...(Array.isArray(t.aliases) ? t.aliases.map(String) : []),
    ].join(' ');
    const baseScore = hybridSimilarity(queryText, hay);
    const nameScore = hybridSimilarity(queryText, String(t.name || ''));
    const hayTokens = tokenizeHybrid(hay);
    let synHit = 0;
    for (const tk of hayTokens) {
      if (expandedQueryTokens.has(tk)) synHit++;
    }
    const score = nameScore * 0.45 + baseScore * 0.35 + Math.min(0.4, synHit * 0.08);
    return { term: t, id: String(t.id || ''), score };
  });

  scoredTerms.sort((a, b) => b.score - a.score);
  const pickedIds = new Set<string>();
  const pickedTerms: Record<string, unknown>[] = [];
  for (const item of scoredTerms.slice(0, Math.max(12, Math.floor(maxTerms * 0.75)))) {
    if (!item.id) continue;
    pickedIds.add(item.id);
    pickedTerms.push(item.term);
  }

  // 1-hop relation closure to include connected neighbor terms
  const pickedRelations: Record<string, unknown>[] = [];
  const seenRelIds = new Set<string>();
  for (const r of relations) {
    const rid = String(r.id || '');
    const src = String(r.source || r.from_term || '');
    const dst = String(r.target || r.to_term || '');
    if (pickedIds.has(src) || pickedIds.has(dst)) {
      if (!seenRelIds.has(rid) && pickedRelations.length < maxRelations) {
        seenRelIds.add(rid);
        pickedRelations.push(r);
      }
      if (pickedIds.size < maxTerms) {
        if (src && !pickedIds.has(src)) {
          const found = terms.find((t) => String(t.id || '') === src);
          if (found) {
            pickedIds.add(src);
            pickedTerms.push(found);
          }
        }
        if (dst && !pickedIds.has(dst)) {
          const found = terms.find((t) => String(t.id || '') === dst);
          if (found) {
            pickedIds.add(dst);
            pickedTerms.push(found);
          }
        }
      }
    }
  }

  const pickedMappings = mappings
    .filter((m) => pickedIds.has(String(m.term_id || m.target_term || '')))
    .slice(0, maxMappings);

  const qLow = queryText.toLowerCase();
  const pickedConstraints = constraints
    .filter((c) => {
      const tgt = String(c.target || '').trim();
      const scope = String(c.scope || '').toLowerCase();
      const ctype = String(c.constraint_type || '').toLowerCase();
      if (tgt && pickedIds.has(tgt)) return true;
      if (!tgt && (scope === 'global' || ctype === 'security' || ctype === 'privacy')) return true;
      const kws = Array.isArray(c.trigger_keywords) ? c.trigger_keywords : [];
      return kws.some((k) => {
        const kwLow = String(k || '').trim().toLowerCase();
        return kwLow && (qLow.includes(kwLow) || expandedQueryTokens.has(kwLow));
      });
    })
    .slice(0, maxConstraints);

  return {
    terms: pickedTerms,
    mappings: pickedMappings,
    relations: pickedRelations,
    constraints: pickedConstraints,
    stats: {
      totalTerms: terms.length,
      selectedTerms: pickedTerms.length,
      truncated: pickedTerms.length < terms.length || pickedMappings.length < mappings.length,
      strategy: 'hybrid_subgraph',
    },
  };
}
