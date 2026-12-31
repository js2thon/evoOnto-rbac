import net from 'net';
import { loadState } from './store.ts';
import { selectOntologySubgraph } from './ontologyRag.ts';

export interface EffectiveLlmConfig {
  enabled: boolean;
  baseUrl: string;
  model: string;
  apiKey: string;
  timeoutSec: number;
  temperature: number;
  source: 'web' | 'env' | 'none';
}

export interface PublicLlmConfig {
  enabled: boolean;
  configured: boolean;
  baseUrl: string;
  model: string;
  timeoutSec: number;
  temperature: number;
  apiKeySet: boolean;
  apiKeyMasked: string;
  envFallback: {
    baseUrlSet: boolean;
    modelSet: boolean;
    apiKeySet: boolean;
  };
  source: 'web' | 'env' | 'none';
  updatedAt: string;
}

export interface LlmTestResult {
  ok: boolean;
  latencyMs: number;
  endpoint: string;
  model: string;
  reply: string;
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
}

export interface SemanticHint {
  kind: 'correction' | 'constraint' | 'assumption';
  message: string;
}

export interface GeneratedSqlPlan {
  needs_clarification: boolean;
  clarification_question: string;
  sql: string;
  dialect: 'postgresql' | 'ansi';
  used_terms: string[];
  reasoning: string;
  semantic_hints: SemanticHint[];
}

function isBlockedMetadataHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host.endsWith('.metadata.internal')
  ) {
    return true;
  }
  if (net.isIPv4(host)) {
    if (host.startsWith('169.254.') || host === '0.0.0.0') return true;
  }
  if (net.isIPv6(host)) {
    if (host.startsWith('fe80:') || host.startsWith('fd00:ec2:') || host === '::') {
      return true;
    }
  }
  return false;
}

export function validateLlmBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new Error('请填写 OpenAI 兼容接口的 Base URL（例如 https://api.openai.com/v1）。');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Base URL 格式非法，请以 http:// 或 https:// 开头。');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Base URL 仅支持 http:// 或 https:// 协议。');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Base URL 中不允许嵌入账号密码，请使用 API Key 字段。');
  }
  if (isBlockedMetadataHost(parsed.hostname)) {
    throw new Error('出于安全限制，不允许访问云元数据或链路本地地址。');
  }
  return trimmed;
}

function buildChatCompletionsEndpoint(baseUrl: string): string {
  const clean = validateLlmBaseUrl(baseUrl);
  if (/\/chat\/completions$/i.test(clean)) {
    return clean;
  }
  return `${clean}/chat/completions`;
}

function maskApiKey(key: string): string {
  const clean = key.trim();
  if (!clean) return '';
  if (clean.length <= 8) return '****';
  return `${clean.slice(0, 3)}****${clean.slice(-4)}`;
}

function getEnvLlmDefaults() {
  const baseUrl = (process.env.LLM_BASE_URL || process.env.OPENAI_BASE_URL || '').trim();
  const model = (process.env.LLM_MODEL || process.env.OPENAI_MODEL || '').trim();
  const apiKey = (process.env.LLM_API_KEY || process.env.OPENAI_API_KEY || '').trim();
  return { baseUrl, model, apiKey };
}

export function resolveEffectiveLlmConfig(): EffectiveLlmConfig {
  const saved = loadState().llmConfig;
  const env = getEnvLlmDefaults();

  const hasSavedFields = Boolean(saved.baseUrl.trim() || saved.model.trim());
  if (hasSavedFields) {
    const baseUrl = saved.baseUrl.trim() || env.baseUrl;
    const model = saved.model.trim() || env.model;
    const apiKey = saved.apiKey.trim() || env.apiKey;
    return {
      enabled: Boolean(saved.enabled),
      baseUrl,
      model,
      apiKey,
      timeoutSec: Math.max(5, Math.min(Number(saved.timeoutSec || 30), 300)),
      temperature: Math.max(0, Math.min(Number(saved.temperature ?? 0.1), 2)),
      source: 'web',
    };
  }

  if (env.baseUrl && env.model) {
    return {
      enabled: true,
      baseUrl: env.baseUrl,
      model: env.model,
      apiKey: env.apiKey,
      timeoutSec: 30,
      temperature: 0.1,
      source: 'env',
    };
  }

  return {
    enabled: false,
    baseUrl: env.baseUrl,
    model: env.model,
    apiKey: env.apiKey,
    timeoutSec: Math.max(5, Math.min(Number(saved.timeoutSec || 30), 300)),
    temperature: Math.max(0, Math.min(Number(saved.temperature ?? 0.1), 2)),
    source: 'none',
  };
}

export function getPublicLlmConfig(): PublicLlmConfig {
  const saved = loadState().llmConfig;
  const env = getEnvLlmDefaults();
  const effective = resolveEffectiveLlmConfig();
  const effectiveKey = effective.apiKey;

  return {
    enabled: effective.enabled,
    configured: Boolean(effective.enabled && effective.baseUrl && effective.model),
    baseUrl: effective.baseUrl,
    model: effective.model,
    timeoutSec: effective.timeoutSec,
    temperature: effective.temperature,
    apiKeySet: Boolean(saved.apiKey.trim() || env.apiKey),
    apiKeyMasked: maskApiKey(effectiveKey),
    envFallback: {
      baseUrlSet: Boolean(env.baseUrl),
      modelSet: Boolean(env.model),
      apiKeySet: Boolean(env.apiKey),
    },
    source: effective.source,
    updatedAt: saved.updatedAt,
  };
}

export function isLlmConfigured(): boolean {
  const cfg = resolveEffectiveLlmConfig();
  return Boolean(cfg.enabled && cfg.baseUrl && cfg.model);
}

export function getActiveLlmModelLabel(): string {
  const cfg = resolveEffectiveLlmConfig();
  return cfg.model || '';
}

interface ChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

interface ChatCompletionResult {
  text: string;
  model: string;
  endpoint: string;
  usage?: LlmTestResult['usage'];
}

function redactSecret(text: string, secret: string): string {
  if (!secret || secret.length < 4) return text;
  return text.split(secret).join('***');
}

function extractJsonText(raw: string): string {
  // Strip reasoning tags emitted by some OpenAI-compatible reasoning models
  let cleaned = raw.replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
  const fenceMatch = cleaned.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch) {
    cleaned = fenceMatch[1].trim();
  }
  const objStart = cleaned.indexOf('{');
  const arrStart = cleaned.indexOf('[');
  const start =
    objStart >= 0 && arrStart >= 0
      ? Math.min(objStart, arrStart)
      : Math.max(objStart, arrStart);
  if (start > 0) {
    const isArr = cleaned[start] === '[';
    const end = cleaned.lastIndexOf(isArr ? ']' : '}');
    if (end > start) {
      cleaned = cleaned.slice(start, end + 1);
    }
  }
  return cleaned;
}

async function callChatCompletions(params: {
  baseUrl: string;
  model: string;
  apiKey: string;
  timeoutSec: number;
  temperature: number;
  messages: ChatMessage[];
  expectJsonObject?: boolean;
  maxTokens?: number;
}): Promise<ChatCompletionResult> {
  const endpoint = buildChatCompletionsEndpoint(params.baseUrl);
  const model = params.model.trim();
  if (!model) {
    throw new Error('请填写模型名称（例如 gpt-4o-mini、deepseek-chat、qwen-plus）。');
  }

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (params.apiKey.trim()) {
    headers.Authorization = `Bearer ${params.apiKey.trim()}`;
  }

  const doFetch = async (includeResponseFormat: boolean) => {
    const body: Record<string, unknown> = {
      model,
      messages: params.messages,
      temperature: params.temperature,
      stream: false,
    };
    if (params.maxTokens) {
      body.max_tokens = params.maxTokens;
    }
    if (includeResponseFormat && params.expectJsonObject) {
      body.response_format = { type: 'json_object' };
    }

    let resp: Response;
    try {
      resp = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(params.timeoutSec * 1000),
      });
    } catch (fetchErr) {
      const e = fetchErr as Error & { name?: string; cause?: { code?: string; message?: string } };
      if (e?.name === 'TimeoutError' || e?.name === 'AbortError') {
        const err = new Error(
          `无法连接大模型接口 ${endpoint}：请求超时（${params.timeoutSec}s）。若使用推理模型或轨迹较多，请在「大模型配置」调大超时时间（最大 300s）或减少单次分析轨迹上限。`
        ) as Error & { status?: number };
        err.status = 504;
        throw err;
      }
      const causeDetail = e?.cause?.code || e?.cause?.message || e?.message || '网络不可达';
      const safeCause = redactSecret(String(causeDetail), params.apiKey.trim());
      const err = new Error(
        `无法连接大模型接口 ${endpoint}：${safeCause}（请检查网络连通性、代理或 TLS 证书配置）`
      ) as Error & { status?: number };
      err.status = 502;
      throw err;
    }
    const rawText = await resp.text();
    return { resp, rawText };
  };

  let { resp, rawText } = await doFetch(Boolean(params.expectJsonObject));

  // Some OpenAI-compatible gateways/local models reject response_format: json_object
  if (
    !resp.ok &&
    resp.status === 400 &&
    params.expectJsonObject &&
    /response_format|json_object/i.test(rawText)
  ) {
    ({ resp, rawText } = await doFetch(false));
  }

  if (!resp.ok) {
    let errDetail = rawText.slice(0, 300);
    try {
      const parsed = JSON.parse(rawText) as { error?: { message?: string } | string; message?: string };
      if (typeof parsed.error === 'string') errDetail = parsed.error;
      else if (parsed.error?.message) errDetail = parsed.error.message;
      else if (parsed.message) errDetail = parsed.message;
    } catch {
      // keep raw snippet
    }
    const safeMsg = redactSecret(errDetail, params.apiKey.trim());
    const err = new Error(
      `大模型接口调用失败（HTTP ${resp.status}）：${safeMsg || '上游未返回错误详情'}`
    ) as Error & { status?: number };
    err.status = resp.status === 401 || resp.status === 403 ? 401 : 502;
    throw err;
  }

  let data: {
    model?: string;
    choices?: { message?: { content?: string | { type?: string; text?: string }[] } }[];
    usage?: LlmTestResult['usage'];
  };
  try {
    data = JSON.parse(rawText);
  } catch {
    throw new Error('大模型接口返回的不是有效的 JSON，请检查 Base URL 是否指向 OpenAI 兼容端点。');
  }

  const content = data.choices?.[0]?.message?.content;
  let text = '';
  if (typeof content === 'string') {
    text = content.trim();
  } else if (Array.isArray(content)) {
    text = content
      .map((part) => (typeof part?.text === 'string' ? part.text : ''))
      .join('')
      .trim();
  }

  if (!text) {
    throw new Error('大模型未返回有效文本内容（choices[0].message.content 为空）。');
  }

  return {
    text,
    model: data.model || model,
    endpoint,
    usage: data.usage,
  };
}

function requireEffectiveConfig(): EffectiveLlmConfig {
  const cfg = resolveEffectiveLlmConfig();
  if (!cfg.enabled || !cfg.baseUrl || !cfg.model) {
    const err = new Error(
      '尚未启用或配置大模型接口，请在「大模型配置」页面填写 OpenAI 兼容 Base URL 与模型名称后保存。'
    ) as Error & { status?: number };
    err.status = 503;
    throw err;
  }
  return cfg;
}

export async function testLlmConnection(override?: {
  baseUrl?: string;
  model?: string;
  apiKey?: string;
  timeoutSec?: number;
}): Promise<LlmTestResult> {
  const saved = loadState().llmConfig;
  const env = getEnvLlmDefaults();

  const baseUrl = (override?.baseUrl ?? saved.baseUrl ?? '').trim() || env.baseUrl;
  const model = (override?.model ?? saved.model ?? '').trim() || env.model;
  const providedKey = (override?.apiKey ?? '').trim();
  const apiKey = providedKey || saved.apiKey.trim() || env.apiKey;
  const timeoutSec = Math.max(
    5,
    Math.min(Number(override?.timeoutSec || saved.timeoutSec || 30), 60)
  );

  const startedAt = Date.now();
  const result = await callChatCompletions({
    baseUrl,
    model,
    apiKey,
    timeoutSec,
    temperature: 0,
    maxTokens: 32,
    messages: [
      { role: 'system', content: '你是一个连通性测试助手，请只回复 OK。' },
      { role: 'user', content: 'ping' },
    ],
  });
  const latencyMs = Date.now() - startedAt;

  return {
    ok: true,
    latencyMs,
    endpoint: result.endpoint,
    model: result.model,
    reply: result.text.slice(0, 120),
    usage: result.usage,
  };
}

export async function planOntologySql(params: {
  question: string;
  authorizedOntology: {
    version: string;
    terms: Record<string, unknown>[];
    mappings: Record<string, unknown>[];
    relations: Record<string, unknown>[];
    constraints: Record<string, unknown>[];
  };
  extraTables: {
    fullName: string;
    displayName: string;
    columns: { name: string; label: string; type: string; access: string }[];
  }[];
}): Promise<GeneratedSqlPlan> {
  const cfg = requireEffectiveConfig();
  const compactContext = JSON.stringify(
    {
      version: params.authorizedOntology.version,
      terms: params.authorizedOntology.terms.slice(0, 60).map((t) => ({
        id: t.id,
        name: t.name,
        definition: t.definition,
        aliases: t.aliases,
      })),
      mappings: params.authorizedOntology.mappings.slice(0, 80).map((m) => ({
        term_id: m.term_id,
        source: m.database_source,
        table: m.table,
        column: m.column,
        agg: m.aggregation_semantics,
        grain: m.grain,
      })),
      relations: params.authorizedOntology.relations.slice(0, 40).map((r) => ({
        source: r.source,
        type: r.relation_type,
        target: r.target,
        on: r.connection_condition,
      })),
      constraints: params.authorizedOntology.constraints.slice(0, 30).map((c) => ({
        target: c.target,
        severity: c.severity,
        keywords: c.trigger_keywords,
        desc: c.description,
      })),
      authorized_tables: params.extraTables.slice(0, 30),
    },
    null,
    2
  );

  const res = await callChatCompletions({
    ...cfg,
    temperature: 0,
    expectJsonObject: true,
    messages: [
      {
        role: 'system',
        content: [
          '你是企业级本体数据问答 SQL 规划器。',
          '严格只使用上下文中提供的「当前用户已授权本体与表结构」，绝对不要编造表名、字段名或无权访问的敏感字段。',
          '必须生成单条只读 SELECT SQL，禁止使用 SELECT *，必须显式列出字段名。',
          '语义容错与克制提醒规则（不要过度提醒）：',
          '- 如果问题表达准确，或只是使用了术语已登记的 aliases（别名/简称）且口径无歧义，semantic_hints 必须返回 []。',
          '- 仅在确有必要时，semantic_hints 最多返回 2 条简短中文提醒（每条 ≤ 60 字），kind 取值：',
          '  1. "correction"：用户明显说错术语/错别字/字段名，但能从本体唯一合理纠偏并继续查询（写明“已将 X 按 Y 理解”）；',
          '  2. "constraint"：问题确实命中本体 constraints 中的警告/严格口径约束或 keywords；',
          '  3. "assumption"：存在会影响结果的口径歧义，先按本体默认口径查询并简短提示。',
          '- 如果无法唯一确认用户意图、或授权本体中缺少相关表/字段，请将 needs_clarification 设为 true，留空 sql，并在 clarification_question 中用简洁中文给出原因及 1–3 个最接近的授权本体候选。',
          '请只输出一个合法 JSON 对象（不要包含 Markdown 或多余解释），包含以下字段：',
          '{"needs_clarification": boolean, "clarification_question": string, "sql": string, "dialect": "postgresql" | "ansi", "used_terms": string[], "reasoning": string, "semantic_hints": [{"kind": "correction" | "constraint" | "assumption", "message": string}]}',
        ].join('\n'),
      },
      {
        role: 'user',
        content: `【当前用户可见本体上下文】\n${compactContext}\n\n【用户问题】\n${params.question}`,
      },
    ],
  });

  const jsonText = extractJsonText(res.text);
  const parsed = JSON.parse(jsonText) as Partial<GeneratedSqlPlan>;
  const validKinds = new Set<SemanticHint['kind']>(['correction', 'constraint', 'assumption']);
  const rawHints = Array.isArray(parsed.semantic_hints) ? parsed.semantic_hints : [];
  const seenMsgs = new Set<string>();
  const semantic_hints: SemanticHint[] = [];
  for (const h of rawHints) {
    if (!h || typeof h !== 'object') continue;
    const kind = String(h.kind || '') as SemanticHint['kind'];
    const message = String(h.message || '').trim().slice(0, 120);
    if (!validKinds.has(kind) || !message || seenMsgs.has(message)) continue;
    seenMsgs.add(message);
    semantic_hints.push({ kind, message });
    if (semantic_hints.length >= 2) break;
  }

  return {
    needs_clarification: Boolean(parsed.needs_clarification),
    clarification_question: String(parsed.clarification_question || ''),
    sql: String(parsed.sql || ''),
    dialect: parsed.dialect === 'postgresql' ? 'postgresql' : 'ansi',
    used_terms: Array.isArray(parsed.used_terms) ? parsed.used_terms.map(String) : [],
    reasoning: String(parsed.reasoning || ''),
    semantic_hints: parsed.needs_clarification ? [] : semantic_hints,
  };
}

export async function summarizeQueryAnswer(params: {
  question: string;
  sql: string;
  rows: Record<string, unknown>[];
  maskedColumns: string[];
  appliedFilters: string[];
  truncated?: boolean;
  ontologyVersion?: string;
}): Promise<string> {
  const cfg = requireEffectiveConfig();
  const sampleRows = params.rows.slice(0, 30);
  const sampleTruncated = Boolean(params.truncated || params.rows.length > sampleRows.length);

  const res = await callChatCompletions({
    ...cfg,
    temperature: 0,
    messages: [
      {
        role: 'system',
        content: [
          '你是企业级本体智能问答助手。',
          '请根据提供的只读查询结果（已完成权限过滤与脱敏）用简洁、准确的中文直接回答用户问题。',
          '如果某些字段已脱敏（如 *** 或 138****8000）或存在行级过滤，请自然提醒用户；不要编造不存在的数字。',
          '若结果标记为已截断或仅展示前 30 行样本，请明确说明统计基于返回样本，不要当作全量总数。',
        ].join('\n'),
      },
      {
        role: 'user',
        content: [
          `用户问题：${params.question}`,
          params.ontologyVersion ? `本体版本：${params.ontologyVersion}` : '',
          `执行 SQL：${params.sql}`,
          params.maskedColumns.length ? `已脱敏字段：${params.maskedColumns.join(', ')}` : '',
          params.appliedFilters.length ? `行级过滤：${params.appliedFilters.join('；')}` : '',
          `返回行数：${params.rows.length}${sampleTruncated ? '（注意：结果已截断，以下仅含部分样本）' : ''}`,
          `数据样本（最多 30 行）：${JSON.stringify(sampleRows)}`,
        ]
          .filter(Boolean)
          .join('\n'),
      },
    ],
  });

  return res.text.replace(/<think>[\s\S]*?<\/think>/gi, '').trim() || '查询已完成，请查看下方结果明细。';
}

export async function enrichIntrospectedTerms(
  terms: Record<string, unknown>[]
): Promise<Record<string, unknown>[]> {
  if (terms.length === 0) return terms;
  const cfg = requireEffectiveConfig();
  const subset = terms.slice(0, 60).map((t) => ({
    id: String(t.id || ''),
    name: String(t.name || ''),
    type: String(t.type || 'attribute'),
    definition: String(t.definition || ''),
  }));

  const res = await callChatCompletions({
    ...cfg,
    expectJsonObject: true,
    messages: [
      {
        role: 'system',
        content: [
          '你是数据治理本体建模专家。请将数据库英文字段名和原始注释提炼成易懂的中文业务术语名称、简洁口径定义和 1-3 个常用检索别名。保持 id 完全不变。',
          '请只输出合法 JSON 对象，格式为：{"items": [{"id": string, "name": string, "definition": string, "aliases": string[]}]}',
        ].join('\n'),
      },
      {
        role: 'user',
        content: `待补全术语列表：\n${JSON.stringify(subset)}`,
      },
    ],
  });

  const jsonText = extractJsonText(res.text);
  const parsed = JSON.parse(jsonText) as
    | { items?: { id: string; name: string; definition: string; aliases: string[] }[] }
    | { id: string; name: string; definition: string; aliases: string[] }[];
  const enriched = Array.isArray(parsed) ? parsed : Array.isArray(parsed.items) ? parsed.items : [];

  const byId = new Map(enriched.map((e) => [e.id, e]));
  return terms.map((t) => {
    const match = byId.get(String(t.id || ''));
    if (!match) return t;
    const prevAliases = Array.isArray(t.aliases) ? t.aliases.map(String) : [];
    const mergedAliases = Array.from(new Set([...prevAliases, ...(match.aliases || [])]));
    return {
      ...t,
      name: match.name || t.name,
      definition: match.definition || t.definition,
      aliases: mergedAliases,
    };
  });
}

export type EvolutionCandidateFamily = 'terms' | 'mappings' | 'relations' | 'constraints';

export interface EvolutionCandidate {
  family: EvolutionCandidateFamily;
  operation: 'upsert';
  record: Record<string, unknown>;
  reason: string;
  evidence_trajectory_ids: string[];
}

export interface VerifiedEvolutionCandidate extends EvolutionCandidate {
  verdict: 'accept' | 'revise' | 'reject';
  confidence: number;
  critique: string;
}

const VALID_EVO_FAMILIES = new Set<EvolutionCandidateFamily>([
  'terms',
  'mappings',
  'relations',
  'constraints',
]);

function compactOntologyForAgent(
  ontology: {
    version: string;
    terms: Record<string, unknown>[];
    mappings: Record<string, unknown>[];
    relations: Record<string, unknown>[];
    constraints: Record<string, unknown>[];
  },
  queryText?: string
) {
  const subgraph = selectOntologySubgraph(ontology, {
    queryText,
    maxTerms: 80,
    maxMappings: 120,
    maxRelations: 60,
    maxConstraints: 60,
  });
  return {
    version: ontology.version,
    retrieval_strategy: subgraph.stats.strategy,
    selected_terms: subgraph.stats.selectedTerms,
    total_terms: subgraph.stats.totalTerms,
    terms: subgraph.terms.map((t) => ({
      id: t.id,
      name: t.name,
      type: t.type,
      canonical_table: t.canonical_table,
      source_tables: t.source_tables,
      definition: t.definition,
      aliases: t.aliases,
    })),
    mappings: subgraph.mappings.map((m) => ({
      id: m.id,
      term_id: m.term_id,
      table: m.table,
      column: m.column,
      data_type: m.data_type,
      grain: m.grain,
      agg: m.aggregation_semantics,
    })),
    relations: subgraph.relations.map((r) => ({
      id: r.id,
      source: r.source,
      type: r.relation_type,
      target: r.target,
      cardinality: r.cardinality,
      via_table: r.via_table,
      join_keys: r.join_keys,
      on: r.connection_condition,
    })),
    constraints: subgraph.constraints.map((c) => ({
      id: c.id,
      target: c.target,
      constraint_type: c.constraint_type || c.type,
      table: c.table,
      trigger_keywords: c.trigger_keywords,
      severity: c.severity,
      sql_filter: c.sql_filter,
      filter_ast: c.filter_ast,
      desc: c.description,
    })),
  };
}

export async function mineTrajectoryEvolutionRound(params: {
  round: number;
  totalRounds: number;
  ontology: {
    version: string;
    terms: Record<string, unknown>[];
    mappings: Record<string, unknown>[];
    relations: Record<string, unknown>[];
    constraints: Record<string, unknown>[];
  };
  trajectories: {
    id: string;
    question: string;
    sql: string;
    targetTables: string[];
    decision: string;
    httpStatus: number;
    summary: string;
  }[];
  previousFindings: string[];
}): Promise<{ summary: string; candidates: EvolutionCandidate[] }> {
  const cfg = requireEffectiveConfig();
  const compactTrj = params.trajectories.slice(0, 20).map((t) => ({
    id: t.id,
    q: t.question,
    sql: t.sql.slice(0, 300),
    tables: t.targetTables,
    status: t.decision,
    code: t.httpStatus,
    note: t.summary.slice(0, 150),
  }));

  const res = await callChatCompletions({
    ...cfg,
    timeoutSec: Math.max(cfg.timeoutSec, 120),
    maxTokens: 2048,
    expectJsonObject: true,
    messages: [
      {
        role: 'system',
        content: [
          '你是 EvoOntology 离线自进化系统的「挖掘 Agent（Miner）」。',
          `当前正在执行第 ${params.round}/${params.totalRounds} 轮演进挖掘。`,
          '请仔细分析历史查询轨迹中的高频提问别名、SQL 聚合口径、隐式 JOIN 关联关系、重复出现的 WHERE 业务过滤条件，以及失败/澄清/拦截原因。',
          '只提炼「当前本体中缺失或口径不完整」且有明确轨迹证据支撑的增量候选，严禁重复已有记录，严禁猜测无依据的表名或字段，严禁绕过 RBAC 权限限制。',
          '输出格式为严格合法的 JSON 对象（不要包含 Markdown）：',
          '{"summary": "本轮挖掘核心发现的简洁中文总结", "candidates": [{"family": "terms"|"mappings"|"relations"|"constraints", "operation": "upsert", "record": {"id": "...", ...}, "reason": "发现依据与业务价值", "evidence_trajectory_ids": ["trj_..."]}]}',
          '其中：',
          '- terms.record: {"id","name","type":"metric|entity|attribute","definition","scope","aliases":[]}',
          '- mappings.record: {"id","term_id","database_source","table","column","aggregation_semantics","grain"}',
          '- relations.record: {"id","source","relation_type","target","connection_condition","description"}',
          '- constraints.record: {"id","target","severity":"warning|strict","trigger_keywords":[],"description"}',
          '单轮最多输出 8 条高质量候选；如果轨迹没有新信息，candidates 返回空数组 []。',
        ].join('\n'),
      },
      {
        role: 'user',
        content: JSON.stringify({
          current_ontology: compactOntologyForAgent(
            params.ontology,
            compactTrj.map((t) => `${t.q} ${t.sql}`).join(' ')
          ),
          previous_round_findings: params.previousFindings.slice(-10),
          trajectories: compactTrj,
        }),
      },
    ],
  });

  const parsed = JSON.parse(extractJsonText(res.text)) as {
    summary?: string;
    candidates?: unknown[];
  };
  const validTrjIds = new Set(params.trajectories.map((t) => t.id));
  const rawList = Array.isArray(parsed.candidates) ? parsed.candidates : [];
  const candidates: EvolutionCandidate[] = [];

  for (const item of rawList.slice(0, 10)) {
    if (!item || typeof item !== 'object') continue;
    const c = item as Record<string, unknown>;
    const family = String(c.family || '') as EvolutionCandidateFamily;
    if (!VALID_EVO_FAMILIES.has(family)) continue;
    if (!c.record || typeof c.record !== 'object' || Array.isArray(c.record)) continue;
    const evidenceIds = Array.isArray(c.evidence_trajectory_ids)
      ? c.evidence_trajectory_ids.map(String).filter((id) => validTrjIds.has(id))
      : [];
    candidates.push({
      family,
      operation: 'upsert',
      record: c.record as Record<string, unknown>,
      reason: String(c.reason || '基于历史查询轨迹挖掘').slice(0, 400),
      evidence_trajectory_ids: evidenceIds,
    });
  }

  return {
    summary: String(parsed.summary || `第 ${params.round} 轮共提出 ${candidates.length} 条演进候选。`).slice(0, 400),
    candidates,
  };
}

export async function critiqueEvolutionCandidates(params: {
  round: number;
  ontology: {
    version: string;
    terms: Record<string, unknown>[];
    mappings: Record<string, unknown>[];
    relations: Record<string, unknown>[];
    constraints: Record<string, unknown>[];
  };
  candidates: EvolutionCandidate[];
  trajectories: {
    id: string;
    question: string;
    sql: string;
    decision: string;
    summary: string;
  }[];
}): Promise<{ summary: string; verified: VerifiedEvolutionCandidate[] }> {
  const cfg = requireEffectiveConfig();
  const res = await callChatCompletions({
    ...cfg,
    timeoutSec: Math.max(cfg.timeoutSec, 120),
    maxTokens: 2048,
    expectJsonObject: true,
    messages: [
      {
        role: 'system',
        content: [
          '你是 EvoOntology 离线自进化系统的「审校 Agent（Critic）」。',
          `请严格审查第 ${params.round} 轮挖掘 Agent 提交的候选本体变更。`,
          '审查标准：',
          '1. 证据充分性：必须能从引用的历史轨迹中找到支持依据（无依据或过度臆测直接 reject）；',
          '2. 一致性与去重：不能与当前已有本体矛盾或纯重复；',
          '3. 安全合规性：不能建议绕过权限策略、不能放开敏感字段限制；',
          '4. 如需小幅修正字段/措辞使之更准确，标记为 revise 并给出修订后的 record。',
          '请输出严格合法 JSON 对象：',
          '{"summary": "本轮审校结论简洁总结", "reviews": [{"index": 0, "verdict": "accept"|"revise"|"reject", "confidence": 0.0~1.0, "critique": "简洁中文理由", "revised_record": {...可选}}]}',
        ].join('\n'),
      },
      {
        role: 'user',
        content: JSON.stringify({
          current_ontology: compactOntologyForAgent(
            params.ontology,
            params.candidates.map((c) => `${c.family} ${c.reason} ${JSON.stringify(c.record)}`).join(' ')
          ),
          candidates: params.candidates.map((c, idx) => ({
            index: idx,
            family: c.family,
            record: c.record,
            reason: c.reason,
            evidence_trajectory_ids: c.evidence_trajectory_ids,
          })),
          trajectories: params.trajectories.slice(0, 20).map((t) => ({
            id: t.id,
            q: t.question,
            sql: t.sql.slice(0, 300),
            status: t.decision,
            note: t.summary.slice(0, 150),
          })),
        }),
      },
    ],
  });

  const parsed = JSON.parse(extractJsonText(res.text)) as {
    summary?: string;
    reviews?: {
      index?: number;
      verdict?: string;
      confidence?: number;
      critique?: string;
      revised_record?: Record<string, unknown>;
    }[];
  };

  const reviewByIdx = new Map<number, NonNullable<typeof parsed.reviews>[number]>();
  if (Array.isArray(parsed.reviews)) {
    for (const r of parsed.reviews) {
      if (typeof r.index === 'number') reviewByIdx.set(r.index, r);
    }
  }

  const verified: VerifiedEvolutionCandidate[] = params.candidates.map((c, idx) => {
    const rev = reviewByIdx.get(idx);
    const rawVerdict = String(rev?.verdict || 'reject').toLowerCase();
    const verdict: VerifiedEvolutionCandidate['verdict'] =
      rawVerdict === 'accept' ? 'accept' : rawVerdict === 'revise' ? 'revise' : 'reject';
    const rawConf = Number(rev?.confidence ?? (verdict === 'accept' ? 0.75 : 0.4));
    const confidence = Math.max(0, Math.min(Number.isFinite(rawConf) ? rawConf : 0.5, 1));
    const finalRecord =
      verdict === 'revise' && rev?.revised_record && typeof rev.revised_record === 'object'
        ? rev.revised_record
        : c.record;
    return {
      ...c,
      record: finalRecord,
      verdict,
      confidence,
      critique: String(rev?.critique || '审校模型未给出详细理由').slice(0, 300),
    };
  });

  return {
    summary: String(parsed.summary || `审校完成：共评审 ${verified.length} 条候选。`).slice(0, 400),
    verified,
  };
}

export interface OntologyAssistantRawChange {
  family: EvolutionCandidateFamily;
  operation: 'upsert' | 'delete';
  record: Record<string, unknown>;
  confidence: number;
  reason: string;
}

export async function assistOntologyDesign(params: {
  mode: 'auto' | 'build' | 'optimize';
  ontology: {
    version: string;
    terms: Record<string, unknown>[];
    mappings: Record<string, unknown>[];
    relations: Record<string, unknown>[];
    constraints: Record<string, unknown>[];
  };
  consistencyIssues: {
    code: string;
    severity: string;
    target?: string;
    message: string;
  }[];
  messages: { role: 'user' | 'assistant'; content: string }[];
  documentName?: string;
  documentText?: string;
}): Promise<{
  reply: string;
  summary: string;
  changes: OntologyAssistantRawChange[];
  truncatedDocument?: { originalChars: number; usedChars: number };
}> {
  const cfg = requireEffectiveConfig();
  const MAX_DOC_PROMPT_CHARS = 40_000;
  const MAX_DOC_RAG_CHARS = 6_000;
  const modeHint =
    params.mode === 'build'
      ? '当前模式为「构建本体」：请重点从用户需求对话或需求文档中抽取新的业务术语(terms)、物理映射(mappings)、实体关系(relations)与口径/隐私约束(constraints)。'
      : params.mode === 'optimize'
        ? '当前模式为「优化本体」：请重点结合当前本体结构与一致性校验问题，提出去重、补全定义/别名、修复悬空引用/关系断链、补齐敏感字段隐私约束等可执行的优化建议。'
        : '当前模式为「智能判断」：根据用户对话和附带文档自动决定是新建/补充本体，还是诊断优化现有本体。';

  const originalDocChars = params.documentText ? params.documentText.length : 0;
  const usedDocText = params.documentText
    ? params.documentText.slice(0, MAX_DOC_PROMPT_CHARS)
    : '';
  const truncatedDocument =
    originalDocChars > MAX_DOC_PROMPT_CHARS
      ? { originalChars: originalDocChars, usedChars: MAX_DOC_PROMPT_CHARS }
      : undefined;

  const docSection = usedDocText
    ? `\n\n【附带需求文档：${params.documentName || '未命名文档'}${truncatedDocument ? `（已截取前 ${MAX_DOC_PROMPT_CHARS}/${originalDocChars} 字符）` : ''}】\n${usedDocText}`
    : '';

  const recentHistory = params.messages.slice(-10).map((m) => ({
    role: m.role,
    content: String(m.content || '').slice(0, 3000),
  }));

  const ragQuery = [
    recentHistory.map((m) => m.content).join(' '),
    usedDocText.slice(0, MAX_DOC_RAG_CHARS),
  ]
    .filter(Boolean)
    .join(' ');
  const contextPayload = {
    mode: params.mode,
    current_ontology: compactOntologyForAgent(params.ontology, ragQuery),
    consistency_issues: params.consistencyIssues.slice(0, 30),
  };

  const res = await callChatCompletions({
    ...cfg,
    timeoutSec: Math.max(cfg.timeoutSec, 90),
    maxTokens: 2800,
    expectJsonObject: true,
    messages: [
      {
        role: 'system',
        content: [
          '你是 EvoOntology 企业本体建模与治理 AI 助手，嵌入在本体中心右侧边栏中。',
          '你的职责是基于自然语言对话或需求文档，帮助用户：',
          '1. 构建新本体（术语 terms、物理映射 mappings、关系 relations、约束 constraints）；',
          '2. 诊断并优化现有本体（消除重复映射、补全业务定义与别名、修复悬空引用与关系断链、补齐口径规则及敏感字段隐私约束）。',
          modeHint,
          '严格要求：',
          '- 只能操作当前已给出的授权本体视图；不得猜测或捏造用户未授权的内部表；',
          '- 安全合规：严禁建议删除或削弱隐私/安全约束，不得建议放开敏感字段访问；',
          '- 每条变更必须包含非空且稳定的 snake_case id（优化已有项时复用原 id），以及简洁中文 reason 和 0~1 的 confidence；',
          '- terms 字段建议：id, name, type(object|entity|property|metric|attribute|dimension|entity_key), canonical_table(对象类型必填如 public.orders), source_tables[](多表分片可选), definition, scope, aliases[]；',
          '- mappings 字段建议：id, term_id, table, column, data_type(可选), aggregation_semantics(可选), grain(可选)；',
          '- relations 字段建议：id, source(term_id), relation_type, target(term_id), cardinality(1:1|1:N|N:1|N:M), via_table(N:M 桥接表可选), join_keys([{source_table, source_column, target_table, target_column}]), connection_condition(兼容说明), description；',
          '- constraints 字段建议：id, target(term_id或留空global), constraint_type(business_filter|privacy|data_quality|security|domain_value), table(适用物理表), trigger_keywords[], severity(error|warn|info), scope, filter_ast(优先使用结构化 AST，如 {"kind":"compare","column":"is_deleted","operator":"=","value":0}), sql_filter(可选简单谓词，禁止分号/注释/子查询/函数), description；',
          '- 如果用户只是提问/咨询而不需要改动本体，changes 返回空数组 []；',
          '- 请仅输出严格合法的 JSON 对象，格式如下：',
          '{"reply": "面向用户的清晰中文回复（支持简明分段说明）", "summary": "一句话总结建议", "changes": [{"family": "terms"|"mappings"|"relations"|"constraints", "operation": "upsert"|"delete", "confidence": 0.0~1.0, "reason": "变更原因", "record": {"id": "...", ...}}]}',
        ].join('\n'),
      },
      {
        role: 'system',
        content: `当前本体上下文（已按调用方权限过滤）：\n${JSON.stringify(contextPayload)}`,
      },
      ...recentHistory.slice(0, -1),
      {
        role: 'user',
        content: `${recentHistory[recentHistory.length - 1]?.content || '请分析当前本体并给出建议'}${docSection}`,
      },
    ],
  });

  const parsed = JSON.parse(extractJsonText(res.text)) as {
    reply?: string;
    summary?: string;
    changes?: {
      family?: string;
      operation?: string;
      confidence?: number;
      reason?: string;
      record?: Record<string, unknown>;
    }[];
  };

  const changes: OntologyAssistantRawChange[] = [];
  if (Array.isArray(parsed.changes)) {
    for (const item of parsed.changes.slice(0, 20)) {
      const fam = String(item?.family || '').trim() as EvolutionCandidateFamily;
      if (!VALID_EVO_FAMILIES.has(fam)) continue;
      const op = item?.operation === 'delete' ? 'delete' : 'upsert';
      const rec =
        item?.record && typeof item.record === 'object' && !Array.isArray(item.record)
          ? { ...item.record }
          : null;
      if (!rec || !String(rec.id || '').trim()) continue;
      const rawConf = Number(item?.confidence ?? 0.75);
      const confidence = Math.max(
        0,
        Math.min(Number.isFinite(rawConf) ? rawConf : 0.75, 1)
      );
      changes.push({
        family: fam,
        operation: op,
        record: rec,
        confidence: Number(confidence.toFixed(2)),
        reason: String(item?.reason || 'AI 助手建议变更').slice(0, 300),
      });
    }
  }

  return {
    reply: String(parsed.reply || parsed.summary || '已完成分析，请查看以下建议变更。').slice(0, 6000),
    summary: String(parsed.summary || `生成 ${changes.length} 条本体变更建议`).slice(0, 300),
    changes,
    truncatedDocument,
  };
}


