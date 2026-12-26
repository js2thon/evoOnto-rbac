import net from 'net';
import { loadState } from './store.ts';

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

export interface GeneratedSqlPlan {
  needs_clarification: boolean;
  clarification_question: string;
  sql: string;
  dialect: 'postgresql' | 'ansi';
  used_terms: string[];
  reasoning: string;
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
      timeoutSec: Math.max(5, Math.min(Number(saved.timeoutSec || 30), 120)),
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
    timeoutSec: Math.max(5, Math.min(Number(saved.timeoutSec || 30), 120)),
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

    const resp = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(params.timeoutSec * 1000),
    });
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
        desc: c.description,
      })),
      authorized_tables: params.extraTables.slice(0, 30),
    },
    null,
    2
  );

  const res = await callChatCompletions({
    ...cfg,
    expectJsonObject: true,
    messages: [
      {
        role: 'system',
        content: [
          '你是企业级本体数据问答 SQL 规划器。',
          '严格只使用上下文中提供的「当前用户已授权本体与表结构」，绝对不要编造表名、字段名或无权访问的敏感字段。',
          '必须生成单条只读 SELECT SQL，禁止使用 SELECT *，必须显式列出字段名。',
          '如果上下文中的授权本体不足以回答用户问题（例如没有相关表或字段），请将 needs_clarification 设为 true，留空 sql，并用简洁中文说明缺少什么或权限受限。',
          '请只输出一个合法 JSON 对象（不要包含 Markdown 或多余解释），包含以下字段：',
          '{"needs_clarification": boolean, "clarification_question": string, "sql": string, "dialect": "postgresql" | "ansi", "used_terms": string[], "reasoning": string}',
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
  return {
    needs_clarification: Boolean(parsed.needs_clarification),
    clarification_question: String(parsed.clarification_question || ''),
    sql: String(parsed.sql || ''),
    dialect: parsed.dialect === 'postgresql' ? 'postgresql' : 'ansi',
    used_terms: Array.isArray(parsed.used_terms) ? parsed.used_terms.map(String) : [],
    reasoning: String(parsed.reasoning || ''),
  };
}

export async function summarizeQueryAnswer(params: {
  question: string;
  sql: string;
  rows: Record<string, unknown>[];
  maskedColumns: string[];
  appliedFilters: string[];
}): Promise<string> {
  const cfg = requireEffectiveConfig();
  const sampleRows = params.rows.slice(0, 30);

  const res = await callChatCompletions({
    ...cfg,
    messages: [
      {
        role: 'system',
        content: [
          '你是企业级本体智能问答助手。',
          '请根据提供的只读查询结果（已完成权限过滤与脱敏）用简洁、准确的中文直接回答用户问题。',
          '如果某些字段已脱敏（如 *** 或 138****8000）或存在行级过滤，请自然提醒用户；不要编造不存在的数字。',
        ].join('\n'),
      },
      {
        role: 'user',
        content: [
          `用户问题：${params.question}`,
          `执行 SQL：${params.sql}`,
          params.maskedColumns.length ? `已脱敏字段：${params.maskedColumns.join(', ')}` : '',
          params.appliedFilters.length ? `行级过滤：${params.appliedFilters.join('；')}` : '',
          `返回行数：${params.rows.length}`,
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
