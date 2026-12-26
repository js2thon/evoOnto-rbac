import { GoogleGenAI } from '@google/genai';

const MODEL = 'gemini-helium';

function getAiClient(): GoogleGenAI {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    const err = new Error(
      '未配置 GEMINI_API_KEY，请在环境变量或 Settings > Secrets 中配置后再使用智能问答与 AI 语义补全。'
    ) as Error & { status?: number };
    err.status = 503;
    throw err;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

export function isGeminiConfigured(): boolean {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  return Boolean(apiKey && apiKey !== 'MY_GEMINI_API_KEY');
}

export interface GeneratedSqlPlan {
  needs_clarification: boolean;
  clarification_question: string;
  sql: string;
  dialect: 'postgresql' | 'ansi';
  used_terms: string[];
  reasoning: string;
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
  const ai = getAiClient();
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

  const interaction = await ai.interactions.create({
    model: MODEL,
    store: false,
    system_instruction: [
      '你是企业级本体数据问答 SQL 规划器。',
      '严格只使用上下文中提供的「当前用户已授权本体与表结构」，绝对不要编造表名、字段名或无权访问的敏感字段。',
      '必须生成单条只读 SELECT SQL，禁止使用 SELECT *，必须显式列出字段名。',
      '如果上下文中的授权本体不足以回答用户问题（例如没有相关表或字段），请将 needs_clarification 设为 true，留空 sql，并用简洁中文说明缺少什么或权限受限。',
      '所有说明请使用简洁中文。',
    ].join('\n'),
    input: `【当前用户可见本体上下文】\n${compactContext}\n\n【用户问题】\n${params.question}`,
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'object',
        properties: {
          needs_clarification: { type: 'boolean' },
          clarification_question: { type: 'string' },
          sql: { type: 'string' },
          dialect: { type: 'string', enum: ['postgresql', 'ansi'] },
          used_terms: { type: 'array', items: { type: 'string' } },
          reasoning: { type: 'string' },
        },
        required: [
          'needs_clarification',
          'clarification_question',
          'sql',
          'dialect',
          'used_terms',
          'reasoning',
        ],
      },
    },
  });

  const text = interaction.output_text?.trim();
  if (!text) {
    throw new Error('模型未返回有效规划结果。');
  }
  return JSON.parse(text) as GeneratedSqlPlan;
}

export async function summarizeQueryAnswer(params: {
  question: string;
  sql: string;
  rows: Record<string, unknown>[];
  maskedColumns: string[];
  appliedFilters: string[];
}): Promise<string> {
  const ai = getAiClient();
  const sampleRows = params.rows.slice(0, 30);

  const interaction = await ai.interactions.create({
    model: MODEL,
    store: false,
    system_instruction: [
      '你是企业级本体智能问答助手。',
      '请根据提供的只读查询结果（已完成权限过滤与脱敏）用简洁、准确的中文直接回答用户问题。',
      '如果某些字段已脱敏（如 *** 或 138****8000）或存在行级过滤，请自然提醒用户；不要编造不存在的数字。',
    ].join('\n'),
    input: [
      `用户问题：${params.question}`,
      `执行 SQL：${params.sql}`,
      params.maskedColumns.length ? `已脱敏字段：${params.maskedColumns.join(', ')}` : '',
      params.appliedFilters.length ? `行级过滤：${params.appliedFilters.join('；')}` : '',
      `返回行数：${params.rows.length}`,
      `数据样本（最多 30 行）：${JSON.stringify(sampleRows)}`,
    ]
      .filter(Boolean)
      .join('\n'),
  });

  return interaction.output_text?.trim() || '查询已完成，请查看下方结果明细。';
}

export async function enrichIntrospectedTerms(
  terms: Record<string, unknown>[]
): Promise<Record<string, unknown>[]> {
  if (terms.length === 0) return terms;
  const ai = getAiClient();
  const subset = terms.slice(0, 60).map((t) => ({
    id: String(t.id || ''),
    name: String(t.name || ''),
    type: String(t.type || 'attribute'),
    definition: String(t.definition || ''),
  }));

  const interaction = await ai.interactions.create({
    model: MODEL,
    store: false,
    system_instruction:
      '你是数据治理本体建模专家。请将数据库英文字段名和原始注释提炼成易懂的中文业务术语名称、简洁口径定义和 1-3 个常用检索别名。保持 id 完全不变。',
    input: `待补全术语列表：\n${JSON.stringify(subset)}`,
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            id: { type: 'string' },
            name: { type: 'string' },
            definition: { type: 'string' },
            aliases: { type: 'array', items: { type: 'string' } },
          },
          required: ['id', 'name', 'definition', 'aliases'],
        },
      },
    },
  });

  const text = interaction.output_text?.trim();
  if (!text) return terms;
  const enriched = JSON.parse(text) as {
    id: string;
    name: string;
    definition: string;
    aliases: string[];
  }[];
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
