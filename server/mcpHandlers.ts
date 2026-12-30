import {
  browseLocalSemantics,
  buildLocalFromSchema,
  checkLocalConsistency,
  commitLocalBundle,
  exportRawVersion,
  findLocalOntologyPaths,
  getLocalManifest,
  getLocalWorkspaceSnapshot,
  listLocalProposals,
  proposeLocalFromTrajectories,
  publishLocalProposal,
  reasonLocalOntology,
  rejectLocalProposal,
  resolveLocalSemantics,
  stageLocalProposal,
} from './evoWorkspace.ts';
import {
  buildPolicyBoundCacheKey,
  clampQueryBudget,
  sharedAboxCache,
} from './aboxCache.ts';
import { compileObjectProjection, type AboxProjectRequest } from './aboxProjector.ts';
import {
  computeTrajectoryStats,
  listEvolutionRuns,
  loadTrajectories,
  runOfflineEvolutionLoop,
} from './evolutionEngine.ts';
import type { RawSchemaBundleInput } from './constructionEngine.ts';
import { parseExternalOntology, type ExternalOntologyFormat } from './ontologyImporter.ts';
import { introspectPostgresSchema, isPgEnvConfigured } from './pgIntrospector.ts';
import { executeGuardedPostgresQuery } from './pgQueryExecutor.ts';
import { loadState, saveState, type ServerUserRecord } from './store.ts';
import { resolveTableDomain } from './semanticPolicy.ts';
import { ONTOLOGY_TABLES } from '../src/data/seed.ts';
import { evaluateMcpRequest } from '../src/engine/policyEngine.ts';
import {
  executeDeterministicMetricQuery,
  listAuthorizedMetrics,
  type MetricFilterInput,
} from './metricQuery.ts';
import type { AuditLogEntry, AuthMethod, DecisionStatus } from '../src/types/governance.ts';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface McpToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const USER_MCP_INSTRUCTIONS = [
  '你已接入 EvoOntology RBAC 本体语义与受控查询服务。为保证与 Web 管控台口径一致，请严格遵循以下流程：',
  '1. 若问题是核心指标统计，优先调用 list_metrics + query_metric（由服务端确定性编译 SQL，口径 100% 一致、零幻觉）。',
  '2. 否则先调用 browse_semantics 或 resolve_semantics 检索授权术语、物理映射（mappings）、关联关系（relations）与口径/隐私约束（constraints）。',
  '3. 涉及跨表关联或复杂口径/规则判断时，调用 reason_over_ontology 或 find_ontology_paths 获取最短授权连接路径、受影响约束与规则推理结果。',
  '4. 构造只读 SELECT SQL（禁止 SELECT *），严格遵循返回的所有 constraint 与 relation 连接条件；聚合统计（SUM/COUNT/AVG/GROUP BY）优先下推到 SQL 执行。',
  '5. 调用 query_metric 或 execute_sql 时务必同时传入用户的自然语言原问题（question 参数），以便审计与口径追溯。',
  '6. 总结答案时，请明确引用返回的 provenance 字段中的本体版本、行级过滤（applied_row_filters）、脱敏字段（masked_columns）及是否截断（truncated），不要编造未返回的数据。',
].join('\n');

export const USER_MCP_PROMPTS = [
  {
    name: 'ontology_grounded_qa',
    description:
      'Standard grounded Q&A SOP: resolve ontology semantics first, respect constraints/RLS/masking, pass question to execute_sql, and cite provenance.',
    arguments: [
      {
        name: 'question',
        description: 'User business question in natural language',
        required: true,
      },
    ],
  },
];

export const USER_MCP_TOOLS: McpToolDef[] = [
  {
    name: 'browse_semantics',
    description:
      'Search the permission-filtered ontology (with CJK bigram recall and automatic graph closure returning connected mappings, relations, and constraints).',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Keyword or business question phrase' },
        kind: {
          type: 'string',
          enum: ['term', 'mapping', 'relation', 'constraint', 'all'],
        },
        limit: { type: 'integer', minimum: 1, maximum: 24 },
      },
      required: ['query'],
    },
  },
  {
    name: 'resolve_semantics',
    description:
      'Resolve business concept mentions to authorized physical table/column mappings, join relations, and keyword-triggered constraints.',
    inputSchema: {
      type: 'object',
      properties: {
        mentions: {
          type: 'array',
          items: { type: 'string' },
          maxItems: 8,
        },
        context: { type: 'string' },
      },
      required: ['mentions'],
    },
  },
  {
    name: 'reason_over_ontology',
    description:
      'Run permission-filtered ontology reasoning (matched terms, triggered constraints with reasons, if-then rule inferences, optional BFS join paths, and consistency summary) with provenance.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Business question or phrase to reason over' },
        source: { type: 'string', description: 'Optional source concept/term for join pathfinding' },
        target: { type: 'string', description: 'Optional target concept/term for join pathfinding' },
        facts: {
          description: 'Optional list of facts or key-value object for if-then rule chaining',
        },
        include_consistency: { type: 'boolean', description: 'Include consistency check summary (default true)' },
        max_hops: { type: 'integer', minimum: 1, maximum: 6 },
        version: { type: 'string' },
      },
      required: ['query'],
    },
  },
  {
    name: 'check_consistency',
    description:
      'Run consistency validation on the caller permission-filtered ontology view (duplicates, dangling refs, self-loops, domain/range mismatch, inheritance cycles, contradictory constraints).',
    inputSchema: {
      type: 'object',
      properties: {
        version: { type: 'string' },
      },
    },
  },
  {
    name: 'find_ontology_paths',
    description:
      'Find shortest authorized join/semantic paths between two business concepts using BFS, returning join conditions and impacted constraints.',
    inputSchema: {
      type: 'object',
      properties: {
        source: { type: 'string', description: 'Source term id, name, or alias' },
        target: { type: 'string', description: 'Target term id, name, or alias' },
        max_hops: { type: 'integer', minimum: 1, maximum: 6 },
        version: { type: 'string' },
      },
      required: ['source', 'target'],
    },
  },
  {
    name: 'execute_sql',
    description:
      'Execute a validated read-only SELECT SQL query enforcing table/column ACL, masking, and row-level filtering. Always pass `question` and cite returned `provenance`.',
    inputSchema: {
      type: 'object',
      properties: {
        sql: { type: 'string', description: 'Read-only SELECT query with explicit column list' },
        question: {
          type: 'string',
          description: 'Optional natural-language business question that triggered this SQL query.',
        },
      },
      required: ['sql'],
    },
  },
  {
    name: 'list_metrics',
    description:
      'List authorized deterministic business metrics (id, name, table, aggregation, and visible dimensions) derived from the active ontology.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'query_metric',
    description:
      'Execute a deterministic metric query compiled server-side from the ontology (guarantees consistent calculation across Web console and MCP Agents). Prefer this over raw execute_sql for metric questions.',
    inputSchema: {
      type: 'object',
      properties: {
        metric_id: { type: 'string', description: 'Metric term id, name, or alias from list_metrics' },
        group_by: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional authorized dimension columns to group by',
        },
        filters: {
          type: 'array',
          description: 'Optional structured WHERE filters',
          items: {
            type: 'object',
            properties: {
              column: { type: 'string' },
              operator: { type: 'string', enum: ['=', '!=', 'IN', '>=', '<=', '>', '<'] },
              value: {},
            },
            required: ['column', 'operator', 'value'],
          },
        },
        time_grain: {
          type: 'string',
          enum: ['day', 'week', 'month', 'quarter', 'year'],
          description: 'Optional DATE_TRUNC grain if the metric defines a time_column',
        },
        limit: { type: 'integer', minimum: 1, maximum: 100 },
        question: { type: 'string', description: 'Original natural-language question for audit logs' },
      },
      required: ['metric_id'],
    },
  },
  {
    name: 'project_objects',
    description:
      'Execute or compile a mapping-driven object-level ABox projection (supports multi-hop traversal, N:M bridge tables, parameterized filters, declarative aggregates, and policy-version-bound caching). Prefer this over raw execute_sql.',
    inputSchema: {
      type: 'object',
      properties: {
        objectId: { type: 'string', description: 'Root business object id, name, or alias' },
        properties: { type: 'array', items: { type: 'string' } },
        filters: { type: 'array', items: { type: 'object' } },
        traverse: { type: 'array', items: { type: 'object' } },
        aggregates: { type: 'array', items: { type: 'object' } },
        groupBy: { type: 'array', items: { type: 'object' } },
        orderBy: { type: 'array', items: { type: 'object' } },
        limit: { type: 'integer', minimum: 1, maximum: 200 },
        execute: { type: 'boolean', description: 'If true and PG_ONTOLOGY_URL is configured, run read-only query' },
      },
      required: ['objectId'],
    },
  },
  {
    name: 'get_my_permissions',
    description:
      'Return the authenticated caller effective role, visible tables, column ACL, and row-level rules.',
    inputSchema: { type: 'object', properties: {} },
  },
];

export const ADMIN_MCP_TOOLS: McpToolDef[] = [
  {
    name: 'get_ontology_snapshot',
    description: 'Read the full ontology snapshot (active or specified version) and available versions.',
    inputSchema: {
      type: 'object',
      properties: {
        version: { type: 'string', description: 'Optional version tag, defaults to active version' },
      },
    },
  },
  {
    name: 'upsert_ontology_item',
    description:
      'Create or update an ontology term, mapping, relation, or constraint. Can publish immediately or stage as a pending proposal.',
    inputSchema: {
      type: 'object',
      properties: {
        family: { type: 'string', enum: ['terms', 'mappings', 'relations', 'constraints'] },
        record: {
          type: 'object',
          description: 'Ontology record object (must include non-empty id)',
        },
        reason: { type: 'string', description: 'Change rationale' },
        publish_immediately: {
          type: 'boolean',
          description: 'Default true: publish into a new version right away; false: stage for review',
        },
      },
      required: ['family', 'record'],
    },
  },
  {
    name: 'delete_ontology_item',
    description:
      'Remove an ontology item by family and id. Can publish immediately or stage as a pending deletion proposal.',
    inputSchema: {
      type: 'object',
      properties: {
        family: { type: 'string', enum: ['terms', 'mappings', 'relations', 'constraints'] },
        id: { type: 'string', description: 'Target record id to delete' },
        reason: { type: 'string' },
        publish_immediately: { type: 'boolean' },
      },
      required: ['family', 'id'],
    },
  },
  {
    name: 'list_evolution_proposals',
    description: 'List ontology evolution proposals (optionally filtered by status).',
    inputSchema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['pending', 'published', 'rejected', 'all'] },
      },
    },
  },
  {
    name: 'publish_evolution_proposal',
    description: 'Approve and publish a pending ontology proposal as a new active version.',
    inputSchema: {
      type: 'object',
      properties: {
        proposal_id: { type: 'string' },
      },
      required: ['proposal_id'],
    },
  },
  {
    name: 'reject_evolution_proposal',
    description: 'Reject a pending ontology proposal without modifying the active version.',
    inputSchema: {
      type: 'object',
      properties: {
        proposal_id: { type: 'string' },
      },
      required: ['proposal_id'],
    },
  },
  {
    name: 'import_ontology_bundle',
    description:
      'Parse an external ontology document (EvoOntology JSON, JSON-LD, OWL Turtle, YAML, dbt schema YAML, OpenAPI JSON, or CSV data dictionary) and optionally commit it as a new version.',
    inputSchema: {
      type: 'object',
      properties: {
        content: { type: 'string', description: 'Raw ontology file content (<= 2MB)' },
        format: {
          type: 'string',
          enum: ['auto', 'evo_json', 'json_ld', 'turtle', 'yaml', 'dbt_yaml', 'openapi_json', 'csv_dict'],
        },
        commit: { type: 'boolean', description: 'Default false (dry-run preview only)' },
      },
      required: ['content'],
    },
  },
  {
    name: 'introspect_postgres_schema',
    description:
      'Read-only scan of the server-configured PostgreSQL schema (PG_ONTOLOGY_URL) to generate terms, mappings, relations, and privacy constraints.',
    inputSchema: {
      type: 'object',
      properties: {
        schema: { type: 'string', description: 'PostgreSQL schema name, default public' },
        table_filter: { type: 'string', description: 'Optional substring filter for table names' },
        max_tables: { type: 'integer', minimum: 1, maximum: 80 },
        commit: { type: 'boolean', description: 'Default false (preview only)' },
      },
    },
  },
  {
    name: 'run_trajectory_evolution',
    description:
      'Trigger the multi-round Miner -> Critic offline ontology self-evolution loop over recorded query trajectories.',
    inputSchema: {
      type: 'object',
      properties: {
        rounds: { type: 'integer', minimum: 1, maximum: 5 },
        min_confidence: { type: 'number', minimum: 0.4, maximum: 0.95 },
        max_trajectories: { type: 'integer', minimum: 5, maximum: 120 },
        mode: { type: 'string', enum: ['stage_proposals', 'auto_publish'] },
      },
    },
  },
  {
    name: 'list_evolution_runs',
    description: 'Return trajectory library statistics and historical self-evolution run reports.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'build_from_schema',
    description:
      'Construct a confidence-annotated EvoOntology candidate bundle from raw schema metadata (tables/columns/PK/FK/NOT NULL/enum/samples). Defaults to mode="propose"; only mode="commit" directly creates a new version.',
    inputSchema: {
      type: 'object',
      properties: {
        schema_bundle: {
          type: 'object',
          description: 'Schema metadata bundle containing tables[] and optional foreign_keys[]',
        },
        mode: {
          type: 'string',
          enum: ['dry_run', 'propose', 'commit'],
          description: 'Default propose (stages proposals for approval)',
        },
        source_name: { type: 'string' },
        min_confidence: { type: 'number', minimum: 0, maximum: 1 },
      },
      required: ['schema_bundle'],
    },
  },
  {
    name: 'propose_evolution_from_trajectories',
    description:
      'Deterministically mine candidate terms, relations, and constraints from recorded query trajectories and validate them through the Validation Gate (works without an external LLM).',
    inputSchema: {
      type: 'object',
      properties: {
        min_occurrences: { type: 'integer', minimum: 1, maximum: 20 },
        stage: { type: 'boolean', description: 'Stage gate-passed candidates as proposals (default true)' },
      },
    },
  },
  {
    name: 'check_ontology_consistency',
    description: 'Run full consistency validation on the active or specified ontology version.',
    inputSchema: {
      type: 'object',
      properties: {
        version: { type: 'string' },
      },
    },
  },
];

function wrapToolResult(id: string | number | null | undefined, result: unknown, isError = false) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    result: {
      content: [{ type: 'text', text: JSON.stringify(result) }],
      isError,
    },
  };
}

function makeRpcError(id: string | number | null | undefined, code: number, message: string) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code, message },
  };
}

function appendMcpAuditLog(entry: {
  caller: ServerUserRecord;
  authMethod: AuthMethod;
  question: string;
  sql: string;
  targetTables: string[];
  delegationEnabled: boolean;
  decision: DecisionStatus;
  httpStatus: 200 | 403;
  returnedRows: number;
  summary: string;
}) {
  try {
    const state = loadState();
    const record: AuditLogEntry = {
      id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
      userName: entry.caller.name,
      delegationUid: entry.caller.delegationUid,
      role: entry.caller.role,
      authMethod: entry.authMethod,
      targetTables: entry.targetTables,
      question: entry.question,
      sql: entry.sql,
      delegationEnabled: entry.delegationEnabled,
      decision: entry.decision,
      httpStatus: entry.httpStatus,
      returnedRows: entry.returnedRows,
      summary: entry.summary,
      isBaseline: false,
    };
    state.auditLogs = [record, ...state.auditLogs].slice(0, 200);
    saveState(state);
  } catch {
    // Do not fail MCP response if audit persistence fails
  }
}

export async function handleUserMcpRpc(
  body: unknown,
  caller: ServerUserRecord,
  options: {
    hideDeniedColumns: boolean;
    disableSensitiveSamples: boolean;
    blockSelectStar: boolean;
    authMethod?: AuthMethod;
    enableJdbcDelegation?: boolean;
  }
) {
  const payload = (body && typeof body === 'object' ? body : {}) as JsonRpcRequest;
  const rpcId = payload.id;
  const method = String(payload.method || '');
  const params =
    payload.params && typeof payload.params === 'object' ? payload.params : {};

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: rpcId ?? null,
      result: {
        protocolVersion: String(params.protocolVersion || '2025-06-18'),
        capabilities: { tools: {}, prompts: {} },
        serverInfo: { name: 'evoontology-qa-mcp', version: '1.1.0' },
        instructions: USER_MCP_INSTRUCTIONS,
      },
    };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id: rpcId ?? null, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: rpcId ?? null, result: { tools: USER_MCP_TOOLS } };
  }
  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id: rpcId ?? null, result: { prompts: USER_MCP_PROMPTS } };
  }
  if (method === 'prompts/get') {
    const promptName = String(params.name || '');
    const promptArgs =
      params.arguments && typeof params.arguments === 'object'
        ? (params.arguments as Record<string, unknown>)
        : {};
    if (promptName !== 'ontology_grounded_qa') {
      return makeRpcError(rpcId, -32602, `Unknown prompt: ${promptName}`);
    }
    const q = String(promptArgs.question || '').trim() || '<用户问题>';
    return {
      jsonrpc: '2.0',
      id: rpcId ?? null,
      result: {
        description: USER_MCP_PROMPTS[0].description,
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `${USER_MCP_INSTRUCTIONS}\n\n当前用户问题：${q}`,
            },
          },
        ],
      },
    };
  }
  if (method !== 'tools/call') {
    return makeRpcError(rpcId, -32601, `Method not found: ${method}`);
  }

  const name = String(params.name || '');
  const args =
    params.arguments && typeof params.arguments === 'object'
      ? (params.arguments as Record<string, unknown>)
      : {};

  try {
    if (name === 'browse_semantics') {
      const result = browseLocalSemantics(String(args.query || ''), caller, options, {
        kind: typeof args.kind === 'string' ? args.kind : 'all',
        limit: Number(args.limit || 12),
      });
      return wrapToolResult(rpcId, result);
    }
    if (name === 'resolve_semantics') {
      const mentions = Array.isArray(args.mentions) ? args.mentions.map(String) : [];
      const result = resolveLocalSemantics(mentions, caller, options, {
        context: typeof args.context === 'string' ? args.context : '',
      });
      return wrapToolResult(rpcId, result);
    }
    if (name === 'reason_over_ontology') {
      const result = reasonLocalOntology(String(args.query || ''), caller, options, {
        source: typeof args.source === 'string' ? args.source : undefined,
        target: typeof args.target === 'string' ? args.target : undefined,
        facts:
          Array.isArray(args.facts) || (args.facts && typeof args.facts === 'object')
            ? (args.facts as string[] | Record<string, unknown>)
            : undefined,
        includeConsistency: args.include_consistency !== false,
        maxHops: args.max_hops !== undefined ? Number(args.max_hops) : 4,
        version: typeof args.version === 'string' ? args.version : undefined,
      });
      return wrapToolResult(rpcId, result);
    }
    if (name === 'check_consistency') {
      const result = checkLocalConsistency(
        caller,
        options,
        typeof args.version === 'string' ? args.version : undefined
      );
      return wrapToolResult(rpcId, result);
    }
    if (name === 'find_ontology_paths') {
      const result = findLocalOntologyPaths(
        String(args.source || ''),
        String(args.target || ''),
        caller,
        options,
        args.max_hops !== undefined ? Number(args.max_hops) : 4,
        typeof args.version === 'string' ? args.version : undefined
      );
      return wrapToolResult(rpcId, result);
    }
    if (name === 'list_metrics') {
      const result = listAuthorizedMetrics(caller, options);
      return wrapToolResult(rpcId, result);
    }
    if (name === 'query_metric') {
      const res = await executeDeterministicMetricQuery(
        {
          metric_id: String(args.metric_id || ''),
          group_by: Array.isArray(args.group_by) ? args.group_by.map(String) : undefined,
          filters: Array.isArray(args.filters)
            ? (args.filters as MetricFilterInput[])
            : undefined,
          time_grain:
            typeof args.time_grain === 'string' &&
            ['day', 'week', 'month', 'quarter', 'year'].includes(args.time_grain)
              ? (args.time_grain as 'day' | 'week' | 'month' | 'quarter' | 'year')
              : undefined,
          limit: args.limit !== undefined ? Number(args.limit) : undefined,
          question: typeof args.question === 'string' ? args.question : undefined,
        },
        caller,
        options
      );
      return wrapToolResult(rpcId, res);
    }
    if (name === 'execute_sql') {
      const sql = String(args.sql || '').trim();
      const question = String(args.question || '').trim() || 'MCP execute_sql 调用';
      const authMethod: AuthMethod = options.authMethod || 'mcp_oauth_bearer';
      const delegationEnabled = options.enableJdbcDelegation !== false;
      if (!sql) {
        return wrapToolResult(rpcId, { error: 'sql 参数不能为空' }, true);
      }

      const ontologyVersion = (() => {
        try {
          return getLocalManifest(caller, options).version;
        } catch {
          return 'unknown';
        }
      })();
      const sqlLow = sql.toLowerCase();
      const isBaselineTableQuery = ONTOLOGY_TABLES.some(
        (t) =>
          sqlLow.includes(t.tableName.toLowerCase()) ||
          sqlLow.includes(t.fullName.toLowerCase())
      );

      // Align with web console `/api/ai/ask`: evaluate built-in demo tables locally
      if (isBaselineTableQuery) {
        const state = loadState();
        const trace = evaluateMcpRequest({
          user: caller,
          authMethod,
          question,
          sql,
          tables: ONTOLOGY_TABLES,
          options: {
            ...state.simulatorOptions,
            enableMetadataPrefilter: options.hideDeniedColumns,
            disableSensitiveSamples: options.disableSensitiveSamples,
            blockSelectStar: options.blockSelectStar,
            enableJdbcDelegation: delegationEnabled,
          },
        });
        appendMcpAuditLog({
          caller,
          authMethod,
          question,
          sql: trace.effectiveSql || sql,
          targetTables: trace.referencedTables,
          delegationEnabled: trace.delegationEnabled,
          decision: trace.decision,
          httpStatus: trace.httpStatus,
          returnedRows: trace.resultRows.length,
          summary: `MCP execute_sql (local_policy_engine) · ${trace.decisionReason}`,
        });
        if (trace.decision === 'deny') {
          return wrapToolResult(
            rpcId,
            {
              error: trace.decisionReason,
              status_code: 403,
              provenance: {
                ontology_version: ontologyVersion,
                execution_backend: 'local_policy_engine',
                row_count: 0,
                truncated: false,
                masked_columns: trace.maskedColumns,
                applied_row_filters: trace.appliedRowFilters,
                referenced_tables: trace.referencedTables,
              },
            },
            true
          );
        }
        return wrapToolResult(rpcId, {
          executed_sql: trace.effectiveSql,
          columns: trace.resultColumns,
          rows: trace.resultRows,
          row_count: trace.resultRows.length,
          masked_columns: trace.maskedColumns,
          applied_row_filters: trace.appliedRowFilters,
          referenced_tables: trace.referencedTables,
          truncated: false,
          provenance: {
            ontology_version: ontologyVersion,
            execution_backend: 'local_policy_engine',
            row_count: trace.resultRows.length,
            truncated: false,
            masked_columns: trace.maskedColumns,
            applied_row_filters: trace.appliedRowFilters,
            referenced_tables: trace.referencedTables,
          },
        });
      }

      if (!isPgEnvConfigured()) {
        const errMsg =
          '当前未配置 PG_ONTOLOGY_URL 或 EVO_GATEWAY_URL（Dataphin 网关），暂时无法执行物理库 SQL。';
        appendMcpAuditLog({
          caller,
          authMethod,
          question,
          sql,
          targetTables: [],
          delegationEnabled,
          decision: 'deny',
          httpStatus: 403,
          returnedRows: 0,
          summary: errMsg,
        });
        return wrapToolResult(
          rpcId,
          {
            error: errMsg,
            status_code: 503,
          },
          true
        );
      }
      try {
        const pgRes = await executeGuardedPostgresQuery(sql, caller, {
          blockSelectStar: options.blockSelectStar,
          maxRows: 100,
        });
        const isFiltered =
          pgRes.masked_columns.length > 0 || pgRes.applied_row_filters.length > 0;
        const details: string[] = [`MCP execute_sql · 返回 ${pgRes.row_count} 行`];
        if (pgRes.masked_columns.length > 0) {
          details.push(`脱敏列: ${pgRes.masked_columns.join(', ')}`);
        }
        if (pgRes.applied_row_filters.length > 0) {
          details.push(`行级过滤: ${pgRes.applied_row_filters.join('; ')}`);
        }
        if (pgRes.truncated) {
          details.push('结果已截断');
        }
        appendMcpAuditLog({
          caller,
          authMethod,
          question,
          sql: pgRes.executed_sql || sql,
          targetTables: pgRes.referenced_tables,
          delegationEnabled,
          decision: isFiltered ? 'filtered' : 'allow',
          httpStatus: 200,
          returnedRows: pgRes.row_count,
          summary: details.join(' · '),
        });
        return wrapToolResult(rpcId, {
          ...pgRes,
          provenance: {
            ontology_version: ontologyVersion,
            execution_backend: 'postgres_live',
            row_count: pgRes.row_count,
            truncated: pgRes.truncated,
            masked_columns: pgRes.masked_columns,
            applied_row_filters: pgRes.applied_row_filters,
            referenced_tables: pgRes.referenced_tables,
          },
        });
      } catch (pgErr) {
        const statusCode = (pgErr as Error & { status?: number }).status || 500;
        const errMsg = (pgErr as Error).message || '工具执行失败';
        appendMcpAuditLog({
          caller,
          authMethod,
          question,
          sql,
          targetTables: [],
          delegationEnabled,
          decision: statusCode === 403 ? 'deny' : 'filtered',
          httpStatus: statusCode === 403 ? 403 : 200,
          returnedRows: 0,
          summary: errMsg,
        });
        return wrapToolResult(
          rpcId,
          { error: errMsg, status_code: statusCode },
          true
        );
      }
    }
    if (name === 'get_my_permissions') {
      const allowedTables: string[] = [];
      const deniedTables: string[] = [];
      const columnAccess: Record<string, Record<string, string>> = {};
      const rowRules: Record<string, unknown> = {};
      const deniedDomains = Object.entries(caller.semanticPolicies?.domains || {})
        .filter(([, v]) => v === 'deny')
        .map(([k]) => k)
        .sort();
      const domainConfig = loadState().domainConfig;
      const deniedDomainSet = new Set(deniedDomains.map((d) => d.toLowerCase()));
      for (const [tblKey, pol] of Object.entries(caller.policies || {})) {
        const effDomain = resolveTableDomain(tblKey, domainConfig, tblKey).domain.toLowerCase();
        if (caller.role === 'admin' || (pol?.visible && !deniedDomainSet.has(effDomain))) {
          allowedTables.push(tblKey);
        } else {
          deniedTables.push(tblKey);
        }
        columnAccess[tblKey] = { ...(pol?.columns || {}) };
        if (pol?.rowRule) rowRules[tblKey] = pol.rowRule;
      }
      return wrapToolResult(rpcId, {
        user_id: caller.id,
        delegation_uid: caller.delegationUid,
        role: caller.role,
        semantic_policies: {
          domains: caller.semanticPolicies?.domains || {},
          entities: caller.semanticPolicies?.entities || {},
          relations: caller.semanticPolicies?.relations || {},
        },
        allowed_tables: allowedTables.sort(),
        denied_tables: deniedTables.sort(),
        column_access: columnAccess,
        row_rules: rowRules,
        is_admin_bypass: caller.role === 'admin',
      });
    }
    if (name === 'project_objects') {
      const reqPayload = args as unknown as AboxProjectRequest & { execute?: boolean };
      const objectId = String(reqPayload.objectId || '').trim();
      if (!objectId) {
        return wrapToolResult(rpcId, { error: 'objectId is required', status_code: 400 }, true);
      }
      const state = loadState();
      const policyVersion = state.policyVersion || 'p0';
      const snap = getLocalWorkspaceSnapshot(caller, options);
      const rawVer = exportRawVersion(snap.version);
      const budget = clampQueryBudget(reqPayload.budget);
      const compiled = compileObjectProjection(
        {
          terms: snap.terms,
          mappings: snap.mappings,
          relations: snap.relations,
          constraints: snap.constraints,
        },
        { ...reqPayload, objectId, budget, dialect: reqPayload.dialect || 'postgres' },
        { rawConstraints: rawVer.constraints }
      );
      const { key: cacheKey, scope: cacheScope } = buildPolicyBoundCacheKey({
        userId: caller.id,
        role: caller.role,
        policyVersion,
        ontologyVersion: snap.version,
        requestPayload: {
          objectId,
          properties: reqPayload.properties || [],
          filters: reqPayload.filters || [],
          traverse: reqPayload.traverse || [],
          aggregates: reqPayload.aggregates || [],
          groupBy: reqPayload.groupBy || [],
          orderBy: reqPayload.orderBy || [],
          limit: compiled.limit,
        },
      });
      if (reqPayload.execute && isPgEnvConfigured()) {
        const cached = sharedAboxCache.get(cacheKey);
        if (cached) {
          return wrapToolResult(rpcId, {
            ...(cached as Record<string, unknown>),
            cache: { hit: true, scope: cacheScope, policy_version: policyVersion, ontology_version: snap.version },
          });
        }
        const pgRes = await executeGuardedPostgresQuery(compiled.guardSql, caller, {
          blockSelectStar: options.blockSelectStar,
          maxRows: compiled.limit,
          baseParams: compiled.guardParams,
          trustedConstraints: compiled.appliedConstraints,
        });
        const payload = {
          mode: 'execute',
          dry_run: false,
          version: snap.version,
          policy_version: policyVersion,
          projection: compiled,
          result: pgRes,
        };
        sharedAboxCache.set(cacheKey, payload, {
          policyVersion,
          ontologyVersion: snap.version,
          ttlMs: budget.ttlMs,
        });
        return wrapToolResult(rpcId, {
          ...payload,
          cache: { hit: false, scope: cacheScope, policy_version: policyVersion, ontology_version: snap.version },
        });
      }
      return wrapToolResult(rpcId, {
        mode: 'compile',
        dry_run: true,
        version: snap.version,
        policy_version: policyVersion,
        projection: compiled,
        cache: { hit: false, scope: cacheScope, policy_version: policyVersion, ontology_version: snap.version },
      });
    }
    return wrapToolResult(rpcId, { error: `Unknown tool: ${name}` }, true);
  } catch (err) {
    const statusCode = (err as Error & { status?: number }).status || 500;
    return wrapToolResult(
      rpcId,
      { error: (err as Error).message || '工具执行失败', status_code: statusCode },
      true
    );
  }
}

export async function handleAdminMcpRpc(
  body: unknown,
  caller: ServerUserRecord
) {
  if (caller.role !== 'admin') {
    return makeRpcError(null, -32003, '仅管理员（admin）允许访问本体治理与自进化 MCP。');
  }

  const payload = (body && typeof body === 'object' ? body : {}) as JsonRpcRequest;
  const rpcId = payload.id;
  const method = String(payload.method || '');
  const params =
    payload.params && typeof payload.params === 'object' ? payload.params : {};

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: rpcId ?? null,
      result: {
        protocolVersion: String(params.protocolVersion || '2025-06-18'),
        capabilities: { tools: {} },
        serverInfo: { name: 'evoontology-admin-mcp', version: '1.0.0' },
      },
    };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id: rpcId ?? null, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: rpcId ?? null, result: { tools: ADMIN_MCP_TOOLS } };
  }
  if (method !== 'tools/call') {
    return makeRpcError(rpcId, -32601, `Method not found: ${method}`);
  }

  const name = String(params.name || '');
  const args =
    params.arguments && typeof params.arguments === 'object'
      ? (params.arguments as Record<string, unknown>)
      : {};

  try {
    if (name === 'get_ontology_snapshot') {
      const version = typeof args.version === 'string' && args.version.trim() ? args.version.trim() : undefined;
      const raw = exportRawVersion(version);
      const manifest = getLocalManifest(caller, {
        hideDeniedColumns: false,
        disableSensitiveSamples: false,
      });
      return wrapToolResult(rpcId, {
        ...raw,
        available_versions: manifest.available_versions,
        counts: {
          terms: raw.terms.length,
          mappings: raw.mappings.length,
          relations: raw.relations.length,
          constraints: raw.constraints.length,
          evidence: raw.evidence.length,
        },
      });
    }

    if (name === 'upsert_ontology_item') {
      const family = String(args.family || '');
      const record =
        args.record && typeof args.record === 'object' && !Array.isArray(args.record)
          ? (args.record as Record<string, unknown>)
          : null;
      if (!record || !String(record.id || '').trim()) {
        return wrapToolResult(rpcId, { error: 'record 对象必须包含非空的 id 字段' }, true);
      }
      const staged = stageLocalProposal(caller, {
        family,
        operation: 'upsert',
        record,
        reason: typeof args.reason === 'string' ? args.reason : '管理员 MCP 更新本体',
      });
      const publishNow = args.publish_immediately !== false;
      if (publishNow) {
        const published = publishLocalProposal(staged.id, caller.delegationUid);
        return wrapToolResult(rpcId, { mode: 'published', proposal: published });
      }
      return wrapToolResult(rpcId, { mode: 'staged', proposal: staged });
    }

    if (name === 'delete_ontology_item') {
      const family = String(args.family || '');
      const id = String(args.id || '').trim();
      if (!id) {
        return wrapToolResult(rpcId, { error: 'id 不能为空' }, true);
      }
      const staged = stageLocalProposal(caller, {
        family,
        operation: 'delete',
        record: { id },
        reason: typeof args.reason === 'string' ? args.reason : '管理员 MCP 删除本体项',
      });
      const publishNow = args.publish_immediately !== false;
      if (publishNow) {
        const published = publishLocalProposal(staged.id, caller.delegationUid);
        return wrapToolResult(rpcId, { mode: 'published', proposal: published });
      }
      return wrapToolResult(rpcId, { mode: 'staged', proposal: staged });
    }

    if (name === 'list_evolution_proposals') {
      const statusFilter = String(args.status || 'all');
      const all = listLocalProposals();
      const filtered =
        statusFilter === 'all' ? all : all.filter((p) => p.status === statusFilter);
      return wrapToolResult(rpcId, { total: filtered.length, proposals: filtered });
    }

    if (name === 'publish_evolution_proposal') {
      const proposalId = String(args.proposal_id || '').trim();
      const published = publishLocalProposal(proposalId, caller.delegationUid);
      return wrapToolResult(rpcId, { proposal: published });
    }

    if (name === 'reject_evolution_proposal') {
      const proposalId = String(args.proposal_id || '').trim();
      const rejected = rejectLocalProposal(proposalId, caller.delegationUid);
      return wrapToolResult(rpcId, { proposal: rejected });
    }

    if (name === 'import_ontology_bundle') {
      const content = String(args.content || '');
      const format = (typeof args.format === 'string' ? args.format : 'auto') as ExternalOntologyFormat;
      const bundle = parseExternalOntology(content, format);
      const totalItems =
        bundle.terms.length +
        bundle.mappings.length +
        bundle.relations.length +
        bundle.constraints.length;
      const committed =
        Boolean(args.commit) && totalItems > 0
          ? commitLocalBundle(bundle, caller.delegationUid)
          : null;
      return wrapToolResult(rpcId, { bundle, committed });
    }

    if (name === 'introspect_postgres_schema') {
      if (!isPgEnvConfigured()) {
        return wrapToolResult(
          rpcId,
          { error: '服务端未配置 PG_ONTOLOGY_URL，无法执行 PostgreSQL 只读探查。' },
          true
        );
      }
      // Strictly use server env PG_ONTOLOGY_URL (never accept arbitrary host/credentials via MCP)
      const bundle = await introspectPostgresSchema({
        useEnv: true,
        schema: typeof args.schema === 'string' && args.schema.trim() ? args.schema.trim() : 'public',
        tableFilter: typeof args.table_filter === 'string' ? args.table_filter : '',
        maxTables: Number(args.max_tables || 30),
      });
      const committed =
        Boolean(args.commit) && bundle.tables_scanned > 0
          ? commitLocalBundle(bundle, caller.delegationUid)
          : null;
      return wrapToolResult(rpcId, { bundle, committed });
    }

    if (name === 'run_trajectory_evolution') {
      const run = await runOfflineEvolutionLoop({
        adminUser: caller,
        rounds: Number(args.rounds || 2),
        minConfidence: Number(args.min_confidence ?? 0.7),
        maxTrajectories: Number(args.max_trajectories || 40),
        mode: args.mode === 'auto_publish' ? 'auto_publish' : 'stage_proposals',
      });
      return wrapToolResult(rpcId, { run });
    }

    if (name === 'list_evolution_runs') {
      return wrapToolResult(rpcId, {
        trajectory_stats: computeTrajectoryStats(),
        runs: listEvolutionRuns(),
      });
    }

    if (name === 'build_from_schema') {
      const schemaBundle =
        args.schema_bundle && typeof args.schema_bundle === 'object'
          ? (args.schema_bundle as RawSchemaBundleInput)
          : null;
      if (!schemaBundle) {
        return wrapToolResult(rpcId, { error: 'schema_bundle 不能为空' }, true);
      }
      const mode =
        args.mode === 'commit' || args.mode === 'dry_run' ? args.mode : 'propose';
      const result = buildLocalFromSchema(schemaBundle, caller, {
        mode,
        sourceName: typeof args.source_name === 'string' ? args.source_name : undefined,
        minConfidence:
          args.min_confidence !== undefined ? Number(args.min_confidence) : undefined,
      });
      return wrapToolResult(rpcId, result);
    }

    if (name === 'propose_evolution_from_trajectories') {
      const result = proposeLocalFromTrajectories(
        caller,
        loadTrajectories(),
        args.min_occurrences !== undefined ? Number(args.min_occurrences) : 2,
        args.stage !== false
      );
      return wrapToolResult(rpcId, result);
    }

    if (name === 'check_ontology_consistency') {
      const result = checkLocalConsistency(
        caller,
        { hideDeniedColumns: false, disableSensitiveSamples: false },
        typeof args.version === 'string' ? args.version : undefined
      );
      return wrapToolResult(rpcId, result);
    }

    return wrapToolResult(rpcId, { error: `Unknown admin tool: ${name}` }, true);
  } catch (err) {
    const statusCode = (err as Error & { status?: number }).status || 500;
    return wrapToolResult(
      rpcId,
      { error: (err as Error).message || '管理员 MCP 工具执行失败', status_code: statusCode },
      true
    );
  }
}
