import type {
  AuditLogEntry,
  AutoOntologyRole,
  DataphinAccountType,
  DomainConfig,
  EvaluationTrace,
  OntologyTableDef,
  RowPredicateRule,
  SemanticPolicies,
  SimulatorOptions,
  TablePolicy,
  UserProfile,
} from '../types/governance';

export interface AuthUser extends UserProfile {
  source: 'local' | 'sso';
  banned: boolean;
  createdAt?: string;
}

export interface AuthStatus {
  adminInitialized: boolean;
  envAdminActive: boolean;
  ssoEnabled: boolean;
  ssoProviderName: string;
  ssoConfigured: boolean;
  ssoClientSecretSet: boolean;
  autoOntologyBackendConfigured: boolean;
  dataphinJdbcEnvConfigured: boolean;
}

export interface SsoGroupRoleMapping {
  group: string;
  role: AutoOntologyRole;
}

export interface SsoProviderConfig {
  id: string;
  name: string;
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  redirectUri: string;
  scopes: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  accountType: DataphinAccountType;
  delegationClaim: string;
  emailClaim: string;
  nameClaim: string;
  groupsClaim: string;
  defaultRole: AutoOntologyRole;
  groupRoleMappings: SsoGroupRoleMapping[];
  updatedAt: string;
}

export type ApiTokenScope =
  | 'semantics:read'
  | 'sql:execute'
  | 'metrics:read'
  | 'ontology:propose';

export interface ApiTokenMeta {
  id: string;
  name: string;
  prefix: string;
  ownerId: string;
  ownerName: string;
  ownerRole: AutoOntologyRole;
  scopes?: ApiTokenScope[];
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  rotatedFromId?: string | null;
}

export interface PolicyVersionSummary {
  versionId: string;
  label: string;
  createdAt: string;
  createdBy: string;
  reason: string;
  userCount: number;
}

export interface PolicyChangeLogItem {
  id: string;
  timestamp: string;
  actorId: string;
  actorName: string;
  targetType: string;
  targetId: string;
  policyVersion: string;
  summary: string;
}

export interface PolicyPreviewResult {
  decision: 'allow' | 'filtered' | 'deny';
  reason_code?: string;
  policy_version?: string;
  engine?: string;
  effective_sql?: string;
  referenced_tables?: string[];
  masked_columns?: string[];
  projection_masks?: {
    outputColumn: string;
    sourceTable: string;
    sourceColumn: string;
    mode: 'mask' | 'deny';
    isDerived: boolean;
  }[];
  applied_row_filters?: string[];
  enforce_rls?: boolean;
  default_column_policy?: 'deny' | 'mask' | 'allow';
  error?: string;
}

export interface FilteredCatalogTable {
  id: string;
  fullName: string;
  displayName: string;
  domain: string;
  description: string;
  terms: string[];
  columns: {
    name: string;
    label: string;
    type: string;
    sensitive: boolean;
    access: 'allow' | 'mask';
    description: string;
    sampleValues: string[];
  }[];
  hiddenColumnCount: number;
  rowRule: RowPredicateRule | null;
}

let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null) {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

async function requestJson<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init.headers as Record<string, string>) || {}),
  };
  if (inMemoryToken) {
    headers.Authorization = `Bearer ${inMemoryToken}`;
  }
  const resp = await fetch(url, { ...init, headers });
  const data = (await resp.json().catch(() => ({}))) as T & {
    error?: string;
    detail?: string | { msg?: string }[];
  };
  if (!resp.ok) {
    let detailMsg = '';
    if (typeof data.detail === 'string') {
      detailMsg = data.detail;
    } else if (Array.isArray(data.detail) && data.detail.length > 0) {
      detailMsg = data.detail
        .map((item) => item?.msg)
        .filter(Boolean)
        .join('；');
    }
    const err = new Error(
      data.error || detailMsg || `请求失败（HTTP ${resp.status}）`
    ) as Error & {
      status?: number;
      data?: T;
    };
    err.status = resp.status;
    err.data = data;
    throw err;
  }
  return data;
}

export const api = {
  authStatus: () => requestJson<AuthStatus>('/api/auth/status'),
  bootstrapAdmin: (payload: {
    email: string;
    password: string;
    name: string;
    delegationUid: string;
  }) =>
    requestJson<{ token: string; user: AuthUser }>('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  login: (email: string, password: string) =>
    requestJson<{ token: string; user: AuthUser }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  logout: () => requestJson<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  me: () =>
    requestJson<{ user: AuthUser; authMethod: string; isApiToken: boolean }>('/api/auth/me'),

  getSsoConfig: () =>
    requestJson<{ config: SsoProviderConfig; clientSecretConfigured: boolean }>(
      '/api/sso/config'
    ),
  saveSsoConfig: (config: Partial<SsoProviderConfig>) =>
    requestJson<{ config: SsoProviderConfig; clientSecretConfigured: boolean }>(
      '/api/sso/config',
      { method: 'PUT', body: JSON.stringify(config) }
    ),
  discoverOidc: (issuerUrl: string) =>
    requestJson<{
      issuer: string;
      authorizationEndpoint: string;
      tokenEndpoint: string;
      jwksUri: string;
    }>('/api/sso/discover', {
      method: 'POST',
      body: JSON.stringify({ issuerUrl }),
    }),
  testSsoClaims: (claims: Record<string, unknown>, provisionUser: boolean) =>
    requestJson<{
      mappedRole: AutoOntologyRole;
      accountType: DataphinAccountType;
      delegationUid: string;
      email: string;
      name: string;
      provisionedUser: AuthUser | null;
    }>('/api/sso/test-claims', {
      method: 'POST',
      body: JSON.stringify({ claims, provisionUser }),
    }),

  listTokens: () =>
    requestJson<{ tokens: ApiTokenMeta[]; availableScopes?: ApiTokenScope[] }>('/api/tokens'),
  createToken: (name: string, expiresDays: number, scopes?: ApiTokenScope[]) =>
    requestJson<{ token: string; meta: ApiTokenMeta }>('/api/tokens', {
      method: 'POST',
      body: JSON.stringify({ name, expiresDays, scopes }),
    }),
  rotateToken: (id: string) =>
    requestJson<{ token: string; meta: ApiTokenMeta }>(
      `/api/tokens/${encodeURIComponent(id)}/rotate`,
      { method: 'POST' }
    ),
  revokeToken: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listUsers: () => requestJson<{ users: AuthUser[] }>('/api/users'),
  createUser: (payload: {
    name: string;
    email: string;
    title: string;
    region: string;
    role: AutoOntologyRole;
    accountType: DataphinAccountType;
    delegationUid: string;
    source: 'local' | 'sso';
    password?: string;
  }) =>
    requestJson<{ user: AuthUser }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateUser: (
    id: string,
    payload: Partial<{
      name: string;
      title: string;
      region: string;
      role: AutoOntologyRole;
      accountType: DataphinAccountType;
      delegationUid: string;
      banned: boolean;
      password: string;
    }>
  ) =>
    requestJson<{ user: AuthUser }>(`/api/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  saveUserPolicy: (userId: string, tableId: string, policy: TablePolicy) =>
    requestJson<{ user: AuthUser }>(`/api/users/${encodeURIComponent(userId)}/policy`, {
      method: 'PUT',
      body: JSON.stringify({ tableId, policy }),
    }),
  saveUserSemanticPolicy: (userId: string, semanticPolicies: SemanticPolicies) =>
    requestJson<{ user: AuthUser }>(`/api/users/${encodeURIComponent(userId)}/semantic-policy`, {
      method: 'PUT',
      body: JSON.stringify({ semanticPolicies }),
    }),
  getPolicyOntologyMeta: () =>
    requestJson<PolicyOntologyMeta>('/api/policies/ontology-meta'),
  createDomain: (payload: { id: string; label: string; description?: string }) =>
    requestJson<{ domainConfig: DomainConfig; meta: PolicyOntologyMeta }>('/api/domains', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateDomain: (id: string, payload: { label: string; description?: string }) =>
    requestJson<{ domainConfig: DomainConfig; meta: PolicyOntologyMeta }>(
      `/api/domains/${encodeURIComponent(id)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),
  deleteDomain: (id: string) =>
    requestJson<{ domainConfig: DomainConfig; meta: PolicyOntologyMeta; tables: OntologyTableDef[] }>(
      `/api/domains/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  saveDomainBindings: (payload: {
    tableBindings?: Record<string, string>;
    entityBindings?: Record<string, string>;
  }) =>
    requestJson<{ domainConfig: DomainConfig; meta: PolicyOntologyMeta; tables: OntologyTableDef[] }>(
      '/api/domains/bindings',
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),
  resetPolicies: () =>
    requestJson<{ users: AuthUser[]; options: SimulatorOptions }>('/api/policies/reset', {
      method: 'POST',
    }),
  getPolicyVersions: () =>
    requestJson<{
      activeVersion: string;
      storageBackend: string;
      history: PolicyVersionSummary[];
      changeLogs: PolicyChangeLogItem[];
    }>('/api/policies/versions'),
  createPolicySnapshot: (label?: string, reason?: string) =>
    requestJson<{ snapshot: PolicyVersionSummary; activeVersion: string }>(
      '/api/policies/versions/snapshot',
      { method: 'POST', body: JSON.stringify({ label, reason }) }
    ),
  rollbackPolicyVersion: (versionId: string) =>
    requestJson<{ ok: boolean; activeVersion: string; rolledBackTo: string }>(
      `/api/policies/versions/${encodeURIComponent(versionId)}/rollback`,
      { method: 'POST' }
    ),
  previewPolicy: (payload: { sql: string; question?: string; userId?: string }) =>
    requestJson<PolicyPreviewResult>('/api/policies/preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getOptions: () => requestJson<{ options: SimulatorOptions }>('/api/options'),
  saveOptions: (options: SimulatorOptions) =>
    requestJson<{ options: SimulatorOptions }>('/api/options', {
      method: 'PUT',
      body: JSON.stringify(options),
    }),

  getCatalog: (userId?: string) =>
    requestJson<{
      effectiveUser: {
        id: string;
        name: string;
        delegationUid: string;
        accountType: DataphinAccountType;
        role: AutoOntologyRole;
      };
      tables: FilteredCatalogTable[];
    }>(userId ? `/api/ontology/catalog?userId=${encodeURIComponent(userId)}` : '/api/ontology/catalog'),

  runMcpQuery: async (payload: {
    question: string;
    sql: string;
    simulateUserId?: string;
    options?: SimulatorOptions;
  }): Promise<{
    trace: EvaluationTrace;
    signedProxyHeadersMasked: Record<string, string>;
    executionMode: string;
  }> => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (inMemoryToken) headers.Authorization = `Bearer ${inMemoryToken}`;
    const resp = await fetch('/api/mcp/query', {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    // Both 200 and 403 carry a full structured EvaluationTrace!
    if (!resp.ok && !data?.trace) {
      throw new Error(data?.error || `查询失败（HTTP ${resp.status}）`);
    }
    return data;
  },

  listAudit: () => requestJson<{ logs: AuditLogEntry[] }>('/api/audit'),
  clearAudit: () => requestJson<{ ok: boolean }>('/api/audit', { method: 'DELETE' }),

  getEvoWorkspace: (version?: string) =>
    requestJson<EvoWorkspaceSnapshot>(
      version
        ? `/api/evo/workspace?version=${encodeURIComponent(version)}`
        : '/api/evo/workspace'
    ),
  resolveEvo: (mentions: string[], context = '', version?: string) =>
    requestJson<EvoResolveResponse>('/api/evo/resolve', {
      method: 'POST',
      body: JSON.stringify({ mentions, context, version }),
    }),
  listEvoProposals: () =>
    requestJson<{ data: EvoProposal[] }>('/api/evo/evolution/proposals'),
  proposeEvoChange: (payload: {
    family: 'terms' | 'mappings' | 'relations' | 'constraints';
    operation: 'upsert' | 'delete';
    record: Record<string, unknown>;
    reason: string;
  }) =>
    requestJson<{ data: EvoProposal }>('/api/evo/evolution/propose', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  publishEvoProposal: (proposalId: string, opts?: { enforceEvalGate?: boolean }) =>
    requestJson<{ data: EvoProposal }>(
      `/api/evo/evolution/publish/${encodeURIComponent(proposalId)}`,
      {
        method: 'POST',
        body: opts ? JSON.stringify({ enforceEvalGate: Boolean(opts.enforceEvalGate) }) : undefined,
      }
    ),
  rejectEvoProposal: (proposalId: string) =>
    requestJson<{ data: EvoProposal }>(
      `/api/evo/evolution/reject/${encodeURIComponent(proposalId)}`,
      { method: 'POST' }
    ),
  getPgIntrospectStatus: () =>
    requestJson<{ envConfigured: boolean; mode: string }>(
      '/api/evo/introspect/postgres/status'
    ),
  introspectPostgres: (payload: PgIntrospectRequest) =>
    requestJson<PgIntrospectResponse>('/api/evo/introspect/postgres', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getOntologyTables: () =>
    requestJson<{ tables: OntologyTableDef[] }>('/api/ontology/tables'),
  importExternalOntology: (payload: {
    content: string;
    format:
      | 'auto'
      | 'evo_json'
      | 'json_ld'
      | 'turtle'
      | 'yaml'
      | 'dbt_yaml'
      | 'openapi_json'
      | 'csv_dict';
    commit: boolean;
  }) =>
    requestJson<ExternalImportResponse>('/api/evo/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  exportEvoVersion: (version?: string) =>
    requestJson<Record<string, unknown>>(
      version
        ? `/api/evo/export?version=${encodeURIComponent(version)}`
        : '/api/evo/export'
    ),
  getAiStatus: () =>
    requestJson<{
      llmConfigured: boolean;
      pgConfigured: boolean;
      model: string;
      source: 'web' | 'env' | 'none';
    }>('/api/ai/status'),
  askOntologyAi: (question: string) =>
    requestJson<AiAskResponse>('/api/ai/ask', {
      method: 'POST',
      body: JSON.stringify({ question }),
    }),
  getLlmConfig: () => requestJson<LlmConfigPublic>('/api/llm/config'),
  saveLlmConfig: (payload: LlmConfigUpdateRequest) =>
    requestJson<LlmConfigPublic>('/api/llm/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  testLlmConfig: (payload: LlmTestRequest) =>
    requestJson<LlmTestResponse>('/api/llm/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getTrajectories: () => requestJson<TrajectoryStats>('/api/evo/trajectories'),
  syncAuditTrajectories: () =>
    requestJson<{ added: number; total: number; stats: TrajectoryStats }>(
      '/api/evo/trajectories/sync-audit',
      { method: 'POST' }
    ),
  importTrajectories: (content: string) =>
    requestJson<{ added: number; total: number; skipped: number; stats: TrajectoryStats }>(
      '/api/evo/trajectories/import',
      { method: 'POST', body: JSON.stringify({ content }) }
    ),
  clearTrajectories: () =>
    requestJson<{ ok: boolean; stats: TrajectoryStats }>('/api/evo/trajectories', {
      method: 'DELETE',
    }),
  listEvolutionRuns: () =>
    requestJson<{ runs: EvolutionRunReport[] }>('/api/evo/evolution/runs'),
  runOfflineEvolution: (payload: {
    rounds: number;
    minConfidence: number;
    maxTrajectories: number;
    mode: 'stage_proposals' | 'auto_publish';
  }) =>
    requestJson<{ run: EvolutionRunReport }>('/api/evo/evolution/run', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  checkConsistency: (version?: string) =>
    requestJson<EvoConsistencyReport>('/api/evo/consistency', {
      method: 'POST',
      body: JSON.stringify({ version }),
    }),
  findOntologyPaths: (payload: {
    source: string;
    target: string;
    maxHops?: number;
    version?: string;
  }) =>
    requestJson<EvoPathResult>('/api/evo/paths', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  reasonOverOntology: (payload: {
    query: string;
    source?: string;
    target?: string;
    facts?: string[] | Record<string, unknown>;
    maxHops?: number;
    includeConsistency?: boolean;
    version?: string;
  }) =>
    requestJson<EvoReasoningResult>('/api/evo/reason', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  constructFromSchema: (payload: {
    schema_bundle: Record<string, unknown>;
    mode: 'dry_run' | 'propose' | 'commit';
    min_confidence?: number;
    source_name?: string;
  }) =>
    requestJson<Record<string, unknown>>('/api/evo/construct', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  proposeEvolutionFromTrajectories: (payload?: {
    minOccurrences?: number;
    stage?: boolean;
  }) =>
    requestJson<EvoTrajectoryRuleMiningResponse>(
      '/api/evo/evolution/propose-from-trajectories',
      {
        method: 'POST',
        body: JSON.stringify(payload || {}),
      }
    ),
  activateOntologyVersion: (version: string) =>
    requestJson<{
      previous_version: string;
      active_version: string;
      switched_by: string;
      switched_at: string;
    }>(`/api/evo/versions/${encodeURIComponent(version)}/activate`, {
      method: 'POST',
    }),
  diffOntologyVersions: (base: string, target: string) =>
    requestJson<EvoVersionDiff>(
      `/api/evo/versions/diff?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`
    ),
  analyzeOntologyImpact: (
    family: 'terms' | 'mappings' | 'relations' | 'constraints',
    id: string,
    version?: string
  ) =>
    requestJson<EvoImpactReport>(
      `/api/evo/impact?family=${encodeURIComponent(family)}&id=${encodeURIComponent(id)}${
        version ? `&version=${encodeURIComponent(version)}` : ''
      }`
    ),
  listEvalCases: () => requestJson<{ cases: EvoEvalCase[] }>('/api/evo/eval/cases'),
  createEvalCase: (payload: {
    question: string;
    expectedTerms: string[];
    expectedConstraints?: string[];
    pathSource?: string;
    pathTarget?: string;
    expectMetricFilter?: string;
    expectMaskedColumn?: string;
    expectDerivedFormula?: string;
  }) =>
    requestJson<{ case: EvoEvalCase }>('/api/evo/eval/cases', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteEvalCase: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/evo/eval/cases/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  runEvalRegression: (payload?: { targetVersion?: string; baseVersion?: string }) =>
    requestJson<EvoEvalRegressionReport>('/api/evo/eval/run', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),
  getOntologySynonyms: () =>
    requestJson<{ builtin: string[][]; custom: string[][] }>('/api/evo/synonyms'),
  saveOntologySynonyms: (custom: string[][]) =>
    requestJson<{ builtin: string[][]; custom: string[][] }>('/api/evo/synonyms', {
      method: 'PUT',
      body: JSON.stringify({ custom }),
    }),
  askOntologyAssistant: (payload: {
    mode: 'auto' | 'build' | 'optimize';
    version?: string;
    documentName?: string;
    documentText?: string;
    messages: { role: 'user' | 'assistant'; content: string }[];
  }) =>
    requestJson<EvoAssistantResponse>('/api/evo/assistant', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  applyOntologyAssistantChanges: (payload: {
    mode: 'propose' | 'publish';
    baseVersion?: string;
    changes: {
      family: 'terms' | 'mappings' | 'relations' | 'constraints';
      operation: 'upsert' | 'delete';
      record: Record<string, unknown>;
      reason: string;
    }[];
  }) =>
    requestJson<{
      mode: 'propose' | 'publish';
      proposals?: EvoProposal[];
      applied_count?: number;
      published_version: string | null;
    }>('/api/evo/assistant/apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};

export interface EvoAssistantResponse {
  mode: 'llm' | 'ddl_rule_fallback' | 'llm_not_configured';
  llmConfigured: boolean;
  ontologyVersion: string;
  reply: string;
  summary: string;
  changes: EvoTrajectoryRuleCandidate[];
  consistencySummary: {
    errors: number;
    warnings: number;
    info: number;
  };
  documentTruncated?: {
    originalChars: number;
    usedChars: number;
  };
  warnings: string[];
}

export interface EvoConsistencyIssue {
  code: string;
  severity: 'error' | 'warning' | 'info';
  target?: string;
  message: string;
}

export interface EvoConsistencyReport {
  version?: string;
  consistent: boolean;
  summary: {
    terms: number;
    mappings: number;
    relations: number;
    constraints: number;
    errors: number;
    warnings: number;
    info: number;
  };
  issues: EvoConsistencyIssue[];
  hidden_items_for_caller?: number;
}

export interface EvoPathResult {
  version?: string;
  source: string;
  target: string;
  join_path_found: boolean;
  ambiguity_warning?: string;
  message?: string;
  paths: {
    hops: number;
    nodes: { id: string; name: string; tables: string[] }[];
    edges: {
      id: string;
      relation_type: string;
      direction: 'outbound' | 'inbound';
      connection_condition?: string;
      description?: string;
      cardinality?: string;
      is_default?: boolean;
      is_inferred?: boolean;
      axiom?: string;
      derived_from?: string[];
    }[];
    join_conditions: string[];
    impacted_constraints: Record<string, unknown>[];
  }[];
  hidden_items_for_caller?: number;
}

export interface EvoKernelStats {
  terms: number;
  object_types: number;
  explicit_object_relations: number;
  inferred_object_relations: number;
  executable_object_relations: number;
  inherited_properties_count: number;
  multi_shard_objects: number;
}

export interface EvoReasoningResult {
  query: string;
  matched_terms: EvoTerm[];
  triggered_constraints: {
    id: string;
    constraint_type?: string;
    severity: string;
    target: string | null;
    scope?: string;
    description?: string;
    reasons: string[];
  }[];
  rule_inferences: {
    rule_id: string;
    conditions: string[];
    conclusions: string[];
    explanation: string;
  }[];
  axiom_inferences?: {
    axiom: string;
    source: string;
    relation_type: string;
    target: string;
    derived_from: string[];
    explanation: string;
  }[];
  paths: EvoPathResult | null;
  consistency: EvoConsistencyReport | null;
  kernel_stats?: EvoKernelStats;
  provenance: {
    ontology_version: string;
    used_terms: string[];
    used_relations: string[];
    used_constraints: string[];
    permission_filtered: boolean;
  };
  hidden_items_for_caller?: number;
}

export interface EvoTrajectoryRuleCandidate {
  family: 'terms' | 'mappings' | 'relations' | 'constraints';
  operation: 'upsert' | 'delete';
  record: Record<string, unknown>;
  confidence: number;
  reason: string;
  gate: {
    passed: boolean;
    score: number;
    new_errors: number;
    new_warnings: number;
    blockers: string[];
    warnings: string[];
  };
}

export interface EvoTrajectoryRuleMiningResponse {
  trajectories_analyzed: number;
  candidates: EvoTrajectoryRuleCandidate[];
  recommended_count: number;
  staged_proposals: EvoProposal[];
}

export interface QueryTrajectory {
  id: string;
  sourceId?: string;
  timestamp: string;
  origin: 'ai_ask' | 'mcp_query' | 'audit_sync' | 'imported';
  role: string;
  question: string;
  sql: string;
  targetTables: string[];
  usedTerms: string[];
  executionMode: string;
  decision: 'allow' | 'filtered' | 'deny' | 'error' | 'clarification';
  httpStatus: number;
  returnedRows: number;
  maskedColumns: string[];
  summary: string;
}

export interface TrajectoryStats {
  total: number;
  allowCount: number;
  filteredCount: number;
  denyCount: number;
  errorOrClarifyCount: number;
  topTables: { table: string; count: number }[];
  frequentWhereClauses: { clause: string; count: number }[];
  frequentJoinPairs: { pair: string; count: number }[];
  recent: QueryTrajectory[];
}

export interface EvolutionCandidateItem {
  family: 'terms' | 'mappings' | 'relations' | 'constraints';
  operation: 'upsert';
  record: Record<string, unknown>;
  reason: string;
  evidence_trajectory_ids: string[];
  verdict: 'accept' | 'revise' | 'reject';
  confidence: number;
  critique: string;
}

export interface EvolutionRoundReport {
  round: number;
  trajectoriesAnalyzed: number;
  minerSummary: string;
  criticSummary: string;
  proposedCount: number;
  acceptedCount: number;
  revisedCount: number;
  rejectedCount: number;
  durationMs: number;
  candidates: EvolutionCandidateItem[];
}

export interface EvolutionRunReport {
  id: string;
  startedAt: string;
  finishedAt: string;
  triggeredBy: string;
  baseVersion: string;
  publishedVersion: string | null;
  mode: 'stage_proposals' | 'auto_publish';
  roundsRequested: number;
  minConfidence: number;
  trajectoriesConsidered: number;
  stagedProposalIds: string[];
  totalAccepted: number;
  totalRejected: number;
  status: 'completed' | 'completed_no_changes';
  rounds: EvolutionRoundReport[];
}

export interface LlmConfigPublic {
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

export interface LlmConfigUpdateRequest {
  enabled: boolean;
  baseUrl: string;
  model: string;
  apiKey?: string;
  clearApiKey?: boolean;
  timeoutSec: number;
  temperature: number;
}

export interface LlmTestRequest {
  baseUrl: string;
  model: string;
  apiKey?: string;
  timeoutSec?: number;
}

export interface LlmTestResponse {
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
  error?: string;
}

export interface ExternalImportResponse {
  bundle: {
    detected_format:
      | 'evo_json'
      | 'json_ld'
      | 'turtle'
      | 'yaml'
      | 'dbt_yaml'
      | 'openapi_json'
      | 'csv_dict';
    terms: EvoTerm[];
    mappings: EvoMapping[];
    relations: EvoRelation[];
    constraints: EvoConstraint[];
    evidence: EvoEvidence[];
    warnings: string[];
  };
  committed: {
    base_version: string;
    published_version: string;
    published_by: string;
    merged_counts: Record<string, number>;
  } | null;
}

export interface PolicyOntologyMeta {
  version: string;
  domains: {
    id: string;
    label: string;
    description: string;
    isCustom: boolean;
    tableCount: number;
    entityCount: number;
  }[];
  tableBindings: Record<string, string>;
  entityBindings: Record<string, string>;
  entities: {
    id: string;
    name: string;
    type: string;
    domain: string;
    inferredDomain: string;
    isCustomBound: boolean;
    mappingCount: number;
  }[];
  relations: {
    id: string;
    source: string;
    sourceName: string;
    relationType: string;
    target: string;
    targetName: string;
    description: string;
  }[];
}

export interface SemanticHint {
  kind: 'correction' | 'constraint' | 'assumption';
  message: string;
}

export interface AiAskResponse {
  answer: string;
  sql: string;
  executionMode: 'postgres_live' | 'local_policy_engine' | 'sql_only' | 'clarification';
  usedTerms: string[];
  reasoning: string;
  semanticHints?: SemanticHint[];
  cached?: boolean;
  columns: string[];
  rows: Record<string, unknown>[];
  maskedColumns: string[];
  appliedFilters: string[];
  decision?: 'allow' | 'filtered' | 'deny';
  httpStatus?: number;
  ontologyVersion: string;
  hiddenItemsForCaller: number;
}

export interface PgIntrospectRequest {
  useEnv?: boolean;
  host?: string;
  port?: number;
  database?: string;
  user?: string;
  password?: string;
  ssl?: boolean;
  schema?: string;
  tableFilter?: string;
  selectedTables?: string[];
  maxTables?: number;
  commit?: boolean;
  enrichWithAi?: boolean;
}

export interface PgIntrospectBundle {
  schema: string;
  tables_scanned: number;
  columns_scanned: number;
  foreign_keys_found: number;
  terms: EvoTerm[];
  mappings: EvoMapping[];
  relations: EvoRelation[];
  constraints: EvoConstraint[];
  evidence: EvoEvidence[];
  summary_tables: {
    schema: string;
    table: string;
    comment: string;
    column_count: number;
    pii_columns: string[];
  }[];
}

export interface PgIntrospectResponse {
  bundle: PgIntrospectBundle;
  committed: {
    base_version: string;
    published_version: string;
    published_by: string;
    merged_counts: {
      terms: number;
      mappings: number;
      relations: number;
      constraints: number;
      evidence: number;
    };
  } | null;
  aiEnriched?: boolean;
  aiWarning?: string;
}

export interface EvoTerm {
  id: string;
  name?: string;
  type?: string;
  object_kind?: 'entity' | 'event_fact' | 'dimension' | 'bridge' | 'summary' | string;
  object_kind_reasons?: string[];
  definition?: string;
  scope?: string;
  formula?: string;
  derived_formula?: string;
  time_column?: string;
  aliases?: string[];
  source_tables?: string[];
  canonical_table?: string;
  identity?: {
    primary_keys?: string[];
    business_keys?: string[];
    surrogate_keys?: string[];
  };
  business_lifecycle?: {
    status_column?: string | null;
    states?: string[];
    source?: string;
  };
  boundary?: {
    role?: string;
    physical_tables?: string[];
    system_source?: string;
    aggregate_root?: string;
  };
  evidence_refs?: string[];
  lifecycle?: { state?: string };
}

export interface EvoMapping {
  id: string;
  term_id?: string;
  database_source?: string;
  table?: string;
  column?: string;
  aggregation_semantics?: string;
  grain?: string;
  time_column?: string;
  derived_formula?: string;
  sample_values?: string[];
  masked_for_user?: boolean;
  validation?: { confidence?: string; evidence?: string[] };
  lifecycle?: { state?: string };
}

export interface EvoRelation {
  id: string;
  source?: string;
  relation_type?: string;
  target?: string;
  domain?: string;
  range?: string;
  connection_condition?: string;
  cardinality?: string;
  join_keys?: {
    source_table?: string;
    source_column?: string;
    target_table?: string;
    target_column?: string;
  }[];
  via_table?: string;
  source_kind?: string;
  boundary_relation?: string;
  is_default?: boolean;
  description?: string;
  evidence_refs?: string[];
}

export interface EvoConstraint {
  id: string;
  target?: string;
  constraint_type?: string;
  trigger_keywords?: string[];
  severity?: string;
  scope?: string;
  sql_filter?: string;
  description?: string;
  evidence_refs?: string[];
}

export interface EvoEvidence {
  id: string;
  source?: string;
  query?: string;
  result?: string;
  validation_method?: string;
  timestamp?: string;
}

export interface EvoWorkspaceSnapshot {
  version: string;
  available_versions: string[];
  terms: EvoTerm[];
  mappings: EvoMapping[];
  relations: EvoRelation[];
  constraints: EvoConstraint[];
  evidence: EvoEvidence[];
  counts: {
    terms: number;
    mappings: number;
    relations: number;
    constraints: number;
    evidence: number;
  };
  hidden_items_for_caller: number;
  source: 'local_workspace' | 'evo_gateway';
}

export interface EvoResolveResponse {
  version: string;
  context: string;
  resolved: {
    mention: string;
    terms: EvoTerm[];
    mappings: EvoMapping[];
    relations: EvoRelation[];
    constraints: EvoConstraint[];
  }[];
  hidden_items_for_caller: number;
  source?: 'local_workspace' | 'evo_gateway';
}

export interface EvoProposal {
  id: string;
  status: 'pending' | 'published' | 'rejected';
  base_version: string;
  family: 'terms' | 'mappings' | 'relations' | 'constraints';
  operation: 'upsert' | 'delete';
  record: Record<string, unknown>;
  reason: string;
  proposed_by: string;
  created_at: string;
  published_version?: string;
  published_by?: string;
  published_at?: string;
  rejected_by?: string;
  rejected_at?: string;
}

export interface EvoVersionDiff {
  baseVersion: string;
  targetVersion: string;
  families: Record<
    'terms' | 'mappings' | 'relations' | 'constraints' | 'evidence',
    {
      added: Record<string, unknown>[];
      removed: Record<string, unknown>[];
      modified: {
        id: string;
        changedFields: string[];
        before: Record<string, unknown>;
        after: Record<string, unknown>;
      }[];
    }
  >;
  summary: {
    added: number;
    removed: number;
    modified: number;
    totalChanges: number;
    byFamily: Record<
      'terms' | 'mappings' | 'relations' | 'constraints' | 'evidence',
      { added: number; removed: number; modified: number }
    >;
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

export interface EvoImpactReport {
  family: 'terms' | 'mappings' | 'relations' | 'constraints';
  id: string;
  severity: 'low' | 'medium' | 'high';
  affectedMappings: { id: string; table: string; column: string }[];
  affectedRelations: { id: string; source: string; target: string; relation_type: string }[];
  affectedConstraints: { id: string; target: string; constraint_type: string; severity: string }[];
  affectedMetrics: { id: string; name: string }[];
  affectedDerivedMetrics?: { id: string; name: string; reason: string }[];
  affectedDefaultPaths?: { id: string; source: string; target: string; relation_type: string }[];
  affectedEvalCases?: { id: string; question: string; reason: string }[];
  affectedTables: string[];
  affectedUsersCount: number;
  summary: string;
}

export interface EvoEvalCase {
  id: string;
  question: string;
  expectedTerms: string[];
  expectedConstraints: string[];
  pathSource?: string;
  pathTarget?: string;
  expectMetricFilter?: string;
  expectMaskedColumn?: string;
  expectDerivedFormula?: string;
  createdAt: string;
}

export interface EvoEvalVersionReport {
  version: string;
  totalCases: number;
  passedCases: number;
  passRate: number;
  avgTermRecall: number;
  avgConstraintRecall: number;
  consistent: boolean;
  errors: number;
  cases: {
    id: string;
    question: string;
    passed: boolean;
    termRecall: number;
    constraintRecall: number;
    pathOk: boolean;
    metricFilterOk?: boolean;
    maskingOk?: boolean;
    formulaOk?: boolean;
    missingTerms: string[];
    missingConstraints: string[];
  }[];
}

export interface EvoEvalRegressionReport {
  target: EvoEvalVersionReport;
  base: EvoEvalVersionReport | null;
  deltaPassRate: number | null;
  regressions: string[];
  improvements: string[];
}
