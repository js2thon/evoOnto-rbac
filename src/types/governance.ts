export type NavView =
  | 'ontology'
  | 'ask'
  | 'overview'
  | 'llm'
  | 'sso'
  | 'users'
  | 'policies'
  | 'simulator'
  | 'audit';

export type AutoOntologyRole = 'admin' | 'editor' | 'viewer';

export type AuthMethod =
  | 'session_cookie'
  | 'api_token'
  | 'mcp_oauth_bearer'
  | 'sso_id_token';

export type DataphinAccountType = 'SOURCE_USER_ID' | 'ACCOUNT_NAME' | 'USER_ID';

export type ColumnAccess = 'allow' | 'mask' | 'deny';

export type MaskStrategy = 'phone' | 'id_card' | 'name' | 'currency' | 'email';

export interface TableColumnDef {
  name: string;
  label: string;
  type: string;
  sensitive: boolean;
  maskStrategy?: MaskStrategy;
  sampleValues: string[];
  description: string;
}

export interface OntologyTableDef {
  id: string;
  catalog: string;
  project: string;
  tableName: string;
  fullName: string;
  displayName: string;
  domain: string;
  description: string;
  terms: string[];
  disableSelectStar: boolean;
  columns: TableColumnDef[];
  rows: Record<string, string | number>[];
}

export interface RowPredicateRule {
  column: string;
  operator: '=' | 'IN';
  values: string[];
}

export type SemanticAccess = 'inherit' | 'allow' | 'deny';

export interface SemanticPolicies {
  /** Layer 1: Business domain / ontology scope policies (key = normalized domain/scope name). */
  domains?: Record<string, SemanticAccess>;
  /** Layer 2: Entity / term policies (key = term.id). Explicit deny cascades to linked mappings/relations/constraints. */
  entities?: Record<string, SemanticAccess>;
  /** Layer 3: Relation / link traversal policies (key = relation.id). */
  relations?: Record<string, SemanticAccess>;
  /** Layer 4: Ontology property-level policies (key = termId.propertyName or mapping.id). */
  properties?: Record<string, ColumnAccess>;
}

export interface BusinessDomainDef {
  /** Unique domain identifier (e.g. finance, supply_chain, sales). */
  id: string;
  /** Human-readable display label (e.g. 财务域). */
  label: string;
  /** Optional description for governance clarity. */
  description?: string;
}

export interface DomainConfig {
  /** Admin-defined custom business domains. */
  domains: BusinessDomainDef[];
  /** Explicit table -> domain id binding (keys: lowercased fullName or tableId). Overrides schema prefix. */
  tableBindings: Record<string, string>;
  /** Explicit entity/term id -> domain id binding. Overrides inferred term scope/table domain. */
  entityBindings: Record<string, string>;
}

export interface TablePolicy {
  visible: boolean;
  allowSampleValues: boolean;
  rowRule: RowPredicateRule | null; // null means no RLS filter (all rows)
  columns: Record<string, ColumnAccess>;
}

export interface UserProfile {
  id: string;
  name: string;
  title: string;
  department: string;
  region: string;
  email: string;
  role: AutoOntologyRole;
  accountType: DataphinAccountType;
  delegationUid: string;
  defaultAuthMethod: AuthMethod;
  policies: Record<string, TablePolicy>;
  semanticPolicies?: SemanticPolicies;
}

export type UnconfiguredColumnPolicy = 'deny' | 'mask' | 'allow';

export interface SimulatorOptions {
  enableMetadataPrefilter: boolean;
  blockSelectStar: boolean;
  disableSensitiveSamples: boolean;
  enableJdbcDelegation: boolean;
  /** Independent from enableJdbcDelegation: turning off JDBC delegation never disables RLS enforcement. */
  enforceRlsPredicates?: boolean;
  /** Safe default for physical columns not explicitly listed in policy.columns. Defaults to 'deny'. */
  defaultUnconfiguredColumnPolicy?: UnconfiguredColumnPolicy;
  dataphinHost: string;
  tenantId: string;
  computeProject: string;
}

export type PolicyRuleEffect = 'allow' | 'mask' | 'deny';

export interface StandardizedPolicyRule {
  id: string;
  subject: {
    role?: AutoOntologyRole;
    userId?: string;
    department?: string;
    region?: string;
  };
  resource: {
    domain?: string;
    entity?: string;
    relation?: string;
    property?: string;
    table?: string;
    column?: string;
  };
  action: 'read' | 'browse' | 'execute_sql' | 'query_metric' | 'traverse' | '*';
  condition?: Record<string, string | string[]>;
  effect: PolicyRuleEffect;
  priority?: number;
  description?: string;
}

export interface ProjectionMaskTrace {
  outputColumn: string;
  sourceColumn: string;
  table?: string;
  derived: boolean;
  strategy: string;
  execution?: 'sql_pushdown' | 'post_query';
  sqlPushable?: boolean;
  pushedToSql?: boolean;
  reason?: string;
}

export interface PolicyDecisionTrace {
  policyVersion: string;
  engine: 'node_pdp' | 'python_gateway_pdp';
  decision: DecisionStatus;
  reasonCode: string;
  matchedRules: string[];
  evaluatedLayers: string[];
  projectionMasks?: ProjectionMaskTrace[];
  effectiveAt: string;
}

export interface PolicyVersionSnapshot {
  versionId: string;
  label: string;
  createdAt: string;
  createdBy: string;
  reason: string;
  userPolicies: Record<string, { policies: Record<string, TablePolicy>; semanticPolicies?: SemanticPolicies }>;
  options?: Pick<SimulatorOptions, 'enforceRlsPredicates' | 'defaultUnconfiguredColumnPolicy' | 'blockSelectStar'>;
}

export interface PolicyChangeRecord {
  id: string;
  policyVersion: string;
  timestamp: string;
  actorId: string;
  actorName: string;
  targetType: 'table_policy' | 'semantic_policy' | 'options' | 'rollback' | 'snapshot' | 'token' | 'user';
  targetId: string;
  summary: string;
  before?: unknown;
  after?: unknown;
}

export type DecisionStatus = 'allow' | 'filtered' | 'deny';

export interface PipelineStepResult {
  step: number;
  title: string;
  status: DecisionStatus;
  summary: string;
  details: string[];
}

export interface EvaluationTrace {
  id: string;
  timestamp: string;
  userId: string;
  userName: string;
  userRole: AutoOntologyRole;
  authMethod: AuthMethod;
  question: string;
  inputSql: string;
  effectiveSql: string;
  referencedTables: string[];
  referencedColumns: string[];
  jdbcUrlMasked: string;
  delegationEnabled: boolean;
  rlsEnforced?: boolean;
  policyVersion?: string;
  projectionMasks?: ProjectionMaskTrace[];
  decisionTrace?: PolicyDecisionTrace;
  accountType: DataphinAccountType;
  delegationUid: string;
  decision: DecisionStatus;
  decisionReason: string;
  httpStatus: 200 | 403;
  visibleTables: string[];
  hiddenTables: string[];
  hiddenColumns: string[];
  strippedSampleColumns: string[];
  maskedColumns: string[];
  deniedColumns: string[];
  appliedRowFilters: string[];
  resultColumns: string[];
  resultRows: Record<string, string | number>[];
  emptyDueToRls: boolean;
  totalSourceRows: number;
  steps: PipelineStepResult[];
  optionsSnapshot: SimulatorOptions;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  userName: string;
  delegationUid: string;
  role: AutoOntologyRole;
  authMethod: AuthMethod;
  targetTables: string[];
  question: string;
  sql: string;
  delegationEnabled: boolean;
  policyVersion?: string;
  reasonCode?: string;
  queryPath?: 'metric' | 'projection' | 'raw_sql';
  fallbackReason?: string;
  decision: DecisionStatus;
  httpStatus: 200 | 403;
  returnedRows: number;
  summary: string;
  isBaseline: boolean;
  trace?: EvaluationTrace;
}

export interface ArchitectureStage {
  id: string;
  index: string;
  title: string;
  subtitle: string;
  boundary: string;
  targetFile: string;
  responsibilities: string[];
  inputContract: string;
  outputContract: string;
  riskPrevented: string;
}
