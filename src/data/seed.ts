import type {
  ArchitectureStage,
  AuthMethod,
  AutoOntologyRole,
  ColumnAccess,
  OntologyTableDef,
  SimulatorOptions,
  UserProfile,
} from '../types/governance';

export const ROLE_LABELS: Record<AutoOntologyRole, string> = {
  admin: '管理员',
  editor: '编辑者',
  viewer: '只读访客',
};

export const AUTH_METHOD_LABELS: Record<AuthMethod, string> = {
  session_cookie: '会话令牌',
  api_token: 'API Token',
  mcp_oauth_bearer: 'MCP OAuth',
  sso_id_token: 'SSO ID Token',
};

export const ACCESS_LABELS: Record<ColumnAccess, string> = {
  allow: '可见',
  mask: '脱敏',
  deny: '隐藏',
};

export const DEFAULT_SIMULATOR_OPTIONS: SimulatorOptions = {
  enableMetadataPrefilter: true,
  blockSelectStar: true,
  disableSensitiveSamples: true,
  enableJdbcDelegation: true,
  enforceRlsPredicates: true,
  defaultUnconfiguredColumnPolicy: 'deny',
  dataphinHost: 'dataphin-jdbc.internal.example.com',
  tenantId: 'tenant_demo_001',
  computeProject: 'dw_prod',
};

export const ONTOLOGY_TABLES: OntologyTableDef[] = [];

export const INITIAL_USERS: UserProfile[] = [
  {
    id: 'u-east-sales',
    name: '陈晓东（华东销售）',
    title: '区域销售经理',
    department: '华东销售部',
    region: '华东',
    email: 'chen.xd@example.com',
    role: 'viewer',
    accountType: 'SOURCE_USER_ID',
    delegationUid: 'EMP_E1001',
    defaultAuthMethod: 'sso_id_token',
    policies: {},
  },
  {
    id: 'u-finance-editor',
    name: '林佳禾（财务分析）',
    title: '高级财务分析师',
    department: '财务中心',
    region: '全大区',
    email: 'lin.jh@example.com',
    role: 'editor',
    accountType: 'SOURCE_USER_ID',
    delegationUid: 'EMP_F2002',
    defaultAuthMethod: 'mcp_oauth_bearer',
    policies: {},
  },
];

export const ARCHITECTURE_STAGES: ArchitectureStage[] = [
  {
    id: 'sso-entry',
    index: '01',
    title: 'SSO / MCP 认证入口',
    subtitle: 'OIDC / Bearer 校验',
    boundary: '外部接入边界',
    targetFile: 'server.ts · /api/auth/* · /mcp',
    responsibilities: [
      '校验用户会话令牌、API Token 或企业 SSO ID Token。',
      '提取映射至 Dataphin 的真实身份标识 delegation_uid（如员工工号）。',
    ],
    inputContract: 'Authorization: Bearer <token>',
    outputContract: 'CallerIdentity { userId, role, delegationUid }',
    riskPrevented: '杜绝匿名调用与客户端伪造账号头。',
  },
  {
    id: 'signed-proxy',
    index: '02',
    title: 'HMAC 签名透传网关',
    subtitle: '防篡改 / 防重放',
    boundary: '控制台 -> 执行网关',
    targetFile: 'server.ts · evo-ontology-lite/gateway/ontology_guard.py',
    responsibilities: [
      '使用共享密钥对身份与时间戳计算 HMAC-SHA256 签名。',
      '后端严格验签，超时或签名不匹配默认拒绝（401）。',
    ],
    inputContract: 'X-Auth-User-Id / X-Dataphin-Delegation-Uid / X-Proxy-Signature',
    outputContract: 'CallerContext (verified)',
    riskPrevented: '防止内网越权伪造他人 delegation_uid。',
  },
  {
    id: 'ontology-filter',
    index: '03',
    title: '本体召回预过滤',
    subtitle: '隐藏无权表与字段',
    boundary: '语义层 / MCP 工具',
    targetFile: 'evo-ontology-lite/gateway/evo_adapter.py',
    responsibilities: [
      '在返回给 Agent / LLM 前移除无权表、隐藏字段及关联关系/约束。',
      '默认剥离敏感字段 sample_values 与 evidence 原始结果预览。',
    ],
    inputContract: 'EvoOntology vN JSON + UserDataPolicy',
    outputContract: 'Filtered Terms / Mappings / Relations',
    riskPrevented: '防止通过语义问答或样本值探测未授权 Schema。',
  },
  {
    id: 'sql-guard',
    index: '04',
    title: 'SQL AST 安全守卫',
    subtitle: '只读 / 禁 SELECT * / RLS',
    boundary: '执行前校验层',
    targetFile: 'evo-ontology-lite/gateway/ontology_guard.py',
    responsibilities: [
      '使用 sqlglot 解析单条只读 SQL，拒绝 DDL/DML、多语句及 SELECT *。',
      '校验所有引用表与字段，并按策略注入结构化行级 WHERE 条件。',
    ],
    inputContract: 'SQL string + UserDataPolicy',
    outputContract: 'Safe SQL + referencedTables + maskedColumns',
    riskPrevented: '防止通过别名、CTE 或通配符绕过列级管控。',
  },
  {
    id: 'jdbc-delegation',
    index: '05',
    title: 'Dataphin JDBC 代理',
    subtitle: '受控并发与脱敏回包',
    boundary: '湖仓执行引擎',
    targetFile: 'evo-ontology-lite/gateway/dataphin_jdbc.py',
    responsibilities: [
      '以 account_type + delegation_uid 代理模式连接 Dataphin JDBC。',
      '每次查询独立会话不串号，并在结果层叠加 partial/hash/null 脱敏。',
    ],
    inputContract: 'Safe SQL + CallerContext',
    outputContract: 'Masked Rows + RLS Notice',
    riskPrevented: '消除公共高权限 AK 导致的全库越权与串号风险。',
  },
  {
    id: 'audit-evolve',
    index: '06',
    title: '审计留痕与进化隔离',
    subtitle: '只存脱敏轨迹',
    boundary: '合规与版本发布',
    targetFile: 'evo-ontology-lite/gateway/policy_store.py',
    responsibilities: [
      '完整记录每次查询与拒绝原因（HTTP 200/403、表名、脱敏列、行数）。',
      '普通查询绝不直接修改激活本体，提案须经管理员审批才发布 vN+1。',
    ],
    inputContract: 'Decision & Trajectory Metadata',
    outputContract: 'evo-audit.jsonl / versions/vN+1',
    riskPrevented: '防止用户越权提问污染本体语义或泄露隐私样本。',
  },
];

export const COMPARISON_ROWS: {
  dimension: string;
  legacy: string;
  proposed: string;
}[] = [
  {
    dimension: '湖仓执行身份',
    legacy: '所有人共享同一高权限公共 AK，难以追溯到真实提问人',
    proposed: '通过 Dataphin JDBC Delegation 透传真实 SSO delegation_uid',
  },
  {
    dimension: '未授权字段防探测',
    legacy: '全量表/字段元数据喂给模型，模型易提及或猜测无权字段',
    proposed: '本体召回阶段提前剔除无权表、隐藏列及关联关系',
  },
  {
    dimension: '样本值泄漏防护',
    legacy: '敏感手机号、毛利率样本可能进入向量索引或 Prompt',
    proposed: '入库与检索双阶段剥离敏感 sample_values 与 evidence 原始结果',
  },
  {
    dimension: '部署资源开销',
    legacy: '需 PG17 + pgvector + Next.js + Prisma 多容器重型部署',
    proposed: 'evo-ontology-lite 单容器运行（默认 2GB 内存上限），无需 PG',
  },
];
