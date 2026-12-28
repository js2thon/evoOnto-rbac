import {
  AuthMethod,
  ColumnAccess,
  DecisionStatus,
  EvaluationTrace,
  MaskStrategy,
  OntologyTableDef,
  PipelineStepResult,
  SimulatorOptions,
  TablePolicy,
  UserProfile,
} from '../types/governance';
import { AUTH_METHOD_LABELS, ROLE_LABELS } from '../data/seed';

function findTablePolicy(user: UserProfile, tbl: OntologyTableDef): TablePolicy | undefined {
  const policies = user.policies || {};
  const full = tbl.fullName.trim().toLowerCase();
  const id = tbl.id.trim().toLowerCase();
  const short = tbl.tableName.trim().toLowerCase();
  const derivedId = full.includes('.')
    ? full.split('.').slice(-2).join('_').replace(/[^a-z0-9_]+/g, '_')
    : short;

  if (policies[tbl.id]) return policies[tbl.id];
  for (const [kRaw, pol] of Object.entries(policies)) {
    const k = kRaw.trim().toLowerCase();
    if (k === id || k === full || k === derivedId) return pol;
  }
  for (const [kRaw, pol] of Object.entries(policies)) {
    if (kRaw.trim().toLowerCase() === short) return pol;
  }
  return undefined;
}

export function formatMaskValue(
  value: string | number,
  strategy: MaskStrategy | undefined
): string {
  const str = String(value);
  switch (strategy) {
    case 'phone':
      if (str.length >= 7) {
        return `${str.slice(0, 3)}****${str.slice(-4)}`;
      }
      return '***';
    case 'id_card':
      if (str.length >= 10) {
        return `${str.slice(0, 4)}**********${str.slice(-4)}`;
      }
      return '****';
    case 'name':
      if (str.length <= 1) return '*';
      return `${str[0]}${'*'.repeat(Math.max(1, str.length - 1))}`;
    case 'email': {
      const [local, domain] = str.split('@');
      if (!domain) return '***';
      return `${local.slice(0, 2)}***@${domain}`;
    }
    case 'currency':
      return '¥***,***.**';
    default:
      return str.length > 2 ? `${str[0]}***${str[str.length - 1]}` : '***';
  }
}

export function buildMaskedJdbcUrl(
  options: SimulatorOptions,
  user: UserProfile
): string {
  const params = new URLSearchParams();
  params.set('tenant_id', options.tenantId || '<TENANT_ID>');
  params.set('ssl', 'true');
  params.set('user', '${DATAPHIN_PLATFORM_AK}');
  params.set('password', '${DATAPHIN_PLATFORM_SK}');
  params.set('compute_project', options.computeProject || 'lakehouse_prod');

  if (options.enableJdbcDelegation) {
    params.set('account_type', user.accountType);
    params.set('delegation_uid', user.delegationUid);
  }

  return `jdbc:dataphin://${options.dataphinHost}/dataphin_db?${params.toString()}`;
}

interface ParsedSqlInfo {
  isReadOnly: boolean;
  blockedKeyword: string | null;
  hasMultipleStatements: boolean;
  hasSelectStar: boolean;
  tables: string[];
  columns: string[];
}

const MUTATION_KEYWORDS = ['INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'TRUNCATE', 'CREATE', 'GRANT', 'REVOKE', 'MERGE'];

export function parseSqlBasic(sql: string): ParsedSqlInfo {
  const cleaned = sql
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .trim();

  const statements = cleaned.split(';').map((s) => s.trim()).filter(Boolean);
  const hasMultipleStatements = statements.length > 1;
  const primary = statements[0] || '';
  const upper = primary.toUpperCase();

  let blockedKeyword: string | null = null;
  for (const kw of MUTATION_KEYWORDS) {
    const regex = new RegExp(`\\b${kw}\\b`, 'i');
    if (regex.test(primary)) {
      blockedKeyword = kw;
      break;
    }
  }

  const isReadOnly =
    !blockedKeyword &&
    (upper.startsWith('SELECT ') || upper.startsWith('WITH '));

  const selectMatch = primary.match(/\bSELECT\s+([\s\S]*?)\s+\bFROM\b/i);
  const selectClause = selectMatch ? selectMatch[1].trim() : '';
  const hasSelectStar =
    /(^|,)\s*(\w+\.)?\*\s*(,|$)/.test(selectClause) &&
    !/COUNT\s*\(\s*\*\s*\)/i.test(selectClause);

  const columns: string[] = [];
  if (selectClause && !hasSelectStar) {
    const rawItems = selectClause.split(',');
    for (const item of rawItems) {
      const trimmed = item.trim();
      if (!trimmed) continue;
      // Extract bare identifier from optional table alias or AS alias
      const withoutAs = trimmed.split(/\s+AS\s+/i)[0].trim();
      const fnMatch = withoutAs.match(/\(([a-zA-Z_][\w.]*)\)/);
      const token = fnMatch ? fnMatch[1] : withoutAs;
      const parts = token.split('.');
      const colName = parts[parts.length - 1].replace(/["`]/g, '').trim();
      if (colName && /^[a-zA-Z_]\w*$/.test(colName)) {
        columns.push(colName.toLowerCase());
      }
    }
  }

  const tables: string[] = [];
  const tableRegex = /\b(?:FROM|JOIN)\s+([a-zA-Z_][\w.`"]+)/gi;
  let match: RegExpExecArray | null = null;
  while ((match = tableRegex.exec(primary)) !== null) {
    const tbl = match[1].replace(/["`]/g, '').trim().toLowerCase();
    if (tbl && !tables.includes(tbl)) {
      tables.push(tbl);
    }
  }

  return {
    isReadOnly,
    blockedKeyword,
    hasMultipleStatements,
    hasSelectStar,
    tables,
    columns,
  };
}

function nowTimestamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function evaluateMcpRequest(params: {
  user: UserProfile;
  authMethod: AuthMethod;
  question: string;
  sql: string;
  tables: OntologyTableDef[];
  options: SimulatorOptions;
}): EvaluationTrace {
  const { user, authMethod, question, sql, tables, options } = params;
  const steps: PipelineStepResult[] = [];
  const traceId = `trace-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const timestamp = nowTimestamp();

  // Step 1: Identity Resolution (mirrors frontend/auth/resolve-user.ts)
  steps.push({
    step: 1,
    title: '统一身份解析（resolve-user.ts）',
    status: options.enableJdbcDelegation ? 'allow' : 'filtered',
    summary: options.enableJdbcDelegation
      ? `已解析为 ${user.name}（${ROLE_LABELS[user.role]}），将透传 delegation_uid=${user.delegationUid}`
      : `已识别请求人 ${user.name}，但已关闭 JDBC 代理，将降级为平台公共账号执行（存在越权风险）`,
    details: [
      `认证凭证方式：${AUTH_METHOD_LABELS[authMethod]}`,
      `Auto-Ontology 角色：${user.role}（实时查库校验，吊销立即生效）`,
      `代理账号映射：${options.enableJdbcDelegation ? `${user.accountType} = ${user.delegationUid}` : '未启用（使用 Platform_AK 身份）'}`,
    ],
  });

  // Step 2: Ontology Metadata & Column Visibility Pre-filtering
  const visibleTables: string[] = [];
  const hiddenTables: string[] = [];
  const hiddenColumns: string[] = [];
  const strippedSampleColumns: string[] = [];

  for (const tbl of tables) {
    const policy = findTablePolicy(user, tbl);
    const isVisible = options.enableMetadataPrefilter
      ? Boolean(policy?.visible)
      : true;

    if (isVisible) {
      visibleTables.push(tbl.fullName);
      for (const col of tbl.columns) {
        const colAccess = policy?.columns[col.name] ?? 'allow';
        if (options.enableMetadataPrefilter && colAccess === 'deny') {
          hiddenColumns.push(`${tbl.tableName}.${col.name}`);
          continue;
        }
        if (options.disableSensitiveSamples && col.sensitive) {
          strippedSampleColumns.push(`${tbl.tableName}.${col.name}`);
        } else if (options.enableMetadataPrefilter && !policy?.allowSampleValues) {
          strippedSampleColumns.push(`${tbl.tableName}.${col.name}`);
        }
      }
    } else {
      hiddenTables.push(tbl.fullName);
    }
  }

  steps.push({
    step: 2,
    title: '本体元数据与字段可见性预过滤',
    status:
      !options.enableMetadataPrefilter
        ? 'filtered'
        : hiddenTables.length > 0 || hiddenColumns.length > 0 || strippedSampleColumns.length > 0
          ? 'filtered'
          : 'allow',
    summary: options.enableMetadataPrefilter
      ? `可见表 ${visibleTables.length} 张 · 隐藏无权表 ${hiddenTables.length} 张 · 隐藏不可见字段 ${hiddenColumns.length} 个 · 剥离样本 ${strippedSampleColumns.length} 个`
      : '未开启本体元数据预过滤，全部表与字段结构将暴露给 LLM 召回上下文',
    details: [
      `可见语义表：${visibleTables.join('、') || '无'}`,
      ...(hiddenTables.length > 0 ? [`已隐藏无权表：${hiddenTables.join('、')}`] : []),
      ...(hiddenColumns.length > 0
        ? [`已对 SSO 用户隐藏不可见字段（LLM 不可感知）：${hiddenColumns.join('、')}`]
        : ['字段可见性：当前可见表内无被隐藏字段']),
      `敏感样本策略：${options.disableSensitiveSamples ? '已禁用敏感列样本值写入与召回' : '允许回传样本值（存在侧信道泄露风险）'}`,
    ],
  });

  // Step 3: SQL AST Security & Guardrails
  const parsed = parseSqlBasic(sql);
  const matchedTables: OntologyTableDef[] = [];
  for (const refName of parsed.tables) {
    const found = tables.find(
      (t) =>
        t.fullName.toLowerCase() === refName ||
        t.tableName.toLowerCase() === refName
    );
    if (found) matchedTables.push(found);
  }

  const jdbcUrlMasked = buildMaskedJdbcUrl(options, user);

  // Guard 3a: Multiple statements or non-SELECT
  if (parsed.hasMultipleStatements || !parsed.isReadOnly) {
    const reason = parsed.hasMultipleStatements
      ? '检测到多语句 SQL 拼接，已出于安全策略阻断执行。'
      : parsed.blockedKeyword
        ? `检测到非只读关键字 ${parsed.blockedKeyword}，本体 MCP 仅允许只读 SELECT 查询。`
        : '无法识别为合法的只读 SELECT / WITH 查询语句。';

    steps.push({
      step: 3,
      title: 'SQL 安全校验（sqlglot AST 守卫）',
      status: 'deny',
      summary: reason,
      details: [`原始 SQL：${sql.trim()}`],
    });
    steps.push({
      step: 4,
      title: 'Dataphin JDBC 代理执行器',
      status: 'deny',
      summary: '前置安全校验未通过，未向湖仓发起任何 JDBC 连接。',
      details: [`目标连接模板（未触发）：${jdbcUrlMasked}`],
    });
    steps.push({
      step: 5,
      title: '结果返回与审计留痕',
      status: 'deny',
      summary: '返回 403 Forbidden，已记录阻断审计事件。',
      details: [reason],
    });

    return {
      id: traceId,
      timestamp,
      userId: user.id,
      userName: user.name,
      userRole: user.role,
      authMethod,
      question,
      inputSql: sql.trim(),
      effectiveSql: '',
      referencedTables: parsed.tables,
      referencedColumns: parsed.columns,
      jdbcUrlMasked,
      delegationEnabled: options.enableJdbcDelegation,
      accountType: user.accountType,
      delegationUid: user.delegationUid,
      decision: 'deny',
      decisionReason: reason,
      httpStatus: 403,
      visibleTables,
      hiddenTables,
      hiddenColumns,
      strippedSampleColumns,
      maskedColumns: [],
      deniedColumns: [],
      appliedRowFilters: [],
      resultColumns: [],
      resultRows: [],
      emptyDueToRls: false,
      totalSourceRows: 0,
      steps,
      optionsSnapshot: { ...options },
    };
  }

  // Guard 3b: Block SELECT *
  if (parsed.hasSelectStar && options.blockSelectStar) {
    const reason = '命中策略“禁止 SELECT *”：请显式列出需要查询的字段名，以配合 Dataphin 列级权限精准校验。';
    steps.push({
      step: 3,
      title: 'SQL 安全校验（sqlglot AST 守卫）',
      status: 'deny',
      summary: '检测到 SELECT * 全列查询，已拒绝执行。',
      details: [
        reason,
        '提示：如汇总逻辑表已禁用即席 SELECT *，直接透传也会被 Dataphin 引擎拒绝。',
      ],
    });
    steps.push({
      step: 4,
      title: 'Dataphin JDBC 代理执行器',
      status: 'deny',
      summary: '已阻断全列 SQL，未下发湖仓执行。',
      details: [`目标连接模板（未触发）：${jdbcUrlMasked}`],
    });
    steps.push({
      step: 5,
      title: '结果返回与审计留痕',
      status: 'deny',
      summary: '返回 403 Forbidden，要求 LLM 重写为显式字段查询。',
      details: [reason],
    });

    return {
      id: traceId,
      timestamp,
      userId: user.id,
      userName: user.name,
      userRole: user.role,
      authMethod,
      question,
      inputSql: sql.trim(),
      effectiveSql: '',
      referencedTables: parsed.tables,
      referencedColumns: ['*'],
      jdbcUrlMasked,
      delegationEnabled: options.enableJdbcDelegation,
      accountType: user.accountType,
      delegationUid: user.delegationUid,
      decision: 'deny',
      decisionReason: reason,
      httpStatus: 403,
      visibleTables,
      hiddenTables,
      hiddenColumns,
      strippedSampleColumns,
      maskedColumns: [],
      deniedColumns: [],
      appliedRowFilters: [],
      resultColumns: [],
      resultRows: [],
      emptyDueToRls: false,
      totalSourceRows: 0,
      steps,
      optionsSnapshot: { ...options },
    };
  }

  // Primary table lookup (support single-table demo cleanly + multi-table checks)
  if (matchedTables.length === 0) {
    const reason = `未在受管本体目录中匹配到目标表：${parsed.tables.join(', ') || '未指定表'}。`;
    steps.push({
      step: 3,
      title: 'SQL 安全校验（sqlglot AST 守卫）',
      status: 'deny',
      summary: reason,
      details: ['仅允许查询已注册并完成权限同步的湖仓语义表。'],
    });
    steps.push({
      step: 4,
      title: 'Dataphin JDBC 代理执行器',
      status: 'deny',
      summary: '未知表引用，已阻止连接下发。',
      details: [],
    });
    steps.push({
      step: 5,
      title: '结果返回与审计留痕',
      status: 'deny',
      summary: '返回 403 Forbidden。',
      details: [reason],
    });

    return {
      id: traceId,
      timestamp,
      userId: user.id,
      userName: user.name,
      userRole: user.role,
      authMethod,
      question,
      inputSql: sql.trim(),
      effectiveSql: '',
      referencedTables: parsed.tables,
      referencedColumns: parsed.columns,
      jdbcUrlMasked,
      delegationEnabled: options.enableJdbcDelegation,
      accountType: user.accountType,
      delegationUid: user.delegationUid,
      decision: 'deny',
      decisionReason: reason,
      httpStatus: 403,
      visibleTables,
      hiddenTables,
      hiddenColumns,
      strippedSampleColumns,
      maskedColumns: [],
      deniedColumns: [],
      appliedRowFilters: [],
      resultColumns: [],
      resultRows: [],
      emptyDueToRls: false,
      totalSourceRows: 0,
      steps,
      optionsSnapshot: { ...options },
    };
  }

  // Enforce Table, Column & RLS independently from JDBC delegation (turning off delegation alone does NOT disable RLS!)
  const enforceRls = options.enforceRlsPredicates ?? true;
  const defaultColPolicy = options.defaultUnconfiguredColumnPolicy ?? 'deny';
  const deniedTables: string[] = [];
  const deniedColumns: string[] = [];
  const maskedColumns: string[] = [];
  const appliedRowFilters: string[] = [];

  if (enforceRls) {
    for (const tbl of matchedTables) {
      const policy = findTablePolicy(user, tbl);
      if (!policy || !policy.visible) {
        deniedTables.push(tbl.fullName);
        continue;
      }
      if (policy.rowRule) {
        const rhs = policy.rowRule.values.map((v) => `'${v}'`).join(', ');
        const expr =
          policy.rowRule.operator === 'IN'
            ? `${policy.rowRule.column} IN (${rhs})`
            : `${policy.rowRule.column} = ${rhs}`;
        appliedRowFilters.push(`${tbl.tableName}.${expr}`);
      }
    }

    if (deniedTables.length > 0) {
      const reason = `当前用户 ${user.name}（${user.delegationUid}）无权访问目标表：${deniedTables.join('、')}。`;
      steps.push({
        step: 3,
        title: 'SQL 安全校验（sqlglot AST 守卫）',
        status: 'deny',
        summary: `拦截到未授权表访问：${deniedTables.join('、')}`,
        details: [
          reason,
          options.enableMetadataPrefilter
            ? '说明：即使绕过本体预过滤直接输入 SQL，权限守卫与 Dataphin 仍会双重阻断。'
            : '提示：未开启本体预过滤时 LLM 仍可能生成无权表 SQL，最终由本层与 Dataphin 阻断。',
        ],
      });
      steps.push({
        step: 4,
        title: 'Dataphin JDBC 代理执行器',
        status: 'deny',
        summary: '表级鉴权未通过，已阻断查询执行。',
        details: [`目标委托身份：${user.accountType}=${user.delegationUid}`],
      });
      steps.push({
        step: 5,
        title: '结果返回与审计留痕',
        status: 'deny',
        summary: '返回 403 Forbidden（无表访问权限）。',
        details: [reason],
      });

      return {
        id: traceId,
        timestamp,
        userId: user.id,
        userName: user.name,
        userRole: user.role,
        authMethod,
        question,
        inputSql: sql.trim(),
        effectiveSql: '',
        referencedTables: matchedTables.map((t) => t.fullName),
        referencedColumns: parsed.columns,
        jdbcUrlMasked,
        delegationEnabled: options.enableJdbcDelegation,
        rlsEnforced: true,
        accountType: user.accountType,
        delegationUid: user.delegationUid,
        decision: 'deny',
        decisionReason: reason,
        httpStatus: 403,
        visibleTables,
        hiddenTables,
        hiddenColumns,
        strippedSampleColumns,
        maskedColumns: [],
        deniedColumns: [],
        appliedRowFilters: [],
        resultColumns: [],
        resultRows: [],
        emptyDueToRls: false,
        totalSourceRows: 0,
        steps,
        optionsSnapshot: { ...options },
      };
    }

    const primaryTable = matchedTables[0];
    const primaryPolicy = findTablePolicy(user, primaryTable);
    const requestedCols = parsed.hasSelectStar
      ? primaryTable.columns.map((c) => c.name)
      : parsed.columns.length > 0
        ? parsed.columns
        : primaryTable.columns.map((c) => c.name);

    for (const colName of requestedCols) {
      const explicit = primaryPolicy?.columns[colName];
      const access: ColumnAccess = explicit ?? defaultColPolicy;
      if (access === 'deny') {
        deniedColumns.push(colName);
      } else if (access === 'mask') {
        maskedColumns.push(colName);
      }
    }

    if (deniedColumns.length > 0) {
      const reason = `命中列级权限拦截：当前用户 ${user.name} 无权查询字段 ${deniedColumns.join('、')}。`;
      steps.push({
        step: 3,
        title: 'SQL 安全校验（sqlglot AST 守卫）',
        status: 'deny',
        summary: `拦截到未授权字段：${deniedColumns.join('、')}`,
        details: [
          reason,
          '建议：在权限策略中显式授权字段，或引导用户改用脱敏汇总指标。',
        ],
      });
      steps.push({
        step: 4,
        title: 'Dataphin JDBC 代理执行器',
        status: 'deny',
        summary: '列级权限校验未通过，未下发湖仓执行。',
        details: [`目标委托身份：${user.accountType}=${user.delegationUid}`],
      });
      steps.push({
        step: 5,
        title: '结果返回与审计留痕',
        status: 'deny',
        summary: '返回 403 Forbidden（无列级访问权限）。',
        details: [reason],
      });

      return {
        id: traceId,
        timestamp,
        userId: user.id,
        userName: user.name,
        userRole: user.role,
        authMethod,
        question,
        inputSql: sql.trim(),
        effectiveSql: '',
        referencedTables: matchedTables.map((t) => t.fullName),
        referencedColumns: requestedCols,
        jdbcUrlMasked,
        delegationEnabled: options.enableJdbcDelegation,
        rlsEnforced: true,
        accountType: user.accountType,
        delegationUid: user.delegationUid,
        decision: 'deny',
        decisionReason: reason,
        httpStatus: 403,
        visibleTables,
        hiddenTables,
        hiddenColumns,
        strippedSampleColumns,
        maskedColumns,
        deniedColumns,
        appliedRowFilters,
        resultColumns: [],
        resultRows: [],
        emptyDueToRls: false,
        totalSourceRows: 0,
        steps,
        optionsSnapshot: { ...options },
      };
    }
  }

  // Execute query simulation on primary table
  const primaryTable = matchedTables[0];
  const primaryPolicy = findTablePolicy(user, primaryTable);
  const selectedColNames = parsed.hasSelectStar
    ? primaryTable.columns.map((c) => c.name)
    : parsed.columns.length > 0
      ? parsed.columns.filter((c) => primaryTable.columns.some((def) => def.name === c))
      : primaryTable.columns.map((c) => c.name);

  const resultColumns = selectedColNames.length > 0
    ? selectedColNames
    : primaryTable.columns.map((c) => c.name);

  const totalSourceRows = primaryTable.rows.length;

  let filteredRows = [...primaryTable.rows];
  if (enforceRls && primaryPolicy?.rowRule) {
    const rule = primaryPolicy.rowRule;
    filteredRows = filteredRows.filter((row) =>
      rule.values.includes(String(row[rule.column] ?? ''))
    );
  }

  const finalRows = filteredRows.map((row) => {
    const out: Record<string, string | number> = {};
    for (const colName of resultColumns) {
      const colDef = primaryTable.columns.find((c) => c.name === colName);
      const rawVal = row[colName];
      const effectiveAccess = primaryPolicy?.columns[colName] ?? defaultColPolicy;
      if (enforceRls && effectiveAccess === 'mask') {
        out[colName] = formatMaskValue(rawVal, colDef?.maskStrategy);
      } else {
        out[colName] = rawVal;
      }
    }
    return out;
  });

  const emptyDueToRls =
    enforceRls &&
    Boolean(primaryPolicy?.rowRule) &&
    finalRows.length === 0 &&
    totalSourceRows > 0;

  const hasRlsFilter = enforceRls && appliedRowFilters.length > 0;
  const hasMasking = enforceRls && maskedColumns.length > 0;
  const isDelegationOffRisk = !options.enableJdbcDelegation;

  const effectiveSql =
    enforceRls && primaryPolicy?.rowRule
      ? `${sql.trim().replace(/;$/, '')}\n/* 网关强制注入行级过滤 (RLS) */\nWHERE ${primaryPolicy.rowRule.column} ${
          primaryPolicy.rowRule.operator === 'IN'
            ? `IN (${primaryPolicy.rowRule.values.map((v) => `'${v}'`).join(', ')})`
            : `= '${primaryPolicy.rowRule.values[0]}'`
        }`
      : sql.trim();

  const decision: DecisionStatus = !enforceRls || isDelegationOffRisk
    ? 'filtered'
    : hasRlsFilter || hasMasking
      ? 'filtered'
      : 'allow';

  const decisionReason = !enforceRls
    ? '警告：已显式关闭 RLS 行级过滤策略！生产环境严禁关闭。'
    : isDelegationOffRisk
      ? '提醒：已关闭 JDBC 身份代理模式（使用平台公共 AK），但网关侧 RLS 与字段脱敏仍独立强制生效。'
      : emptyDueToRls
        ? `行级权限已生效（${appliedRowFilters.join('；')}），但当前用户无匹配数据行（返回 0 行，非业务无数据）。`
        : hasRlsFilter && hasMasking
          ? `已按行级规则过滤（${appliedRowFilters.join('；')}）并对敏感字段脱敏（${maskedColumns.join('、')}）。`
          : hasRlsFilter
            ? `已按行级规则过滤（${appliedRowFilters.join('；')}），从 ${totalSourceRows} 行中返回 ${finalRows.length} 行。`
            : hasMasking
              ? `已对敏感字段脱敏（${maskedColumns.join('、')}），共返回 ${finalRows.length} 行。`
              : `权限校验全部通过，共返回 ${finalRows.length} 行。`;

  steps.push({
    step: 3,
    title: 'SQL 安全校验（AST + 投影血缘守卫）',
    status: parsed.hasSelectStar && !options.blockSelectStar ? 'filtered' : 'allow',
    summary: parsed.hasSelectStar
      ? '未开启禁 SELECT * 策略，已放行全列查询（不推荐用于汇总逻辑表）'
      : `已验证只读显式列 SQL（${resultColumns.join(', ')}）`,
    details: [
      `引用目标表：${matchedTables.map((t) => t.fullName).join('、')}`,
      `解析字段列表：${resultColumns.join(', ')}`,
      `未配置字段默认策略：${defaultColPolicy}`,
    ],
  });

  steps.push({
    step: 4,
    title: 'Dataphin JDBC 代理执行器',
    status: isDelegationOffRisk ? 'filtered' : 'allow',
    summary: isDelegationOffRisk
      ? '以平台公共 AK 直连执行（网关 RLS 仍保持独立强制执行）'
      : `已携带 ${user.accountType}=${user.delegationUid} 通过代理模式执行`,
    details: [
      `JDBC URL（脱敏凭证）：${jdbcUrlMasked}`,
      ...(appliedRowFilters.length > 0
        ? [`已强制注入行级条件：${appliedRowFilters.join('；')}`]
        : ['行级规则：当前用户无额外行级过滤']),
    ],
  });

  steps.push({
    step: 5,
    title: '结果返回与审计留痕',
    status: decision,
    summary: emptyDueToRls
      ? '返回 0 行 · 已附加“受行级权限限制”语义提示'
      : `返回 ${finalRows.length} / ${totalSourceRows} 行${hasMasking ? ` · 脱敏字段 ${maskedColumns.length} 个` : ''}`,
    details: [decisionReason],
  });

  return {
    id: traceId,
    timestamp,
    userId: user.id,
    userName: user.name,
    userRole: user.role,
    authMethod,
    question,
    inputSql: sql.trim(),
    effectiveSql,
    referencedTables: matchedTables.map((t) => t.fullName),
    referencedColumns: resultColumns,
    jdbcUrlMasked,
    delegationEnabled: options.enableJdbcDelegation,
    rlsEnforced: enforceRls,
    accountType: user.accountType,
    delegationUid: user.delegationUid,
    decision,
    decisionReason,
    httpStatus: 200,
    visibleTables,
    hiddenTables,
    hiddenColumns,
    strippedSampleColumns,
    maskedColumns,
    deniedColumns: [],
    appliedRowFilters,
    resultColumns,
    resultRows: finalRows,
    emptyDueToRls,
    totalSourceRows,
    steps,
    optionsSnapshot: { ...options },
  };
}
