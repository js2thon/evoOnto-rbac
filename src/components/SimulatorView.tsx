import { useEffect, useState } from 'react';
import {
  Play,
  Download,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Copy,
  Check,
  ShieldOff,
  Eye,
} from 'lucide-react';
import {
  AutoOntologyRole,
  DecisionStatus,
  EvaluationTrace,
  OntologyTableDef,
  SimulatorOptions,
  UserProfile,
} from '../types/governance';
import { PRESET_SCENARIOS, ROLE_LABELS } from '../data/seed';
import { api, type FilteredCatalogTable } from '../lib/api';

interface SimulatorViewProps {
  currentUserRole: AutoOntologyRole;
  users: UserProfile[];
  tables: OntologyTableDef[];
  options: SimulatorOptions;
  onOptionsChange: (next: SimulatorOptions) => void;
  onAuditUpdated: () => void;
}

function decisionMeta(status: DecisionStatus) {
  if (status === 'allow') {
    return {
      label: '放行执行',
      colorClass: 'text-emerald-800',
      icon: CheckCircle2,
    };
  }
  if (status === 'filtered') {
    return {
      label: '过滤 / 脱敏 / 降级提醒',
      colorClass: 'text-amber-800',
      icon: AlertTriangle,
    };
  }
  return {
    label: '阻断拒绝 (403)',
    colorClass: 'text-red-700',
    icon: XCircle,
  };
}

export function SimulatorView({
  currentUserRole,
  users,
  options,
  onOptionsChange,
  onAuditUpdated,
}: SimulatorViewProps) {
  const isAdmin = currentUserRole === 'admin';
  const [selectedUserId, setSelectedUserId] = useState<string>(users[0]?.id ?? '');
  const [question, setQuestion] = useState<string>(PRESET_SCENARIOS[0].question);
  const [sql, setSql] = useState<string>(PRESET_SCENARIOS[0].sql);
  const [activePresetId, setActivePresetId] = useState<string>(PRESET_SCENARIOS[0].id);

  const [trace, setTrace] = useState<EvaluationTrace | null>(null);
  const [proxyHeaders, setProxyHeaders] = useState<Record<string, string> | null>(null);
  const [catalogTables, setCatalogTables] = useState<FilteredCatalogTable[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedJdbc, setCopiedJdbc] = useState(false);

  const activeUser = users.find((u) => u.id === selectedUserId) ?? users[0];

  useEffect(() => {
    if (!selectedUserId && users[0]) {
      setSelectedUserId(users[0].id);
    }
  }, [users, selectedUserId]);

  useEffect(() => {
    if (!activeUser) return;
    api
      .getCatalog(isAdmin ? activeUser.id : undefined)
      .then((res) => setCatalogTables(res.tables))
      .catch(() => setCatalogTables([]));
  }, [activeUser?.id, isAdmin, options.disableSensitiveSamples]);

  const executeQuery = async (targetUserId: string, q: string, s: string) => {
    setRunning(true);
    setError(null);
    try {
      const res = await api.runMcpQuery({
        question: q,
        sql: s,
        simulateUserId: isAdmin ? targetUserId : undefined,
        options: isAdmin ? options : undefined,
      });
      setTrace(res.trace);
      setProxyHeaders(res.signedProxyHeadersMasked);
      onAuditUpdated();
    } catch (err) {
      setError((err as Error).message || '执行服务端校验失败。');
    } finally {
      setRunning(false);
    }
  };

  const handleRun = () => {
    if (!activeUser) return;
    void executeQuery(activeUser.id, question, sql);
  };

  const applyPreset = (presetId: string) => {
    const preset = PRESET_SCENARIOS.find((p) => p.id === presetId);
    if (!preset) return;
    setActivePresetId(preset.id);
    setQuestion(preset.question);
    setSql(preset.sql);
    const recommendedUser =
      isAdmin
        ? users.find((u) => u.id === preset.recommendedUserId) ?? activeUser
        : activeUser;
    if (recommendedUser) {
      setSelectedUserId(recommendedUser.id);
      void executeQuery(recommendedUser.id, preset.question, preset.sql);
    }
  };

  const handleCopyJdbc = async () => {
    if (!trace) return;
    await navigator.clipboard.writeText(trace.jdbcUrlMasked);
    setCopiedJdbc(true);
    setTimeout(() => setCopiedJdbc(false), 1800);
  };

  const handleExportTrace = () => {
    if (!trace) return;
    const blob = new Blob(
      [JSON.stringify({ trace, signedProxyHeadersMasked: proxyHeaders }, null, 2)],
      { type: 'application/json;charset=utf-8' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${trace.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const meta = trace ? decisionMeta(trace.decision) : null;
  const MetaIcon = meta?.icon;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            MCP 问答权限仿真工作台
          </h1>
          <p className="text-sm text-slate-600">
            每次点击直接调用服务端 <span className="font-mono text-xs">POST /api/mcp/query</span> 与 <span className="font-mono text-xs">GET /api/ontology/catalog</span>，实时校验表/字段可见性、生成 HMAC 签名透传头并写入审计日志。
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {trace && (
            <button
              type="button"
              onClick={handleExportTrace}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-4 h-4" />
              导出校验 JSON
            </button>
          )}
          <button
            type="button"
            disabled={running}
            onClick={handleRun}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
          >
            <Play className="w-4 h-4" />
            {running ? '校验中…' : '执行服务端校验'}
          </button>
        </div>
      </div>

      {error && (
        <p className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-2.5">
          {error}
        </p>
      )}

      {/* Preset Scenario Selector */}
      <div className="space-y-2">
        <p className="text-xs font-medium text-slate-500">快捷验证用例</p>
        <div className="flex flex-wrap gap-2">
          {PRESET_SCENARIOS.map((preset) => {
            const active = preset.id === activePresetId;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => applyPreset(preset.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white border-slate-900'
                    : 'bg-white text-slate-700 border-slate-200 hover:border-slate-400'
                }`}
              >
                {preset.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Request Builder & Guardrail Switches */}
        <div className="xl:col-span-5 space-y-6">
          <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
            <div className="p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-900">1. 调用身份与请求内容</h2>

              <div className="space-y-1">
                <label className="block text-xs text-slate-500">
                  {isAdmin ? '选择模拟的 SSO / 本地用户（管理员可切换）' : '当前登录用户（非管理员锁定为本人）'}
                </label>
                <select
                  disabled={!isAdmin}
                  value={selectedUserId}
                  onChange={(e) => setSelectedUserId(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white disabled:bg-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.name}（{ROLE_LABELS[u.role]} · {u.delegationUid}）
                    </option>
                  ))}
                </select>
              </div>

              {activeUser && (
                <p className="text-xs text-slate-500 font-mono">
                  映射上下文：{activeUser.accountType}={activeUser.delegationUid} · role={activeUser.role}
                </p>
              )}

              <div className="space-y-1">
                <label className="block text-xs text-slate-500">自然语言提问（MCP Tool 输入）</label>
                <input
                  type="text"
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="space-y-1">
                <label className="block text-xs text-slate-500">
                  候选 SQL（可手动改成 SELECT * 或无权字段测试拦截）
                </label>
                <textarea
                  rows={4}
                  value={sql}
                  onChange={(e) => setSql(e.target.value)}
                  className="w-full px-3 py-2.5 text-xs font-mono leading-relaxed border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 bg-slate-50"
                />
              </div>
            </div>

            {isAdmin && (
              <div className="p-5 space-y-3">
                <h2 className="text-sm font-semibold text-slate-900">2. 安全策略开关（实时同步服务端）</h2>
                <div className="space-y-2.5 text-sm">
                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={options.enableJdbcDelegation}
                      onChange={(e) =>
                        onOptionsChange({ ...options, enableJdbcDelegation: e.target.checked })
                      }
                      className="w-4 h-4 mt-0.5 accent-blue-700"
                    />
                    <span>
                      <span className="font-medium text-slate-900">启用 Dataphin JDBC 代理模式</span>
                      <span className="block text-xs text-slate-500">
                        动态注入 delegation_uid；关闭后退化为单一公共 AK。
                      </span>
                    </span>
                  </label>

                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={options.enableMetadataPrefilter}
                      onChange={(e) =>
                        onOptionsChange({ ...options, enableMetadataPrefilter: e.target.checked })
                      }
                      className="w-4 h-4 mt-0.5 accent-blue-700"
                    />
                    <span>
                      <span className="font-medium text-slate-900">开启本体元数据与字段可见性预过滤</span>
                      <span className="block text-xs text-slate-500">
                        LLM 召回前剔除无权表与不可见字段。
                      </span>
                    </span>
                  </label>

                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={options.blockSelectStar}
                      onChange={(e) =>
                        onOptionsChange({ ...options, blockSelectStar: e.target.checked })
                      }
                      className="w-4 h-4 mt-0.5 accent-blue-700"
                    />
                    <span>
                      <span className="font-medium text-slate-900">强制禁止 SELECT *</span>
                      <span className="block text-xs text-slate-500">
                        要求显式列出字段，适配 Dataphin 列级校验。
                      </span>
                    </span>
                  </label>

                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={options.disableSensitiveSamples}
                      onChange={(e) =>
                        onOptionsChange({ ...options, disableSensitiveSamples: e.target.checked })
                      }
                      className="w-4 h-4 mt-0.5 accent-blue-700"
                    />
                    <span>
                      <span className="font-medium text-slate-900">禁用敏感字段样本值</span>
                      <span className="block text-xs text-slate-500">
                        阻止敏感明文样本回传至模型上下文。
                      </span>
                    </span>
                  </label>
                </div>
              </div>
            )}
          </div>

          {/* Server-Filtered Ontology Catalog Preview */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
              <h2 className="text-xs font-semibold text-slate-700 flex items-center gap-1.5">
                <Eye className="w-3.5 h-3.5 text-slate-500" />
                该用户可见的本体字段视图（服务端已裁剪）
              </h2>
              <span className="text-xs text-slate-500 tabular-nums">{catalogTables.length} 张表</span>
            </div>
            {catalogTables.length === 0 ? (
              <div className="p-5 text-xs text-slate-500">
                当前用户无任何可见的本体表。
              </div>
            ) : (
              <div className="divide-y divide-slate-200 text-xs">
                {catalogTables.map((t) => (
                  <div key={t.id} className="p-4 space-y-1.5">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="font-semibold text-slate-900">{t.displayName}</span>
                      <span className="text-slate-500 tabular-nums">
                        已隐藏 {t.hiddenColumnCount} 个字段
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-slate-500">{t.fullName}</p>
                    <p className="text-slate-700 leading-relaxed font-mono text-[11px]">
                      可见列：{t.columns.map((c) => `${c.name}${c.access === 'mask' ? '(脱敏)' : ''}`).join(', ')}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right: Trace & Results */}
        <div className="xl:col-span-7 space-y-6">
          {trace && meta && MetaIcon ? (
            <>
              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className={`inline-flex items-center gap-2 text-sm font-semibold ${meta.colorClass}`}>
                    <MetaIcon className="w-4 h-4 shrink-0" />
                    <span>{meta.label}</span>
                  </div>
                  <span className="font-mono text-xs text-slate-500 tabular-nums">
                    HTTP {trace.httpStatus} · {trace.timestamp}
                  </span>
                </div>
                <p className="text-sm text-slate-800 leading-relaxed">{trace.decisionReason}</p>
                {!trace.delegationEnabled && (
                  <p className="flex items-start gap-2 text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg p-3">
                    <ShieldOff className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>
                      当前处于“无代理降级对照模式”：请求绕过了 {trace.userName} 的行/列级隔离，实际生产环境中必须强制启用 JDBC 代理模式。
                    </span>
                  </p>
                )}
              </div>

              {proxyHeaders && (
                <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-700">
                    服务端签名的内部透传头（HMAC-SHA256）
                  </h3>
                  <pre className="p-3 bg-slate-900 text-slate-100 rounded-lg font-mono text-[11px] overflow-x-auto leading-relaxed">
                    {Object.entries(proxyHeaders)
                      .map(([k, v]) => `${k}: ${v}`)
                      .join('\n')}
                  </pre>
                </div>
              )}

              <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-slate-700">
                    生成的 Dataphin JDBC 连接串（凭证占位符脱敏）
                  </h3>
                  <button
                    type="button"
                    onClick={handleCopyJdbc}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
                  >
                    {copiedJdbc ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedJdbc ? '已复制' : '复制'}
                  </button>
                </div>
                <pre className="p-3 bg-slate-900 text-slate-100 rounded-lg font-mono text-xs overflow-x-auto leading-relaxed">
                  {trace.jdbcUrlMasked}
                </pre>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
                <div className="px-5 py-3 bg-slate-50 rounded-t-xl">
                  <h3 className="text-xs font-semibold text-slate-600">链路执行轨迹</h3>
                </div>
                {trace.steps.map((s) => {
                  const sMeta = decisionMeta(s.status);
                  const SIcon = sMeta.icon;
                  return (
                    <div key={s.step} className="p-4 space-y-1.5">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-2 text-sm font-medium text-slate-900">
                          <span className="font-mono text-xs text-slate-400 tabular-nums">
                            0{s.step}
                          </span>
                          <span>{s.title}</span>
                        </div>
                        <span className={`inline-flex items-center gap-1 text-xs font-medium shrink-0 ${sMeta.colorClass}`}>
                          <SIcon className="w-3.5 h-3.5" />
                          {s.status === 'allow' ? '通过' : s.status === 'filtered' ? '受控生效' : '已拦截'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-700 pl-6">{s.summary}</p>
                      {s.details.length > 0 && (
                        <ul className="pl-6 space-y-0.5 text-[11px] font-mono text-slate-500">
                          {s.details.map((d, idx) => (
                            <li key={idx} className="break-all">
                              {d}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  );
                })}
              </div>

              {trace.httpStatus === 200 && (
                <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                  <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-slate-600">
                      实际下发 SQL 与返回结果集
                    </h3>
                    <span className="text-xs text-slate-500 tabular-nums">
                      返回 {trace.resultRows.length} / {trace.totalSourceRows} 行
                    </span>
                  </div>

                  {trace.effectiveSql && (
                    <pre className="px-5 py-3 bg-slate-900 text-slate-100 font-mono text-xs overflow-x-auto leading-relaxed">
                      {trace.effectiveSql}
                    </pre>
                  )}

                  {trace.resultRows.length === 0 ? (
                    <div className="p-6 text-center space-y-1.5">
                      <p className="text-sm font-medium text-slate-900">
                        {trace.emptyDueToRls ? '查询结果为空（受行级数据权限过滤）' : '未查询到匹配数据'}
                      </p>
                      <p className="text-xs text-slate-500 max-w-md mx-auto">
                        {trace.emptyDueToRls
                          ? `当前用户命中 Dataphin 行级规则（${trace.appliedRowFilters.join('；')}）。MCP 应明确告知“受数据权限限制”，而非“业务没有订单”。`
                          : '请调整 SQL 或筛选条件后重新执行校验。'}
                      </p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse min-w-[520px]">
                        <thead>
                          <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-600">
                            {trace.resultColumns.map((col) => (
                              <th key={col} className="py-2.5 px-4 font-mono">
                                {col}
                                {trace.maskedColumns.includes(col) && (
                                  <span className="ml-1 font-sans text-amber-700">(脱敏)</span>
                                )}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 text-xs font-mono">
                          {trace.resultRows.map((row, idx) => (
                            <tr key={idx} className="hover:bg-slate-50/60">
                              {trace.resultColumns.map((col) => {
                                const val = row[col];
                                return (
                                  <td
                                    key={col}
                                    className={`py-2.5 px-4 text-slate-800 ${
                                      typeof val === 'number' ? 'tabular-nums' : ''
                                    }`}
                                  >
                                    {typeof val === 'number'
                                      ? val.toLocaleString('zh-CN')
                                      : String(val)}
                                  </td>
                                );
                              })}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </>
          ) : (
            <div className="bg-white border border-slate-200 rounded-xl p-12 text-center space-y-3">
              <p className="text-sm font-medium text-slate-900">尚未执行服务端校验</p>
              <p className="text-xs text-slate-500">
                点击右上角「执行服务端校验」或任一快捷用例，即可查看服务端返回的 HMAC 签名头、字段裁剪轨迹与过滤结果。
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
