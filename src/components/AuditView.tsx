import { useMemo, useState } from 'react';
import {
  Search,
  Download,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
  GitCompareArrows,
} from 'lucide-react';
import { AuditLogEntry, DecisionStatus } from '../types/governance';
import { AUTH_METHOD_LABELS, ROLE_LABELS } from '../data/seed';

interface AuditViewProps {
  logs: AuditLogEntry[];
  onRefresh?: () => void;
  onClearLogs: () => void;
}

const PLACEHOLDER_QUESTIONS = new Set([
  'api / mcp 即席本体问答',
  'mcp execute_sql 调用',
]);

function normalizeQuestionKey(raw: string): string {
  return (raw || '').trim().toLowerCase().replace(/\s+/g, ' ');
}

function normalizeSqlForCompare(raw: string): string {
  return (raw || '').trim().toLowerCase().replace(/;+\s*$/, '').replace(/\s+/g, ' ');
}

function isConsoleChannel(authMethod: AuditLogEntry['authMethod']): boolean {
  return authMethod === 'session_cookie';
}

type ConsistencyStatus = 'match' | 'sql_diff_same_result' | 'mismatch' | 'single_channel';

interface QuestionComparisonRow {
  key: string;
  question: string;
  consoleLog?: AuditLogEntry;
  mcpLog?: AuditLogEntry;
  status: ConsistencyStatus;
}

export function AuditView({ logs, onRefresh, onClearLogs }: AuditViewProps) {
  const [viewMode, setViewMode] = useState<'logs' | 'consistency'>('logs');
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<'all' | DecisionStatus>('all');
  const [consistencyFilter, setConsistencyFilter] = useState<'all' | 'paired' | 'diff'>('all');
  const [selectedLogId, setSelectedLogId] = useState<string | null>(logs[0]?.id ?? null);
  const [selectedCompareKey, setSelectedCompareKey] = useState<string | null>(null);

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((entry) => {
      if (decisionFilter !== 'all' && entry.decision !== decisionFilter) {
        return false;
      }
      if (!q) return true;
      return (
        entry.userName.toLowerCase().includes(q) ||
        entry.delegationUid.toLowerCase().includes(q) ||
        entry.question.toLowerCase().includes(q) ||
        entry.sql.toLowerCase().includes(q) ||
        entry.targetTables.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [logs, search, decisionFilter]);

  const activeLog =
    filteredLogs.find((l) => l.id === selectedLogId) ?? filteredLogs[0] ?? null;

  const comparisonRows = useMemo<QuestionComparisonRow[]>(() => {
    const groups = new Map<
      string,
      { question: string; consoleLog?: AuditLogEntry; mcpLog?: AuditLogEntry }
    >();
    // logs are newest-first from server
    for (const log of logs) {
      const key = normalizeQuestionKey(log.question);
      if (!key || PLACEHOLDER_QUESTIONS.has(key)) continue;
      let grp = groups.get(key);
      if (!grp) {
        grp = { question: log.question.trim() };
        groups.set(key, grp);
      }
      if (isConsoleChannel(log.authMethod)) {
        if (!grp.consoleLog) grp.consoleLog = log;
      } else if (!grp.mcpLog) {
        grp.mcpLog = log;
      }
    }

    const rows: QuestionComparisonRow[] = [];
    for (const [key, grp] of groups.entries()) {
      let status: ConsistencyStatus = 'single_channel';
      if (grp.consoleLog && grp.mcpLog) {
        const sameDecision = grp.consoleLog.decision === grp.mcpLog.decision;
        const sameRows = grp.consoleLog.returnedRows === grp.mcpLog.returnedRows;
        const sameSql =
          normalizeSqlForCompare(grp.consoleLog.sql) ===
          normalizeSqlForCompare(grp.mcpLog.sql);
        if (sameDecision && sameRows && sameSql) status = 'match';
        else if (sameDecision && sameRows) status = 'sql_diff_same_result';
        else status = 'mismatch';
      }
      rows.push({ key, ...grp, status });
    }
    const order: Record<ConsistencyStatus, number> = {
      mismatch: 0,
      sql_diff_same_result: 1,
      match: 2,
      single_channel: 3,
    };
    rows.sort((a, b) => order[a.status] - order[b.status]);
    return rows;
  }, [logs]);

  const consistencyStats = useMemo(() => {
    const paired = comparisonRows.filter((r) => r.status !== 'single_channel').length;
    const match = comparisonRows.filter((r) => r.status === 'match').length;
    const sqlDiff = comparisonRows.filter((r) => r.status === 'sql_diff_same_result').length;
    const mismatch = comparisonRows.filter((r) => r.status === 'mismatch').length;
    return { paired, match, sqlDiff, mismatch };
  }, [comparisonRows]);

  const filteredComparisons = useMemo(() => {
    const q = search.trim().toLowerCase();
    return comparisonRows.filter((row) => {
      if (consistencyFilter === 'paired' && row.status === 'single_channel') return false;
      if (
        consistencyFilter === 'diff' &&
        row.status !== 'mismatch' &&
        row.status !== 'sql_diff_same_result'
      ) {
        return false;
      }
      if (!q) return true;
      return (
        row.question.toLowerCase().includes(q) ||
        (row.consoleLog?.sql || '').toLowerCase().includes(q) ||
        (row.mcpLog?.sql || '').toLowerCase().includes(q)
      );
    });
  }, [comparisonRows, consistencyFilter, search]);

  const activeComparison =
    filteredComparisons.find((r) => r.key === selectedCompareKey) ??
    filteredComparisons[0] ??
    null;

  const handleExportCsv = () => {
    const headers = [
      'timestamp',
      'user_name',
      'delegation_uid',
      'role',
      'auth_method',
      'delegation_enabled',
      'decision',
      'http_status',
      'returned_rows',
      'target_tables',
      'question',
      'sql',
      'summary',
    ];
    const escape = (val: string | number | boolean) =>
      `"${String(val).replace(/"/g, '""')}"`;
    const rows = filteredLogs.map((l) =>
      [
        l.timestamp,
        l.userName,
        l.delegationUid,
        l.role,
        l.authMethod,
        l.delegationEnabled,
        l.decision,
        l.httpStatus,
        l.returnedRows,
        l.targetTables.join(';'),
        l.question,
        l.sql,
        l.summary,
      ]
        .map(escape)
        .join(',')
    );
    const csv = `\uFEFF${headers.join(',')}\n${rows.join('\n')}`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mcp-permission-audit-logs.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            权限校验审计记录
          </h1>
          <p className="text-sm text-slate-600">
            包含 3 条初始基线用例与你在仿真工作台执行的所有查询记录，用于核对真实用户身份透传、拦截规则与返回行数。
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" />
              刷新
            </button>
          )}
          <button
            type="button"
            disabled={filteredLogs.length === 0}
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <Download className="w-4 h-4" />
            导出 CSV
          </button>
          <button
            type="button"
            onClick={onClearLogs}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <Trash2 className="w-4 h-4" />
            清空记录
          </button>
        </div>
      </div>

      {/* View Switch + Filters */}
      <div className="flex flex-col gap-3">
        <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
          <button
            type="button"
            onClick={() => setViewMode('logs')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              viewMode === 'logs'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            审计明细 ({logs.length})
          </button>
          <button
            type="button"
            onClick={() => setViewMode('consistency')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              viewMode === 'consistency'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <GitCompareArrows className="w-3.5 h-3.5" />
            双端一致性对比 ({consistencyStats.paired})
          </button>
        </div>

        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="relative w-full md:max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索用户名、delegation_uid、用户提问、表名或 SQL..."
              className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          {viewMode === 'logs' ? (
            <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
              {(
                [
                  { id: 'all', label: '全部' },
                  { id: 'allow', label: '放行' },
                  { id: 'filtered', label: '过滤 / 脱敏' },
                  { id: 'deny', label: '阻断' },
                ] as const
              ).map((tab) => {
                const active = decisionFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setDecisionFilter(tab.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="inline-flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
              {(
                [
                  { id: 'all', label: '全部问题' },
                  { id: 'paired', label: '仅双端可比' },
                  { id: 'diff', label: '仅看差异' },
                ] as const
              ).map((tab) => {
                const active = consistencyFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setConsistencyFilter(tab.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Consistency Comparison Mode */}
      {viewMode === 'consistency' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs text-slate-500">双端可比问题</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900">
                {consistencyStats.paired}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs text-slate-500">完全一致</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums text-emerald-700">
                {consistencyStats.match}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs text-slate-500">SQL 不同 / 结果一致</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums text-amber-700">
                {consistencyStats.sqlDiff}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs text-slate-500">裁决或行数存在差异</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums text-red-700">
                {consistencyStats.mismatch}
              </p>
            </div>
          </div>

          {filteredComparisons.length === 0 ? (
            <div className="bg-white border border-slate-200 rounded-xl p-12 text-center space-y-2">
              <p className="text-sm font-medium text-slate-900">暂无可对比的提问记录</p>
              <p className="text-xs text-slate-500">
                在管控台「智能问答」与外部 MCP 客户端（调用时传入相同的 question 参数）提问相同问题后，即可在此自动对比 SQL、裁决与返回行数。
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
                <table className="w-full text-left border-collapse min-w-[780px]">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                      <th className="py-2.5 px-4">用户提问</th>
                      <th className="py-2.5 px-4">一致性状态</th>
                      <th className="py-2.5 px-4">管控台（最新）</th>
                      <th className="py-2.5 px-4">外部 MCP（最新）</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-xs">
                    {filteredComparisons.map((row) => {
                      const active = activeComparison?.key === row.key;
                      return (
                        <tr
                          key={row.key}
                          onClick={() => setSelectedCompareKey(row.key)}
                          className={`cursor-pointer transition-colors ${
                            active ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="py-3 px-4 max-w-[260px]">
                            <p className="font-medium text-slate-900 truncate" title={row.question}>
                              {row.question}
                            </p>
                          </td>
                          <td className="py-3 px-4 whitespace-nowrap">
                            {row.status === 'match' && (
                              <span className="inline-flex items-center gap-1 text-emerald-800 font-medium">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                完全一致
                              </span>
                            )}
                            {row.status === 'sql_diff_same_result' && (
                              <span className="inline-flex items-center gap-1 text-amber-800 font-medium">
                                <AlertTriangle className="w-3.5 h-3.5" />
                                SQL 不同（结果一致）
                              </span>
                            )}
                            {row.status === 'mismatch' && (
                              <span className="inline-flex items-center gap-1 text-red-700 font-medium">
                                <XCircle className="w-3.5 h-3.5" />
                                结果不一致
                              </span>
                            )}
                            {row.status === 'single_channel' && (
                              <span className="text-slate-500">仅单端记录</span>
                            )}
                          </td>
                          <td className="py-3 px-4 text-slate-700 whitespace-nowrap">
                            {row.consoleLog
                              ? `${row.consoleLog.decision} · ${row.consoleLog.returnedRows} 行`
                              : '—'}
                          </td>
                          <td className="py-3 px-4 text-slate-700 whitespace-nowrap">
                            {row.mcpLog
                              ? `${row.mcpLog.decision} · ${row.mcpLog.returnedRows} 行`
                              : '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {activeComparison && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  {[
                    { title: '管控台最新记录（session_cookie）', log: activeComparison.consoleLog },
                    { title: '外部 MCP 最新记录（api_token / bearer）', log: activeComparison.mcpLog },
                  ].map((side) => (
                    <div
                      key={side.title}
                      className="bg-white border border-slate-200 rounded-xl p-5 space-y-3 text-xs"
                    >
                      <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                        <p className="font-semibold text-slate-900">{side.title}</p>
                        {side.log && (
                          <span className="font-mono text-slate-500">{side.log.timestamp}</span>
                        )}
                      </div>
                      {side.log ? (
                        <>
                          <p className="text-slate-700">
                            裁决：<span className="font-medium text-slate-900">{side.log.decision}</span>
                            <span className="mx-2">·</span>
                            返回行数：
                            <span className="font-mono tabular-nums font-medium text-slate-900">
                              {side.log.returnedRows}
                            </span>
                            <span className="mx-2">·</span>
                            身份：<span className="font-mono">{side.log.delegationUid}</span>
                          </p>
                          <pre className="p-3 bg-slate-900 text-slate-100 rounded-lg font-mono text-[11px] overflow-x-auto leading-relaxed">
                            {side.log.sql || '(未生成 SQL)'}
                          </pre>
                          <p className="text-slate-600 leading-relaxed">{side.log.summary}</p>
                        </>
                      ) : (
                        <p className="text-slate-500 py-4">该通道尚未记录此问题。</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Audit Grid + Detail */}
      {viewMode === 'logs' && (filteredLogs.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-xl p-12 text-center space-y-2">
          <p className="text-sm font-medium text-slate-900">暂无匹配的审计记录</p>
          <p className="text-xs text-slate-500">
            请前往“权限仿真”执行测试用例，或清除当前筛选条件。
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 bg-white border border-slate-200 rounded-xl overflow-x-auto">
            <table className="w-full text-left border-collapse min-w-[820px]">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="py-2.5 px-4">时间</th>
                  <th className="py-2.5 px-4">用户 / delegation_uid</th>
                  <th className="py-2.5 px-4">用户提问</th>
                  <th className="py-2.5 px-4">目标表</th>
                  <th className="py-2.5 px-4">校验结果</th>
                  <th className="py-2.5 px-4 text-right">返回行</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {filteredLogs.map((log) => {
                  const isSelected = activeLog?.id === log.id;
                  return (
                    <tr
                      key={log.id}
                      onClick={() => setSelectedLogId(log.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="py-3 px-4 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                        {log.timestamp}
                      </td>
                      <td className="py-3 px-4">
                        <p className="font-medium text-slate-900">{log.userName}</p>
                        <p className="font-mono text-[11px] text-slate-500">
                          {log.delegationEnabled ? log.delegationUid : 'PUBLIC_AK (未代理)'}
                        </p>
                      </td>
                      <td className="py-3 px-4 max-w-[220px]">
                        <p className="text-slate-800 truncate" title={log.question || ''}>
                          {log.question || '—'}
                        </p>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700">
                        {log.targetTables.join(', ') || '—'}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {log.decision === 'allow' && (
                          <span className="inline-flex items-center gap-1 text-emerald-800 font-medium">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            放行 ({log.httpStatus})
                          </span>
                        )}
                        {log.decision === 'filtered' && (
                          <span className="inline-flex items-center gap-1 text-amber-800 font-medium">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            受控 ({log.httpStatus})
                          </span>
                        )}
                        {log.decision === 'deny' && (
                          <span className="inline-flex items-center gap-1 text-red-700 font-medium">
                            <XCircle className="w-3.5 h-3.5" />
                            阻断 ({log.httpStatus})
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-slate-700 tabular-nums">
                        {log.returnedRows}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Detail Inspector */}
          {activeLog && (
            <div className="xl:col-span-4 bg-white border border-slate-200 rounded-xl p-5 space-y-4 text-sm">
              <div className="space-y-1 border-b border-slate-200 pb-3">
                <p className="text-xs text-slate-500">
                  {activeLog.isBaseline ? '初始基线验证记录' : '实时仿真记录'} · {activeLog.timestamp}
                </p>
                <h2 className="text-base font-semibold text-slate-900">
                  {activeLog.userName} · {ROLE_LABELS[activeLog.role]}
                </h2>
              </div>

              <div className="space-y-1">
                <p className="text-xs text-slate-500">认证方式与代理状态</p>
                <p className="text-xs text-slate-800">
                  {AUTH_METHOD_LABELS[activeLog.authMethod]} ·{' '}
                  {activeLog.delegationEnabled ? `代理已开启 (${activeLog.delegationUid})` : '代理未开启（公共 AK）'}
                </p>
              </div>

              <div className="space-y-1">
                <p className="text-xs text-slate-500">用户提问</p>
                <p className="text-xs text-slate-800 leading-relaxed">{activeLog.question || '—'}</p>
              </div>

              <div className="space-y-1">
                <p className="text-xs text-slate-500">SQL 语句</p>
                <pre className="p-3 bg-slate-900 text-slate-100 rounded-lg font-mono text-[11px] overflow-x-auto leading-relaxed">
                  {activeLog.sql}
                </pre>
              </div>

              <div className="space-y-1">
                <p className="text-xs text-slate-500">裁决说明</p>
                <p className="text-xs text-slate-700 leading-relaxed">{activeLog.summary}</p>
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
