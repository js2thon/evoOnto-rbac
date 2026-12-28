import { useMemo, useState } from 'react';
import {
  Search,
  Download,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
} from 'lucide-react';
import { AuditLogEntry, DecisionStatus } from '../types/governance';
import { AUTH_METHOD_LABELS, ROLE_LABELS } from '../data/seed';

interface AuditViewProps {
  logs: AuditLogEntry[];
  onRefresh?: () => void;
  onClearLogs: () => void;
}

export function AuditView({ logs, onRefresh, onClearLogs }: AuditViewProps) {
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<'all' | DecisionStatus>('all');
  const [selectedLogId, setSelectedLogId] = useState<string | null>(logs[0]?.id ?? null);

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

      {/* Filters */}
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
      </div>

      {/* Audit Grid + Detail */}
      {filteredLogs.length === 0 ? (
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
      )}
    </div>
  );
}
