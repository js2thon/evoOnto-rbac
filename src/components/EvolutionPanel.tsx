import { useCallback, useEffect, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  History,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  api,
  type EvolutionRunReport,
  type TrajectoryStats,
} from '../lib/api';

interface EvolutionPanelProps {
  isAdmin: boolean;
  onProposalsCreated: () => void;
  onVersionPublished: (version: string) => void;
  onGoToProposals: () => void;
}

const FAMILY_LABELS: Record<'terms' | 'mappings' | 'relations' | 'constraints', string> = {
  terms: '业务术语',
  mappings: '物理映射',
  relations: '关联关系',
  constraints: '口径约束',
};

const VERDICT_META: Record<'accept' | 'revise' | 'reject', { label: string; cls: string }> = {
  accept: { label: '通过', cls: 'text-emerald-700' },
  revise: { label: '修订后通过', cls: 'text-amber-700' },
  reject: { label: '驳回', cls: 'text-red-700' },
};

const DECISION_LABELS: Record<string, string> = {
  allow: '放行',
  filtered: '脱敏/过滤',
  deny: '拦截',
  error: '报错',
  clarification: '待澄清',
};

export function EvolutionPanel({
  isAdmin,
  onProposalsCreated,
  onVersionPublished,
  onGoToProposals,
}: EvolutionPanelProps) {
  const [stats, setStats] = useState<TrajectoryStats | null>(null);
  const [runs, setRuns] = useState<EvolutionRunReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Import panel
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [importing, setImporting] = useState(false);

  // Evolution run params
  const [rounds, setRounds] = useState(2);
  const [minConfidence, setMinConfidence] = useState(0.7);
  const [maxTrajectories, setMaxTrajectories] = useState(40);
  const [mode, setMode] = useState<'stage_proposals' | 'auto_publish'>('stage_proposals');
  const [running, setRunning] = useState(false);

  // UI toggles
  const [showRecentTrj, setShowRecentTrj] = useState(false);
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [statsRes, runsRes] = await Promise.all([
        api.getTrajectories(),
        api.listEvolutionRuns(),
      ]);
      setStats(statsRes);
      setRuns(runsRes.runs);
      if (runsRes.runs.length > 0) {
        setExpandedRunId((prev) => prev ?? runsRes.runs[0].id);
      }
    } catch (err) {
      setError((err as Error).message || '读取轨迹与自进化历史失败。');
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSyncAudit = async () => {
    setError(null);
    setNotice(null);
    try {
      const res = await api.syncAuditTrajectories();
      setStats(res.stats);
      setNotice(`已从审计记录同步 ${res.added} 条历史轨迹（轨迹库共 ${res.total} 条）。`);
    } catch (err) {
      setError((err as Error).message || '同步审计记录失败。');
    }
  };

  const handleImportFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError('轨迹文件大小不能超过 2MB。');
      return;
    }
    setImportText(await file.text());
  };

  const handleImportSubmit = async () => {
    if (!importText.trim()) {
      setError('请先上传或粘贴 JSON / JSONL 格式的查询轨迹。');
      return;
    }
    setImporting(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.importTrajectories(importText);
      setStats(res.stats);
      setImportText('');
      setImportOpen(false);
      setNotice(
        `已导入 ${res.added} 条脱敏查询轨迹${res.skipped ? `（跳过 ${res.skipped} 条无效行）` : ''}，当前共 ${res.total} 条。`
      );
    } catch (err) {
      setError((err as Error).message || '导入轨迹失败。');
    } finally {
      setImporting(false);
    }
  };

  const handleClearTrajectories = async () => {
    setError(null);
    setNotice(null);
    try {
      const res = await api.clearTrajectories();
      setStats(res.stats);
      setNotice('已清空历史查询轨迹。');
    } catch (err) {
      setError((err as Error).message || '清空轨迹失败。');
    }
  };

  const handleStartEvolution = async () => {
    setRunning(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.runOfflineEvolution({
        rounds,
        minConfidence,
        maxTrajectories,
        mode,
      });
      setRuns((prev) => [res.run, ...prev]);
      setExpandedRunId(res.run.id);

      if (res.run.totalAccepted > 0) {
        if (res.run.publishedVersion) {
          setNotice(
            `多轮自进化完成：共采纳 ${res.run.totalAccepted} 项隐式口径变更，已自动发布新版本 ${res.run.publishedVersion}。`
          );
          onVersionPublished(res.run.publishedVersion);
        } else {
          setNotice(
            `多轮自进化完成：共采纳 ${res.run.totalAccepted} 项候选，已提交至「版本演进」受控提案队列等待审核发布。`
          );
          onProposalsCreated();
        }
      } else {
        setNotice('多轮自进化已完成，但本轮未发现超过置信度阈值的新增量本体变更。');
      }
    } catch (err) {
      setError((err as Error).message || '启动离线自进化失败。');
    } finally {
      setRunning(false);
    }
  };

  if (!isAdmin) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-10 text-center space-y-2">
        <ShieldCheck className="w-6 h-6 text-slate-400 mx-auto" />
        <p className="text-sm font-medium text-slate-900">仅管理员可执行离线轨迹自进化</p>
        <p className="text-xs text-slate-500">
          离线多轮挖掘会自动分析脱敏查询轨迹并提交演进提案或发布新版本，请联系管理员操作。
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Corpus & deterministic SQL stats */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-100">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              查询轨迹语料库（已自动脱敏）
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              系统会自动记录「智能问答」与「问答仿真」的脱敏查询轨迹（不含结果明细与隐私信息），也可从审计记录同步或导入外部数仓 SQL 日志。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleSyncAudit()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              从审计记录同步
            </button>
            <button
              type="button"
              onClick={() => setImportOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer whitespace-nowrap"
            >
              <Upload className="w-3.5 h-3.5" />
              导入 JSON/JSONL
            </button>
            {stats && stats.total > 0 && (
              <button
                type="button"
                onClick={() => void handleClearTrajectories()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-red-600 hover:text-red-700 cursor-pointer whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" />
                清空
              </button>
            )}
          </div>
        </div>

        {importOpen && (
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-medium text-slate-800">
                导入外部查询轨迹（每条支持 question / sql / decision / summary 字段）
              </p>
              <label className="text-xs text-slate-700 underline underline-offset-4 cursor-pointer">
                选择本地文件
                <input
                  type="file"
                  accept=".json,.jsonl,.ndjson,.txt"
                  className="hidden"
                  onChange={(e) => void handleImportFile(e.target.files?.[0])}
                />
              </label>
            </div>
            <textarea
              rows={5}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={'{"question":"上月已支付订单GMV","sql":"SELECT SUM(amount) FROM orders WHERE status = \'paid\'","decision":"allow"}\n{"question":"关联客户看华东复购","sql":"SELECT c.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = \'华东\'","decision":"allow"}'}
              className="w-full p-2.5 text-xs font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="px-3 py-1.5 text-xs text-slate-600 hover:text-slate-900 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                disabled={importing}
                onClick={() => void handleImportSubmit()}
                className="px-4 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md disabled:opacity-50 cursor-pointer"
              >
                {importing ? '导入中…' : '确认导入'}
              </button>
            </div>
          </div>
        )}

        {stats && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
            <div className="p-3 bg-slate-50 rounded-lg">
              <p className="text-slate-500">轨迹总数</p>
              <p className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {stats.total}
              </p>
            </div>
            <div className="p-3 bg-slate-50 rounded-lg">
              <p className="text-slate-500">放行 / 脱敏查询</p>
              <p className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {stats.allowCount + stats.filteredCount}
              </p>
            </div>
            <div className="p-3 bg-slate-50 rounded-lg">
              <p className="text-slate-500">权限拦截</p>
              <p className="mt-1 text-lg font-mono font-semibold tabular-nums text-amber-700">
                {stats.denyCount}
              </p>
            </div>
            <div className="p-3 bg-slate-50 rounded-lg">
              <p className="text-slate-500">报错 / 待澄清（高价值缺口）</p>
              <p className="mt-1 text-lg font-mono font-semibold tabular-nums text-red-700">
                {stats.errorOrClarifyCount}
              </p>
            </div>
          </div>
        )}

        {stats && (stats.frequentWhereClauses.length > 0 || stats.frequentJoinPairs.length > 0) && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1 text-xs">
            <div className="space-y-1.5">
              <p className="font-medium text-slate-700">高频隐式过滤口径（规则统计）</p>
              {stats.frequentWhereClauses.length === 0 ? (
                <p className="text-slate-400">暂无重复 WHERE 过滤条件</p>
              ) : (
                <div className="space-y-1">
                  {stats.frequentWhereClauses.slice(0, 5).map((w) => (
                    <div key={w.clause} className="flex items-center justify-between gap-2 text-slate-600">
                      <span className="font-mono truncate">{w.clause}</span>
                      <span className="font-mono tabular-nums text-slate-400 shrink-0">×{w.count}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="space-y-1.5">
              <p className="font-medium text-slate-700">高频隐式关联表对（规则统计）</p>
              {stats.frequentJoinPairs.length === 0 ? (
                <p className="text-slate-400">暂无多表 JOIN 轨迹</p>
              ) : (
                <div className="space-y-1">
                  {stats.frequentJoinPairs.slice(0, 5).map((j) => (
                    <div key={j.pair} className="flex items-center justify-between gap-2 text-slate-600">
                      <span className="font-mono truncate">{j.pair}</span>
                      <span className="font-mono tabular-nums text-slate-400 shrink-0">×{j.count}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {stats && stats.recent.length > 0 && (
          <div className="pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={() => setShowRecentTrj((v) => !v)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
            >
              {showRecentTrj ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              查看最近 {Math.min(stats.recent.length, 20)} 条脱敏轨迹
            </button>
            {showRecentTrj && (
              <div className="mt-3 overflow-x-auto border border-slate-200 rounded-lg">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-50 border-b border-slate-200 text-slate-600">
                      <th className="py-2 px-3 font-medium">来源</th>
                      <th className="py-2 px-3 font-medium">状态</th>
                      <th className="py-2 px-3 font-medium">问题 / SQL</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {stats.recent.slice(0, 20).map((t) => (
                      <tr key={t.id} className="align-top">
                        <td className="py-2 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          {t.origin}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap text-slate-700">
                          {DECISION_LABELS[t.decision] || t.decision}
                        </td>
                        <td className="py-2 px-3 space-y-1 min-w-[260px]">
                          {t.question && <p className="text-slate-800">{t.question}</p>}
                          {t.sql && (
                            <p className="font-mono text-[11px] text-slate-500 break-all">
                              {t.sql.slice(0, 180)}
                            </p>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Multi-round Miner -> Critic evolution runner */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex items-start gap-2.5">
          <Sparkles className="w-4 h-4 text-slate-700 mt-0.5 shrink-0" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              多轮 Agent 离线自进化循环（Miner → Critic）
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              每轮由「挖掘 Agent」从历史轨迹中提炼隐式术语、聚合口径、关联关系与业务过滤约束，再由「审校 Agent」依据证据与安全边界独立评分筛选，采纳项自动进入下一轮迭代上下文。
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <label className="space-y-1">
            <span className="text-slate-600 font-medium block">迭代轮数（1–5）</span>
            <select
              value={rounds}
              onChange={(e) => setRounds(Number(e.target.value))}
              className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
            >
              {[1, 2, 3, 4, 5].map((n) => (
                <option key={n} value={n}>
                  {n} 轮迭代
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-slate-600 font-medium block">最低采纳置信度</span>
            <select
              value={minConfidence}
              onChange={(e) => setMinConfidence(Number(e.target.value))}
              className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
            >
              <option value={0.5}>50%（积极挖掘）</option>
              <option value={0.7}>70%（推荐平衡）</option>
              <option value={0.85}>85%（严格审校）</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-slate-600 font-medium block">单次分析轨迹上限</span>
            <select
              value={maxTrajectories}
              onChange={(e) => setMaxTrajectories(Number(e.target.value))}
              className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
            >
              <option value={20}>最多 20 条</option>
              <option value={40}>最多 40 条</option>
              <option value={80}>最多 80 条</option>
              <option value={120}>最多 120 条</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-slate-600 font-medium block">演进交付策略</span>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as 'stage_proposals' | 'auto_publish')}
              className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
            >
              <option value="stage_proposals">提交至提案队列（人工审核）</option>
              <option value="auto_publish">自动合并发布新版本</option>
            </select>
          </label>
        </div>

        {notice && (
          <div className="px-3.5 py-2.5 text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg flex flex-wrap items-center justify-between gap-2">
            <span>{notice}</span>
            {mode === 'stage_proposals' && (
              <button
                type="button"
                onClick={onGoToProposals}
                className="font-medium underline underline-offset-4 cursor-pointer whitespace-nowrap"
              >
                前往版本演进审核
              </button>
            )}
          </div>
        )}
        {error && (
          <div className="px-3.5 py-2.5 text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg">
            {error}
          </div>
        )}

        <div className="flex items-center justify-between gap-3 pt-1">
          <p className="text-[11px] text-slate-500">
            运行需使用「大模型配置」中启用的 OpenAI 兼容接口；多轮执行可能需要数十秒，请耐心等待。
          </p>
          <button
            type="button"
            disabled={running || loading || !stats || stats.total === 0}
            onClick={() => void handleStartEvolution()}
            className="inline-flex items-center gap-2 px-5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? `正在执行 ${rounds} 轮挖掘与审校…` : '启动多轮自进化'}
          </button>
        </div>
      </section>

      {/* Evolution Run History */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex items-center gap-2">
          <History className="w-4 h-4 text-slate-600" />
          <h3 className="text-xs font-semibold text-slate-900">
            历史自进化报告 ({runs.length})
          </h3>
        </div>

        {loading ? (
          <div className="p-6 text-xs text-slate-500">正在加载自进化记录…</div>
        ) : runs.length === 0 ? (
          <div className="p-10 text-center space-y-1.5">
            <p className="text-sm font-medium text-slate-900">尚未运行过离线自进化</p>
            <p className="text-xs text-slate-500">
              先同步审计记录或导入历史查询 SQL 日志，然后点击「启动多轮自进化」。
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {runs.map((run) => {
              const expanded = expandedRunId === run.id;
              return (
                <div key={run.id} className="text-xs">
                  <button
                    type="button"
                    onClick={() => setExpandedRunId(expanded ? null : run.id)}
                    className="w-full px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-left hover:bg-slate-50/70 cursor-pointer"
                  >
                    <div className="flex items-center gap-2 flex-wrap">
                      {expanded ? (
                        <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
                      )}
                      <span className="font-mono text-slate-800">{run.baseVersion}</span>
                      {run.publishedVersion && (
                        <span className="font-mono text-emerald-700">→ {run.publishedVersion}</span>
                      )}
                      <span className="text-slate-500">
                        · {run.rounds.length} 轮 · 分析 {run.trajectoriesConsidered} 条轨迹
                      </span>
                      <span className="text-emerald-700 font-medium">
                        采纳 {run.totalAccepted}
                      </span>
                      <span className="text-slate-400">驳回 {run.totalRejected}</span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">
                      {run.startedAt.replace('T', ' ').slice(0, 19)}
                    </span>
                  </button>

                  {expanded && (
                    <div className="px-5 pb-5 space-y-4">
                      {run.rounds.map((r) => (
                        <div key={r.round} className="p-4 bg-slate-50 border border-slate-200 rounded-lg space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-slate-900">
                              第 {r.round} 轮 · 分析 {r.trajectoriesAnalyzed} 条轨迹 · 耗时 {(r.durationMs / 1000).toFixed(1)}s
                            </span>
                            <span className="text-slate-500">
                              候选 {r.proposedCount} · 通过 {r.acceptedCount} · 修订 {r.revisedCount} · 驳回 {r.rejectedCount}
                            </span>
                          </div>
                          <p className="text-slate-700">
                            <span className="font-medium text-slate-900">挖掘 Agent：</span>
                            {r.minerSummary}
                          </p>
                          <p className="text-slate-700">
                            <span className="font-medium text-slate-900">审校 Agent：</span>
                            {r.criticSummary}
                          </p>

                          {r.candidates.length > 0 && (
                            <div className="space-y-2 pt-1">
                              {r.candidates.map((c, idx) => {
                                const vm = VERDICT_META[c.verdict] || VERDICT_META.reject;
                                return (
                                  <div key={idx} className="p-3 bg-white border border-slate-200 rounded-md space-y-1.5">
                                    <div className="flex flex-wrap items-center justify-between gap-2">
                                      <div className="flex items-baseline gap-2 flex-wrap">
                                        <span className="font-medium text-slate-900">
                                          {FAMILY_LABELS[c.family]}
                                        </span>
                                        <span className="font-mono text-slate-700">
                                          {String(c.record.id || '')}
                                        </span>
                                        <span className={`font-medium ${vm.cls}`}>
                                          {vm.label}（{Math.round(c.confidence * 100)}%）
                                        </span>
                                      </div>
                                      <span className="text-[11px] text-slate-400">
                                        引用 {c.evidence_trajectory_ids.length} 条轨迹
                                      </span>
                                    </div>
                                    <p className="text-slate-600">{c.reason}</p>
                                    <p className="text-slate-500">审校意见：{c.critique}</p>
                                    <pre className="p-2 bg-slate-50 border border-slate-100 rounded font-mono text-[11px] text-slate-700 overflow-x-auto">
                                      {JSON.stringify(c.record, null, 2)}
                                    </pre>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
