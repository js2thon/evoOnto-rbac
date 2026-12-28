import { FormEvent, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitMerge,
  Loader2,
  ShieldAlert,
  Sparkles,
  Workflow,
} from 'lucide-react';
import {
  api,
  type EvoConsistencyReport,
  type EvoPathResult,
  type EvoReasoningResult,
  type EvoTerm,
  type EvoTrajectoryRuleMiningResponse,
} from '../../lib/api';

interface ReasoningPanelProps {
  isAdmin: boolean;
  version?: string;
  terms: EvoTerm[];
  onProposalsCreated?: () => void;
  onGoToProposals?: () => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  error: 'bg-red-50 text-red-700 border-red-200',
  warning: 'bg-amber-50 text-amber-700 border-amber-200',
  warn: 'bg-amber-50 text-amber-700 border-amber-200',
  info: 'bg-slate-50 text-slate-600 border-slate-200',
};

export function ReasoningPanel({
  isAdmin,
  version,
  terms,
  onProposalsCreated,
  onGoToProposals,
}: ReasoningPanelProps) {
  const [consistency, setConsistency] = useState<EvoConsistencyReport | null>(null);
  const [checking, setChecking] = useState(false);
  const [consistencyErr, setConsistencyErr] = useState('');

  const [source, setSource] = useState('');
  const [target, setTarget] = useState('');
  const [maxHops, setMaxHops] = useState(4);
  const [pathResult, setPathResult] = useState<EvoPathResult | null>(null);
  const [findingPaths, setFindingPaths] = useState(false);
  const [pathErr, setPathErr] = useState('');

  const [reasonQuery, setReasonQuery] = useState('');
  const [reasonFacts, setReasonFacts] = useState('');
  const [reasonResult, setReasonResult] = useState<EvoReasoningResult | null>(null);
  const [reasoning, setReasoning] = useState(false);
  const [reasonErr, setReasonErr] = useState('');

  const [minOcc, setMinOcc] = useState(2);
  const [mining, setMining] = useState(false);
  const [miningResult, setMiningResult] = useState<EvoTrajectoryRuleMiningResponse | null>(null);
  const [miningErr, setMiningErr] = useState('');

  const runConsistency = async () => {
    setChecking(true);
    setConsistencyErr('');
    try {
      const report = await api.checkConsistency(version);
      setConsistency(report);
    } catch (err) {
      setConsistencyErr((err as Error).message || '一致性检查失败');
    } finally {
      setChecking(false);
    }
  };

  const runPathfinding = async (e: FormEvent) => {
    e.preventDefault();
    if (!source.trim() || !target.trim()) {
      setPathErr('请填写源概念和目标概念。');
      return;
    }
    setFindingPaths(true);
    setPathErr('');
    try {
      const res = await api.findOntologyPaths({
        source: source.trim(),
        target: target.trim(),
        maxHops,
        version,
      });
      setPathResult(res);
    } catch (err) {
      setPathErr((err as Error).message || '路径推理失败');
    } finally {
      setFindingPaths(false);
    }
  };

  const runReasoning = async (e: FormEvent) => {
    e.preventDefault();
    if (!reasonQuery.trim()) {
      setReasonErr('请输入待推理的业务问题或关键词。');
      return;
    }
    setReasoning(true);
    setReasonErr('');
    try {
      const parsedFacts = reasonFacts
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.reasonOverOntology({
        query: reasonQuery.trim(),
        source: source.trim() || undefined,
        target: target.trim() || undefined,
        facts: parsedFacts.length > 0 ? parsedFacts : undefined,
        maxHops,
        includeConsistency: true,
        version,
      });
      setReasonResult(res);
    } catch (err) {
      setReasonErr((err as Error).message || '本体推理失败');
    } finally {
      setReasoning(false);
    }
  };

  const runRuleMining = async () => {
    setMining(true);
    setMiningErr('');
    try {
      const res = await api.proposeEvolutionFromTrajectories({
        minOccurrences: minOcc,
        stage: true,
      });
      setMiningResult(res);
      if (res.staged_proposals.length > 0) {
        onProposalsCreated?.();
      }
    } catch (err) {
      setMiningErr((err as Error).message || '规则挖掘失败');
    } finally {
      setMining(false);
    }
  };

  const termSuggestions = terms.slice(0, 40).map((t) => ({
    id: t.id,
    label: t.name || t.id,
  }));

  return (
    <div className="space-y-5">
      {/* 1. Consistency check */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-slate-700" />
              本体一致性校验
            </h3>
            <p className="text-xs text-slate-500">
              在当前授权视图内检测重复映射、悬空引用、自环、Domain/Range 冲突、循环继承及矛盾约束。
            </p>
          </div>
          <button
            type="button"
            disabled={checking}
            onClick={() => void runConsistency()}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            {checking ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
            执行校验
          </button>
        </div>

        {consistencyErr && (
          <p className="text-xs text-red-600">{consistencyErr}</p>
        )}

        {consistency && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border font-medium ${
                  consistency.consistent
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-red-50 text-red-700 border-red-200'
                }`}
              >
                {consistency.consistent ? '通过（无阻塞错误）' : '存在一致性错误'}
              </span>
              <span className="text-slate-600 font-mono">
                版本 {consistency.version || version || 'active'}
              </span>
              <span className="text-slate-600 tabular-nums">
                错误 {consistency.summary.errors} · 告警 {consistency.summary.warnings} · 提示 {consistency.summary.info}
              </span>
              {typeof consistency.hidden_items_for_caller === 'number' &&
                consistency.hidden_items_for_caller > 0 && (
                  <span className="text-slate-500">
                    已按权限隐藏 {consistency.hidden_items_for_caller} 项
                  </span>
                )}
            </div>

            {consistency.issues.length === 0 ? (
              <p className="text-xs text-emerald-700 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
                未发现重复 ID、悬空引用、循环继承或约束冲突。
              </p>
            ) : (
              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                {consistency.issues.map((issue, idx) => (
                  <div key={`${issue.code}-${idx}`} className="px-3.5 py-2.5 flex items-start justify-between gap-3 text-xs">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className={`px-1.5 py-0.5 text-[11px] font-medium rounded border ${
                            SEVERITY_BADGE[issue.severity] || SEVERITY_BADGE.info
                          }`}
                        >
                          {issue.severity}
                        </span>
                        <span className="font-mono text-slate-700">{issue.code}</span>
                        {issue.target && (
                          <span className="font-mono text-slate-500">{issue.target}</span>
                        )}
                      </div>
                      <p className="text-slate-700">{issue.message}</p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* 2. Join/semantic pathfinding */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <GitMerge className="w-4 h-4 text-slate-700" />
            路径与关系推理（授权视图 BFS）
          </h3>
          <p className="text-xs text-slate-500">
            基于当前权限过滤后的本体关系图查找最短连接路径、JOIN 条件及受影响约束，不会泄露无权实体。
          </p>
        </div>

        <form onSubmit={(e) => void runPathfinding(e)} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <label className="md:col-span-4 space-y-1">
            <span className="text-xs text-slate-600">源概念 / 术语</span>
            <input
              list="ontology-term-suggestions"
              value={source}
              onChange={(e) => setSource(e.target.value)}
              placeholder="例如：客户 / customer"
              className="w-full h-9 px-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </label>
          <label className="md:col-span-4 space-y-1">
            <span className="text-xs text-slate-600">目标概念 / 术语</span>
            <input
              list="ontology-term-suggestions"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="例如：订单 / order"
              className="w-full h-9 px-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </label>
          <label className="md:col-span-2 space-y-1">
            <span className="text-xs text-slate-600">最大跳数</span>
            <input
              type="number"
              min={1}
              max={6}
              value={maxHops}
              onChange={(e) => setMaxHops(Number(e.target.value) || 4)}
              className="w-full h-9 px-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </label>
          <button
            type="submit"
            disabled={findingPaths}
            className="md:col-span-2 h-9 inline-flex items-center justify-center gap-1.5 px-3 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            {findingPaths && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            查找路径
          </button>
        </form>

        <datalist id="ontology-term-suggestions">
          {termSuggestions.map((item) => (
            <option key={item.id} value={item.label} />
          ))}
        </datalist>

        {pathErr && <p className="text-xs text-red-600">{pathErr}</p>}

        {pathResult && (
          <div className="space-y-3">
            {!pathResult.join_path_found ? (
              <p className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2 flex items-center gap-2">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                {pathResult.message || '当前授权视图中未找到连接路径。'}
              </p>
            ) : (
              <div className="space-y-2.5">
                {pathResult.paths.map((p, idx) => (
                  <div key={idx} className="border border-slate-200 rounded-lg p-3.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-slate-900">
                        路径 {idx + 1} · {p.hops} 跳
                      </span>
                      <span className="font-mono text-slate-600">
                        {p.nodes.map((n) => n.name).join(' → ')}
                      </span>
                    </div>
                    {p.join_conditions.length > 0 && (
                      <div className="bg-slate-50 border border-slate-200 rounded-md px-2.5 py-2 font-mono text-[11px] text-slate-700 space-y-1">
                        {p.join_conditions.map((cond, ci) => (
                          <div key={ci}>ON {cond}</div>
                        ))}
                      </div>
                    )}
                    {p.impacted_constraints.length > 0 && (
                      <p className="text-slate-500">
                        受影响约束：{p.impacted_constraints.map((c) => String(c.id || c.constraint_type || 'constraint')).join('、')}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* 3. Constraint & Rule Reasoning */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Workflow className="w-4 h-4 text-slate-700" />
            约束与规则推理（含 Provenance）
          </h3>
          <p className="text-xs text-slate-500">
            解释问题触发的术语与约束原因，执行轻量级前向链 IF-THEN 规则推理，并输出可追溯的推理来源清单。
          </p>
        </div>

        <form onSubmit={(e) => void runReasoning(e)} className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <label className="md:col-span-6 space-y-1">
              <span className="text-xs text-slate-600">业务问题 / 推理查询</span>
              <input
                value={reasonQuery}
                onChange={(e) => setReasonQuery(e.target.value)}
                placeholder="例如：统计华东高价值客户的手机号和订单金额"
                className="w-full h-9 px-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              />
            </label>
            <label className="md:col-span-4 space-y-1">
              <span className="text-xs text-slate-600">附加事实（逗号分隔，可选）</span>
              <input
                value={reasonFacts}
                onChange={(e) => setReasonFacts(e.target.value)}
                placeholder="例如：pii_export, external_partner"
                className="w-full h-9 px-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              />
            </label>
            <div className="md:col-span-2 flex items-end">
              <button
                type="submit"
                disabled={reasoning}
                className="w-full h-9 inline-flex items-center justify-center gap-1.5 px-3 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                {reasoning && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                执行推理
              </button>
            </div>
          </div>
        </form>

        {reasonErr && <p className="text-xs text-red-600">{reasonErr}</p>}

        {reasonResult && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div className="border border-slate-200 rounded-lg p-3 space-y-2">
                <div className="font-semibold text-slate-900">
                  触发约束（{reasonResult.triggered_constraints.length}）
                </div>
                {reasonResult.triggered_constraints.length === 0 ? (
                  <p className="text-slate-500">未命中特定约束。</p>
                ) : (
                  <ul className="space-y-2">
                    {reasonResult.triggered_constraints.map((c) => (
                      <li key={c.id} className="space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-mono font-medium text-slate-800">{c.id}</span>
                          <span
                            className={`px-1.5 py-0.5 text-[10px] rounded border ${
                              SEVERITY_BADGE[c.severity] || SEVERITY_BADGE.info
                            }`}
                          >
                            {c.severity}
                          </span>
                        </div>
                        <p className="text-slate-600">{c.description || '—'}</p>
                        <p className="text-[11px] text-slate-500">原因：{c.reasons.join('；')}</p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="border border-slate-200 rounded-lg p-3 space-y-2">
                <div className="font-semibold text-slate-900">
                  规则推理结论（{reasonResult.rule_inferences.length}）
                </div>
                {reasonResult.rule_inferences.length === 0 ? (
                  <p className="text-slate-500">未触发 IF-THEN 规则。</p>
                ) : (
                  <ul className="space-y-2">
                    {reasonResult.rule_inferences.map((inf) => (
                      <li key={inf.rule_id} className="space-y-0.5">
                        <span className="font-mono font-medium text-slate-800">{inf.rule_id}</span>
                        <p className="text-slate-600">{inf.explanation}</p>
                        <p className="font-mono text-[11px] text-slate-500">
                          推出：{inf.conclusions.join(', ')}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div className="bg-slate-50 border border-slate-200 rounded-lg px-3.5 py-2.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-600">
              <span>
                <strong className="text-slate-800">Provenance</strong> · 版本{' '}
                <span className="font-mono">{reasonResult.provenance.ontology_version}</span>
              </span>
              <span>
                术语：<span className="font-mono">{reasonResult.provenance.used_terms.join(', ') || '无'}</span>
              </span>
              <span>
                关系：<span className="font-mono">{reasonResult.provenance.used_relations.join(', ') || '无'}</span>
              </span>
              <span>
                约束：<span className="font-mono">{reasonResult.provenance.used_constraints.join(', ') || '无'}</span>
              </span>
              <span>权限过滤：{reasonResult.provenance.permission_filtered ? '已执行' : '未执行'}</span>
            </div>
          </div>
        )}
      </section>

      {/* 4. Admin deterministic trajectory rule mining */}
      {isAdmin && (
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-0.5">
              <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-slate-700" />
                从轨迹规则挖掘候选提案（无需 LLM）
              </h3>
              <p className="text-xs text-slate-500">
                确定性挖掘高频未命中词、常见 JOIN 对与高频 WHERE 条件，自动通过验证门后暂存至提案队列等待审批。
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600">
                <span>最少频次</span>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={minOcc}
                  onChange={(e) => setMinOcc(Number(e.target.value) || 2)}
                  className="w-16 h-9 px-2 text-xs bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <button
                type="button"
                disabled={mining}
                onClick={() => void runRuleMining()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                {mining && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                从轨迹规则挖掘候选提案
              </button>
            </div>
          </div>

          {miningErr && <p className="text-xs text-red-600">{miningErr}</p>}

          {miningResult && (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 text-slate-600">
                <span>
                  已分析 {miningResult.trajectories_analyzed} 条轨迹，发现{' '}
                  {miningResult.candidates.length} 条候选（验证门通过{' '}
                  {miningResult.recommended_count} 条，已暂存提案{' '}
                  {miningResult.staged_proposals.length} 条）。
                </span>
                {miningResult.staged_proposals.length > 0 && onGoToProposals && (
                  <button
                    type="button"
                    onClick={onGoToProposals}
                    className="text-slate-900 underline hover:no-underline cursor-pointer"
                  >
                    前往提案队列审批
                  </button>
                )}
              </div>
              {miningResult.candidates.length > 0 && (
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                  {miningResult.candidates.map((cand, idx) => (
                    <div key={idx} className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-mono text-slate-800">{cand.family}</span>
                          <span className="font-mono text-slate-500">{String(cand.record.id || '')}</span>
                          <span
                            className={`px-1.5 py-0.5 text-[10px] rounded border ${
                              cand.gate.passed
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                : 'bg-red-50 text-red-700 border-red-200'
                            }`}
                          >
                            {cand.gate.passed ? `门禁通过 (${cand.gate.score})` : '门禁拦截'}
                          </span>
                        </div>
                        <p className="text-slate-600">{cand.reason}</p>
                        {cand.gate.blockers.length > 0 && (
                          <p className="text-red-600">阻塞：{cand.gate.blockers.join('；')}</p>
                        )}
                      </div>
                      <span className="text-slate-500 font-mono shrink-0">
                        conf={cand.confidence}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
