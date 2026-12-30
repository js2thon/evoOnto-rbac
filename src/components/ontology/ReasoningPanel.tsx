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
  type EvoConstraint,
  type EvoEvalCase,
  type EvoEvalRegressionReport,
  type EvoImpactReport,
  type EvoMapping,
  type EvoPathResult,
  type EvoReasoningResult,
  type EvoRelation,
  type EvoTerm,
  type EvoTrajectoryRuleMiningResponse,
} from '../../lib/api';

interface ReasoningPanelProps {
  isAdmin: boolean;
  version?: string;
  availableVersions?: string[];
  terms: EvoTerm[];
  mappings?: EvoMapping[];
  relations?: EvoRelation[];
  constraints?: EvoConstraint[];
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
  availableVersions = [],
  terms,
  mappings = [],
  relations = [],
  constraints = [],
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

  const [impactFamily, setImpactFamily] = useState<'terms' | 'mappings' | 'relations' | 'constraints'>('terms');
  const [impactId, setImpactId] = useState('');
  const [impactReport, setImpactReport] = useState<EvoImpactReport | null>(null);
  const [impactBusy, setImpactBusy] = useState(false);
  const [impactErr, setImpactErr] = useState('');

  const [evalCases, setEvalCases] = useState<EvoEvalCase[]>([]);
  const [evalLoaded, setEvalLoaded] = useState(false);
  const [evalBaseVersion, setEvalBaseVersion] = useState('');
  const [evalRunning, setEvalRunning] = useState(false);
  const [evalReport, setEvalReport] = useState<EvoEvalRegressionReport | null>(null);
  const [evalErr, setEvalErr] = useState('');
  const [newEvalQ, setNewEvalQ] = useState('');
  const [newEvalTerms, setNewEvalTerms] = useState('');
  const [newEvalConstraints, setNewEvalConstraints] = useState('');
  const [newEvalMetricFilter, setNewEvalMetricFilter] = useState('');
  const [newEvalMaskedCol, setNewEvalMaskedCol] = useState('');
  const [newEvalFormula, setNewEvalFormula] = useState('');
  const [evalSaving, setEvalSaving] = useState(false);

  const [synLoaded, setSynLoaded] = useState(false);
  const [synBuiltinCount, setSynBuiltinCount] = useState(0);
  const [synCustom, setSynCustom] = useState<string[][]>([]);
  const [newSynGroup, setNewSynGroup] = useState('');
  const [synSaving, setSynSaving] = useState(false);
  const [synErr, setSynErr] = useState('');
  const [synMsg, setSynMsg] = useState('');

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

  const runImpactAnalysis = async (e: FormEvent) => {
    e.preventDefault();
    if (!impactId.trim()) {
      setImpactErr('请输入或选择要分析的节点 ID。');
      return;
    }
    setImpactBusy(true);
    setImpactErr('');
    try {
      const rep = await api.analyzeOntologyImpact(impactFamily, impactId.trim(), version);
      setImpactReport(rep);
    } catch (err) {
      setImpactErr((err as Error).message || '影响面分析失败');
    } finally {
      setImpactBusy(false);
    }
  };

  const loadEvalCases = async () => {
    try {
      const res = await api.listEvalCases();
      setEvalCases(res.cases);
      setEvalLoaded(true);
    } catch (err) {
      setEvalErr((err as Error).message || '加载评估用例失败');
    }
  };

  const handleRunEval = async () => {
    setEvalRunning(true);
    setEvalErr('');
    try {
      const res = await api.runEvalRegression({
        targetVersion: version,
        baseVersion: evalBaseVersion || undefined,
      });
      setEvalReport(res);
      if (!evalLoaded) {
        await loadEvalCases();
      }
    } catch (err) {
      setEvalErr((err as Error).message || '黄金回归评估失败');
    } finally {
      setEvalRunning(false);
    }
  };

  const handleAddEvalCase = async (e: FormEvent) => {
    e.preventDefault();
    if (!newEvalQ.trim()) {
      setEvalErr('请填写评估问题。');
      return;
    }
    setEvalSaving(true);
    setEvalErr('');
    try {
      const expectedTerms = newEvalTerms
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const expectedConstraints = newEvalConstraints
        .split(/[,，\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api.createEvalCase({
        question: newEvalQ.trim(),
        expectedTerms,
        expectedConstraints: expectedConstraints.length > 0 ? expectedConstraints : undefined,
        expectMetricFilter: newEvalMetricFilter.trim() || undefined,
        expectMaskedColumn: newEvalMaskedCol.trim() || undefined,
        expectDerivedFormula: newEvalFormula.trim() || undefined,
      });
      setNewEvalQ('');
      setNewEvalTerms('');
      setNewEvalConstraints('');
      setNewEvalMetricFilter('');
      setNewEvalMaskedCol('');
      setNewEvalFormula('');
      await loadEvalCases();
    } catch (err) {
      setEvalErr((err as Error).message || '新增用例失败');
    } finally {
      setEvalSaving(false);
    }
  };

  const handleDeleteEvalCase = async (id: string) => {
    setEvalErr('');
    try {
      await api.deleteEvalCase(id);
      setEvalCases((prev) => prev.filter((c) => c.id !== id));
    } catch (err) {
      setEvalErr((err as Error).message || '删除用例失败');
    }
  };

  const loadSynonyms = async () => {
    setSynErr('');
    setSynMsg('');
    try {
      const res = await api.getOntologySynonyms();
      setSynBuiltinCount(res.builtin.length);
      setSynCustom(res.custom);
      setSynLoaded(true);
    } catch (err) {
      setSynErr((err as Error).message || '加载同义词词典失败');
    }
  };

  const handleSaveSynonyms = async (nextGroups: string[][]) => {
    setSynSaving(true);
    setSynErr('');
    setSynMsg('');
    try {
      const res = await api.saveOntologySynonyms(nextGroups);
      setSynBuiltinCount(res.builtin.length);
      setSynCustom(res.custom);
      setSynMsg(`已保存 ${res.custom.length} 组自定义同义词，并同步至语义检索。`);
    } catch (err) {
      setSynErr((err as Error).message || '保存同义词失败');
    } finally {
      setSynSaving(false);
    }
  };

  const handleAddSynGroup = async (e: FormEvent) => {
    e.preventDefault();
    const words = Array.from(
      new Set(
        newSynGroup
          .split(/[,，/、]/)
          .map((w) => w.trim())
          .filter(Boolean)
      )
    );
    if (words.length < 2) {
      setSynErr('每组同义词至少填写 2 个词（用逗号分隔）。');
      return;
    }
    setNewSynGroup('');
    await handleSaveSynonyms([...synCustom, words]);
  };

  const impactIdSuggestions = (() => {
    const src =
      impactFamily === 'terms'
        ? terms
        : impactFamily === 'mappings'
          ? mappings
          : impactFamily === 'relations'
            ? relations
            : constraints;
    return src.slice(0, 60).map((item) => ({
      id: item.id,
      label: String((item as { name?: string }).name || item.id),
    }));
  })();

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
                {pathResult.ambiguity_warning && (
                  <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2 flex items-center gap-2">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    {pathResult.ambiguity_warning}
                  </p>
                )}
                {pathResult.paths.map((p, idx) => (
                  <div key={idx} className="border border-slate-200 rounded-lg p-3.5 space-y-2 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-slate-900 flex items-center gap-2 flex-wrap">
                        路径 {idx + 1} · {p.hops} 跳
                        {p.edges.some((e) => e.is_default) && (
                          <span className="px-1.5 py-0.5 text-[10px] font-medium rounded border bg-emerald-50 text-emerald-700 border-emerald-200">
                            默认路径
                          </span>
                        )}
                      </span>
                      <span className="font-mono text-slate-600">
                        {p.nodes.map((n) => n.name).join(' → ')}
                      </span>
                    </div>
                    {p.edges.some((e) => e.cardinality) && (
                      <div className="flex flex-wrap gap-2 text-[11px] text-slate-500 font-mono">
                        {p.edges.map((e, ei) => (
                          <span key={ei} className="px-1.5 py-0.5 bg-slate-50 border border-slate-200 rounded">
                            {e.relation_type}
                            {e.cardinality ? ` [${e.cardinality}]` : ''}
                          </span>
                        ))}
                      </div>
                    )}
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

            {reasonResult.axiom_inferences && reasonResult.axiom_inferences.length > 0 && (
              <div className="border border-slate-200 rounded-lg p-3 space-y-2 text-xs">
                <div className="font-semibold text-slate-900">
                  公理推导关系（{reasonResult.axiom_inferences.length}）
                </div>
                <ul className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
                  {reasonResult.axiom_inferences.map((ax, idx) => (
                    <li key={`${ax.axiom}_${ax.source}_${ax.relation_type}_${ax.target}_${idx}`} className="space-y-0.5 border-b border-slate-100 pb-1.5 last:border-b-0 last:pb-0">
                      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-800">
                        <span className="px-1.5 py-0.5 rounded border border-indigo-200 bg-indigo-50 text-indigo-700 text-[10px]">
                          {ax.axiom}
                        </span>
                        <span>{ax.source}</span>
                        <span className="text-slate-400">-[{ax.relation_type}]-&gt;</span>
                        <span>{ax.target}</span>
                      </div>
                      <p className="text-[11px] text-slate-500">
                        {ax.explanation}（溯源：{ax.derived_from.join(', ')}）
                      </p>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {reasonResult.kernel_stats && (
              <div className="bg-white border border-slate-200 rounded-lg px-3.5 py-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-600">
                <span className="font-semibold text-slate-800">内核编译图</span>
                <span>业务对象：<strong className="text-slate-800 font-mono">{reasonResult.kernel_stats.object_types}</strong></span>
                <span>显式关系：<strong className="text-slate-800 font-mono">{reasonResult.kernel_stats.explicit_object_relations}</strong></span>
                <span>推导关系：<strong className="text-slate-800 font-mono">{reasonResult.kernel_stats.inferred_object_relations}</strong></span>
                <span>可执行关系：<strong className="text-slate-800 font-mono">{reasonResult.kernel_stats.executable_object_relations}</strong></span>
                <span>继承属性：<strong className="text-slate-800 font-mono">{reasonResult.kernel_stats.inherited_properties_count}</strong></span>
                {reasonResult.kernel_stats.multi_shard_objects > 0 && (
                  <span>多分片对象：<strong className="text-slate-800 font-mono">{reasonResult.kernel_stats.multi_shard_objects}</strong></span>
                )}
              </div>
            )}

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
      {/* 5. Downstream Impact Analysis */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-slate-700" />
            变更影响面分析
          </h3>
          <p className="text-xs text-slate-500">
            在修改或删除术语、映射、关系、约束前，预览受影响的下游物理表、关系、指标与授权用户范围。
          </p>
        </div>

        <form onSubmit={(e) => void runImpactAnalysis(e)} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <label className="md:col-span-3 space-y-1">
            <span className="text-xs text-slate-600">对象类型</span>
            <select
              value={impactFamily}
              onChange={(e) => {
                setImpactFamily(e.target.value as 'terms' | 'mappings' | 'relations' | 'constraints');
                setImpactId('');
              }}
              className="w-full h-9 px-2.5 text-xs bg-white border border-slate-300 rounded-lg"
            >
              <option value="terms">业务术语 (terms)</option>
              <option value="mappings">物理映射 (mappings)</option>
              <option value="relations">实体关系 (relations)</option>
              <option value="constraints">安全约束 (constraints)</option>
            </select>
          </label>
          <label className="md:col-span-7 space-y-1">
            <span className="text-xs text-slate-600">节点 ID</span>
            <input
              list="ontology-impact-id-suggestions"
              value={impactId}
              onChange={(e) => setImpactId(e.target.value)}
              placeholder="选择或输入节点 ID"
              className="w-full h-9 px-3 text-xs font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </label>
          <button
            type="submit"
            disabled={impactBusy}
            className="md:col-span-2 h-9 inline-flex items-center justify-center gap-1.5 px-3 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            {impactBusy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            分析影响
          </button>
        </form>
        <datalist id="ontology-impact-id-suggestions">
          {impactIdSuggestions.map((item) => (
            <option key={item.id} value={item.id}>
              {item.label}
            </option>
          ))}
        </datalist>

        {impactErr && <p className="text-xs text-red-600">{impactErr}</p>}

        {impactReport && (
          <div className="border border-slate-200 rounded-lg p-3.5 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`px-2 py-0.5 text-[11px] font-medium rounded border ${
                  impactReport.severity === 'high'
                    ? 'bg-red-50 text-red-700 border-red-200'
                    : impactReport.severity === 'medium'
                      ? 'bg-amber-50 text-amber-700 border-amber-200'
                      : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                }`}
              >
                风险等级：{impactReport.severity === 'high' ? '高' : impactReport.severity === 'medium' ? '中' : '低'}
              </span>
              <span className="text-slate-700">{impactReport.summary}</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 text-[11px] text-slate-600">
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                映射：<strong className="text-slate-900 tabular-nums">{impactReport.affectedMappings.length}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                关系：<strong className="text-slate-900 tabular-nums">{impactReport.affectedRelations.length}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                约束：<strong className="text-slate-900 tabular-nums">{impactReport.affectedConstraints.length}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                指标：<strong className="text-slate-900 tabular-nums">{impactReport.affectedMetrics.length}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                衍生指标：<strong className="text-slate-900 tabular-nums">{impactReport.affectedDerivedMetrics?.length ?? 0}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                默认路径：<strong className="text-slate-900 tabular-nums">{impactReport.affectedDefaultPaths?.length ?? 0}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                评估用例：<strong className="text-slate-900 tabular-nums">{impactReport.affectedEvalCases?.length ?? 0}</strong>
              </div>
              <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                涉及用户：<strong className="text-slate-900 tabular-nums">{impactReport.affectedUsersCount}</strong>
              </div>
            </div>
            {impactReport.affectedTables.length > 0 && (
              <p className="text-[11px] text-slate-500 font-mono">
                涉及物理表：{impactReport.affectedTables.join('、')}
              </p>
            )}
            {impactReport.affectedDerivedMetrics && impactReport.affectedDerivedMetrics.length > 0 && (
              <p className="text-[11px] text-amber-800">
                间接影响衍生指标：{impactReport.affectedDerivedMetrics.map((d) => `${d.name} (${d.reason})`).join('；')}
              </p>
            )}
            {impactReport.affectedEvalCases && impactReport.affectedEvalCases.length > 0 && (
              <p className="text-[11px] text-slate-600">
                受影响评估用例：{impactReport.affectedEvalCases.map((c) => c.question).join('；')}
              </p>
            )}
          </div>
        )}
      </section>

      {/* 6. Golden Eval Regression Suite */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-slate-700" />
              黄金回归评估集（Golden Eval）
            </h3>
            <p className="text-xs text-slate-500">
              对当前版本执行术语召回、约束命中与路径连通回归验证，支持与历史基线版本对比退化情况。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {availableVersions.length >= 2 && (
              <select
                value={evalBaseVersion}
                onChange={(e) => setEvalBaseVersion(e.target.value)}
                className="h-9 px-2.5 text-xs font-mono bg-white border border-slate-300 rounded-lg"
              >
                <option value="">不对比基线</option>
                {availableVersions
                  .filter((v) => v !== version)
                  .map((v) => (
                    <option key={v} value={v}>
                      基线 {v}
                    </option>
                  ))}
              </select>
            )}
            <button
              type="button"
              disabled={evalRunning}
              onClick={() => void handleRunEval()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              {evalRunning && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              执行回归评估
            </button>
            <button
              type="button"
              onClick={() => void loadEvalCases()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              查看用例
            </button>
          </div>
        </div>

        {evalErr && <p className="text-xs text-red-600">{evalErr}</p>}

        {evalReport && (
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-mono text-slate-700">版本 {evalReport.target.version}</span>
              <span className="px-2 py-0.5 rounded border bg-slate-50 border-slate-200 font-medium tabular-nums">
                通过率 {evalReport.target.passRate.toFixed(1)}% ({evalReport.target.passedCases}/{evalReport.target.totalCases})
              </span>
              <span className="text-slate-600 tabular-nums">
                术语召回 {(evalReport.target.avgTermRecall * 100).toFixed(1)}% · 约束召回 {(evalReport.target.avgConstraintRecall * 100).toFixed(1)}%
              </span>
              {evalReport.deltaPassRate !== null && (
                <span
                  className={`px-2 py-0.5 rounded border font-medium tabular-nums ${
                    evalReport.deltaPassRate >= 0
                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      : 'bg-red-50 text-red-700 border-red-200'
                  }`}
                >
                  较基线 {evalReport.deltaPassRate >= 0 ? '+' : ''}
                  {evalReport.deltaPassRate.toFixed(1)}%
                </span>
              )}
            </div>
            {evalReport.regressions.length > 0 && (
              <p className="text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                检测到退化用例：{evalReport.regressions.join('、')}
              </p>
            )}
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {evalReport.target.cases.map((c) => (
                <div key={c.id} className="px-3.5 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="min-w-0 space-y-0.5">
                    <span className="text-slate-800">{c.question}</span>
                    {c.missingTerms.length > 0 && (
                      <p className="text-[11px] text-red-600">缺少术语：{c.missingTerms.join('、')}</p>
                    )}
                    {c.missingConstraints.length > 0 && (
                      <p className="text-[11px] text-amber-700">未命中约束：{c.missingConstraints.join('、')}</p>
                    )}
                    <div className="flex flex-wrap gap-1.5 text-[10px]">
                      {typeof c.metricFilterOk === 'boolean' && (
                        <span className={c.metricFilterOk ? 'text-emerald-700' : 'text-red-600'}>
                          过滤断言{c.metricFilterOk ? '通过' : '失败'}
                        </span>
                      )}
                      {typeof c.maskingOk === 'boolean' && (
                        <span className={c.maskingOk ? 'text-emerald-700' : 'text-red-600'}>
                          脱敏断言{c.maskingOk ? '通过' : '失败'}
                        </span>
                      )}
                      {typeof c.formulaOk === 'boolean' && (
                        <span className={c.formulaOk ? 'text-emerald-700' : 'text-red-600'}>
                          公式断言{c.formulaOk ? '通过' : '失败'}
                        </span>
                      )}
                    </div>
                  </div>
                  <span
                    className={`px-1.5 py-0.5 text-[10px] font-medium rounded border shrink-0 ${
                      c.passed
                        ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                        : 'bg-red-50 text-red-700 border-red-200'
                    }`}
                  >
                    {c.passed ? '通过' : '未通过'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {evalLoaded && (
          <div className="space-y-3 border-t border-slate-100 pt-3">
            <div className="text-xs font-medium text-slate-700">
              已保存评估用例（{evalCases.length}）
            </div>
            {evalCases.length > 0 && (
              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden text-xs">
                {evalCases.map((c) => (
                  <div key={c.id} className="px-3 py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0 space-y-0.5">
                      <div className="text-slate-800 truncate">{c.question}</div>
                      <div className="text-[11px] text-slate-500 font-mono truncate">
                        术语: {c.expectedTerms.join(', ') || '—'} · 约束: {c.expectedConstraints.join(', ') || '—'}
                        {c.expectMetricFilter ? ` · 过滤: ${c.expectMetricFilter}` : ''}
                        {c.expectMaskedColumn ? ` · 脱敏: ${c.expectMaskedColumn}` : ''}
                        {c.expectDerivedFormula ? ` · 公式: ${c.expectDerivedFormula}` : ''}
                      </div>
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => void handleDeleteEvalCase(c.id)}
                        className="text-[11px] text-red-600 hover:underline shrink-0 cursor-pointer"
                      >
                        删除
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
            {isAdmin && (
              <form onSubmit={(e) => void handleAddEvalCase(e)} className="space-y-2">
                <div className="grid grid-cols-1 md:grid-cols-12 gap-2">
                  <input
                    value={newEvalQ}
                    onChange={(e) => setNewEvalQ(e.target.value)}
                    placeholder="评估问题，如：华东客户本月GMV"
                    className="md:col-span-5 h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-lg"
                  />
                  <input
                    value={newEvalTerms}
                    onChange={(e) => setNewEvalTerms(e.target.value)}
                    placeholder="期望术语（逗号分隔）"
                    className="md:col-span-3 h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-lg"
                  />
                  <input
                    value={newEvalConstraints}
                    onChange={(e) => setNewEvalConstraints(e.target.value)}
                    placeholder="期望约束ID（可选）"
                    className="md:col-span-2 h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-lg"
                  />
                  <button
                    type="submit"
                    disabled={evalSaving}
                    className="md:col-span-2 h-8 px-3 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg cursor-pointer"
                  >
                    {evalSaving ? '保存中…' : '新增用例'}
                  </button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                  <input
                    value={newEvalMetricFilter}
                    onChange={(e) => setNewEvalMetricFilter(e.target.value)}
                    placeholder="指标过滤断言（可选，如 status = 'paid'）"
                    className="h-8 px-2.5 text-xs font-mono bg-white border border-slate-300 rounded-lg"
                  />
                  <input
                    value={newEvalMaskedCol}
                    onChange={(e) => setNewEvalMaskedCol(e.target.value)}
                    placeholder="脱敏字段断言（可选，如 mobile）"
                    className="h-8 px-2.5 text-xs font-mono bg-white border border-slate-300 rounded-lg"
                  />
                  <input
                    value={newEvalFormula}
                    onChange={(e) => setNewEvalFormula(e.target.value)}
                    placeholder="衍生公式断言（可选，如 SUM(a)/COUNT(b)）"
                    className="h-8 px-2.5 text-xs font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </div>
              </form>
            )}
          </div>
        )}
      </section>

      {/* 7. Custom Synonym Dictionary */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h3 className="text-sm font-semibold text-slate-900">
              自定义同义词词典
            </h3>
            <p className="text-xs text-slate-500">
              扩展中英文业务同义词组，实时作用于语义检索、术语解析与多源本体对齐（内置词典与自定义词典自动合并）。
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadSynonyms()}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer shrink-0"
          >
            {synLoaded ? '刷新词典' : '加载词典'}
          </button>
        </div>

        {synErr && <p className="text-xs text-red-600">{synErr}</p>}
        {synMsg && <p className="text-xs text-emerald-700">{synMsg}</p>}

        {synLoaded && (
          <div className="space-y-3 text-xs">
            <p className="text-slate-600">
              已启用内置词组 <strong className="text-slate-900 tabular-nums">{synBuiltinCount}</strong> 组 · 自定义词组 <strong className="text-slate-900 tabular-nums">{synCustom.length}</strong> 组
            </p>
            {synCustom.length > 0 && (
              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
                {synCustom.map((grp, idx) => (
                  <div key={idx} className="px-3 py-2 flex items-center justify-between gap-2">
                    <span className="font-mono text-slate-800">{grp.join(' ↔ ')}</span>
                    {isAdmin && (
                      <button
                        type="button"
                        disabled={synSaving}
                        onClick={() =>
                          void handleSaveSynonyms(synCustom.filter((_, i) => i !== idx))
                        }
                        className="text-[11px] text-red-600 hover:underline shrink-0 cursor-pointer"
                      >
                        删除
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
            {isAdmin && (
              <form onSubmit={(e) => void handleAddSynGroup(e)} className="flex flex-col sm:flex-row gap-2">
                <input
                  value={newSynGroup}
                  onChange={(e) => setNewSynGroup(e.target.value)}
                  placeholder="输入同义词组（逗号分隔），如：客单价, AOV, avg_order_value"
                  className="flex-1 h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-lg"
                />
                <button
                  type="submit"
                  disabled={synSaving}
                  className="h-8 px-3.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg whitespace-nowrap cursor-pointer"
                >
                  {synSaving ? '保存中…' : '添加词组'}
                </button>
              </form>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
