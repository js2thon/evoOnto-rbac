import { FormEvent, useEffect, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Send,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api, type AiAskResponse } from '../lib/api';

interface AskViewProps {
  onAuditUpdated: () => void;
  onNavigateOntology: () => void;
  onNavigateLlm: () => void;
}

interface QaTurn {
  id: string;
  question: string;
  timestamp: string;
  response?: AiAskResponse;
  error?: string;
}

const EXECUTION_MODE_LABELS: Record<AiAskResponse['executionMode'], string> = {
  postgres_live: 'PostgreSQL 实时只读查询',
  local_policy_engine: '内置策略引擎（示例数据表）',
  sql_only: '已生成 SQL（待配置 PG_ONTOLOGY_URL 执行）',
  clarification: '需要补充信息或授权',
};

const HINT_KIND_META: Record<
  NonNullable<AiAskResponse['semanticHints']>[number]['kind'],
  { label: string; borderCls: string; labelCls: string }
> = {
  correction: { label: '语义纠偏', borderCls: 'border-sky-300 bg-sky-50/50', labelCls: 'text-sky-800' },
  constraint: { label: '口径提醒', borderCls: 'border-amber-300 bg-amber-50/50', labelCls: 'text-amber-800' },
  assumption: { label: '默认口径', borderCls: 'border-slate-300 bg-slate-50', labelCls: 'text-slate-700' },
};

const SUGGESTED_QUESTIONS = [
  '按大区统计订单成交额（GMV）汇总',
  '查询华东大区的客户手机号与名称',
  '统计不同大区的净毛利率平均值',
  '查询员工基本薪资明细',
];

export function AskView({ onAuditUpdated, onNavigateOntology, onNavigateLlm }: AskViewProps) {
  const [llmReady, setLlmReady] = useState<boolean | null>(null);
  const [activeModel, setActiveModel] = useState<string>('');
  const [pgReady, setPgReady] = useState<boolean>(false);
  const [question, setQuestion] = useState('');
  const [asking, setAsking] = useState(false);
  const [turns, setTurns] = useState<QaTurn[]>([]);
  const [expandedMap, setExpandedMap] = useState<Record<string, boolean>>({});

  useEffect(() => {
    api
      .getAiStatus()
      .then((s) => {
        setLlmReady(s.llmConfigured);
        setActiveModel(s.model || '');
        setPgReady(s.pgConfigured);
      })
      .catch(() => {
        setLlmReady(false);
      });
  }, []);

  const submitQuestion = async (raw: string) => {
    const q = raw.trim();
    if (!q || asking) return;

    const turnId = `qa_${Date.now().toString(36)}`;
    const ts = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    setAsking(true);
    setQuestion('');
    setTurns((prev) => [{ id: turnId, question: q, timestamp: ts }, ...prev]);

    try {
      const res = await api.askOntologyAi(q);
      setTurns((prev) =>
        prev.map((t) => (t.id === turnId ? { ...t, response: res } : t))
      );
      setExpandedMap((prev) => ({ ...prev, [turnId]: true }));
      onAuditUpdated();
    } catch (err) {
      setTurns((prev) =>
        prev.map((t) =>
          t.id === turnId
            ? { ...t, error: (err as Error).message || '智能问答执行失败。' }
            : t
        )
      );
    } finally {
      setAsking(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void submitQuestion(question);
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <section className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
            本体智能问答
          </h1>
          <p className="text-sm text-slate-600 max-w-2xl">
            基于当前登录账号可见的 EvoOntology 本体自动生成只读 SQL，经过表/列权限、脱敏与行级过滤后回源执行并总结答案。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 shrink-0">
          {activeModel && (
            <span>
              模型：<span className="font-mono text-slate-800">{activeModel}</span>
            </span>
          )}
          <span>
            执行通道：
            <span className="text-slate-800 font-medium">
              {pgReady ? 'PostgreSQL + 示例策略引擎' : '示例策略引擎'}
            </span>
          </span>
          <button
            type="button"
            onClick={onNavigateLlm}
            className="text-slate-700 hover:text-slate-900 underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            大模型配置
          </button>
          <button
            type="button"
            onClick={onNavigateOntology}
            className="text-slate-700 hover:text-slate-900 underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            管理本体
          </button>
        </div>
      </section>

      {llmReady === false && (
        <div className="px-4 py-3 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg flex flex-wrap items-center justify-between gap-2">
          <span>
            尚未配置并启用 OpenAI 兼容大模型接口，请先配置 Base URL、模型名称与 API Key 后发起智能问答。
          </span>
          <button
            type="button"
            onClick={onNavigateLlm}
            className="font-medium text-amber-900 underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            前往配置大模型
          </button>
        </div>
      )}

      {/* Composer */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Sparkles className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="用自然语言提问，例如：按大区统计订单成交额（GMV）"
              className="w-full h-11 pl-9 pr-3 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </div>
          <button
            type="submit"
            disabled={asking || !question.trim()}
            className="h-11 px-5 inline-flex items-center justify-center gap-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" />
            {asking ? '正在分析…' : '提问'}
          </button>
        </form>

        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs text-slate-500">示例问题：</span>
          {SUGGESTED_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={asking}
              onClick={() => void submitQuestion(q)}
              className="px-2.5 py-1 text-xs text-slate-700 bg-slate-100 hover:bg-slate-200/80 rounded-md transition-colors disabled:opacity-50 cursor-pointer"
            >
              {q}
            </button>
          ))}
        </div>
      </section>

      {/* Answer History */}
      <section className="space-y-4">
        {turns.length === 0 ? (
          <div className="bg-white border border-slate-200 rounded-xl p-12 text-center space-y-2">
            <ShieldCheck className="w-6 h-6 text-slate-400 mx-auto" />
            <p className="text-sm font-medium text-slate-900">输入业务问题开始问答</p>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              提问前系统会先按当前角色过滤本体术语、表与列，无权访问的字段不会发送给模型，也不会出现在查询结果中。
            </p>
          </div>
        ) : (
          turns.map((turn) => {
            const expanded = Boolean(expandedMap[turn.id]);
            const resp = turn.response;
            return (
              <article
                key={turn.id}
                className="bg-white border border-slate-200 rounded-xl overflow-hidden"
              >
                <div className="px-5 py-4 border-b border-slate-100 flex items-baseline justify-between gap-4">
                  <h2 className="text-sm font-semibold text-slate-900">
                    {turn.question}
                  </h2>
                  <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">
                    {turn.timestamp}
                  </span>
                </div>

                <div className="p-5 space-y-4">
                  {!resp && !turn.error && (
                    <div className="animate-pulse space-y-2">
                      <div className="h-3.5 w-3/4 bg-slate-100 rounded" />
                      <div className="h-3.5 w-1/2 bg-slate-100 rounded" />
                    </div>
                  )}

                  {turn.error && (
                    <p className="text-sm text-red-700">{turn.error}</p>
                  )}

                  {resp && (
                    <>
                      <p className="text-sm text-slate-800 leading-relaxed whitespace-pre-wrap">
                        {resp.answer}
                      </p>

                      {resp.executionMode !== 'clarification' &&
                        resp.semanticHints &&
                        resp.semanticHints.length > 0 && (
                          <div className="space-y-1.5">
                            {resp.semanticHints.map((hint, idx) => {
                              const meta = HINT_KIND_META[hint.kind];
                              return (
                                <p
                                  key={`${hint.kind}-${idx}`}
                                  className={`pl-3 pr-2.5 py-1.5 border-l-2 rounded-r text-xs text-slate-700 leading-relaxed ${meta.borderCls}`}
                                >
                                  <span className={`font-medium mr-1.5 ${meta.labelCls}`}>
                                    {meta.label}：
                                  </span>
                                  {hint.message}
                                </p>
                              );
                            })}
                          </div>
                        )}

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
                        <span>{EXECUTION_MODE_LABELS[resp.executionMode]}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          本体版本 <span className="font-mono text-slate-700">{resp.ontologyVersion}</span>
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>
                          已隐藏无权项 <span className="font-mono tabular-nums text-slate-700">{resp.hiddenItemsForCaller}</span>
                        </span>
                        {resp.maskedColumns.length > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-amber-700">
                              已脱敏：{resp.maskedColumns.join(', ')}
                            </span>
                          </>
                        )}
                      </div>

                      {(resp.sql || resp.rows.length > 0 || resp.usedTerms.length > 0) && (
                        <div className="pt-2 border-t border-slate-100">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedMap((prev) => ({
                                ...prev,
                                [turn.id]: !prev[turn.id],
                              }))
                            }
                            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
                          >
                            {expanded ? (
                              <ChevronDown className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" />
                            )}
                            查看引用本体、SQL 与结果明细
                          </button>

                          {expanded && (
                            <div className="mt-3 space-y-4">
                              {resp.usedTerms.length > 0 && (
                                <p className="text-xs text-slate-600">
                                  引用本体术语：
                                  <span className="font-mono text-slate-800 ml-1">
                                    {resp.usedTerms.join(' · ')}
                                  </span>
                                </p>
                              )}
                              {resp.reasoning && (
                                <p className="text-xs text-slate-500">{resp.reasoning}</p>
                              )}
                              {resp.sql && (
                                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-[11px] text-slate-800 overflow-x-auto">
                                  {resp.sql}
                                </pre>
                              )}
                              {resp.appliedFilters.length > 0 && (
                                <p className="text-xs text-slate-600">
                                  应用行级过滤：
                                  <span className="font-mono text-slate-800 ml-1">
                                    {resp.appliedFilters.join('；')}
                                  </span>
                                </p>
                              )}
                              {resp.rows.length > 0 && resp.columns.length > 0 && (
                                <div className="overflow-x-auto border border-slate-200 rounded-lg">
                                  <table className="w-full text-left border-collapse text-xs">
                                    <thead>
                                      <tr className="bg-slate-50 border-b border-slate-200 text-slate-600">
                                        {resp.columns.map((col) => (
                                          <th key={col} className="py-2 px-3 font-mono font-medium whitespace-nowrap">
                                            {col}
                                          </th>
                                        ))}
                                      </tr>
                                    </thead>
                                    <tbody className="divide-y divide-slate-100">
                                      {resp.rows.slice(0, 50).map((row, idx) => (
                                        <tr key={idx} className="hover:bg-slate-50/70">
                                          {resp.columns.map((col) => (
                                            <td
                                              key={col}
                                              className="py-2 px-3 font-mono tabular-nums text-slate-800 whitespace-nowrap"
                                            >
                                              {row[col] === null || row[col] === undefined
                                                ? 'NULL'
                                                : String(row[col])}
                                            </td>
                                          ))}
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </article>
            );
          })
        )}
      </section>
    </div>
  );
}
