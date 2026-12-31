import { ChangeEvent, FormEvent, KeyboardEvent, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileText,
  Loader2,
  Paperclip,
  Send,
  Settings,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import {
  api,
  type EvoAssistantResponse,
  type EvoTrajectoryRuleCandidate,
} from '../../lib/api';

interface OntologyAssistantSidebarProps {
  isAdmin: boolean;
  version?: string;
  onClose: () => void;
  onProposalsCreated: () => void;
  onVersionPublished: (newVersion: string) => void;
  onGoToProposals: () => void;
  onNavigateLlm?: () => void;
}

type AssistantMode = 'auto' | 'build' | 'optimize';

interface ChatTurn {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  documentName?: string;
  responseMode?: EvoAssistantResponse['mode'];
  changes?: EvoTrajectoryRuleCandidate[];
  warnings?: string[];
  consistencySummary?: EvoAssistantResponse['consistencySummary'];
  appliedNote?: string;
  appliedVersion?: string | null;
}

const FAMILY_LABELS: Record<string, string> = {
  terms: '业务术语',
  mappings: '物理映射',
  relations: '实体关系',
  constraints: '安全约束',
};

const QUICK_PROMPTS: { label: string; mode: AssistantMode; text: string }[] = [
  {
    label: '检查并优化当前本体',
    mode: 'optimize',
    text: '请结合当前本体和一致性检查结果，诊断可优化的问题（重复映射、悬空引用、缺少定义或别名、缺失敏感字段约束），并给出可直接提交的修订建议。',
  },
  {
    label: '补充常见经营指标',
    mode: 'build',
    text: '请为当前业务本体补充「复购率」「毛利率」「客单价」等常见经营指标术语，并尽量关联已有实体和业务过滤约束。',
  },
  {
    label: '补齐隐私与口径约束',
    mode: 'optimize',
    text: '请检查当前所有涉及客户、手机号、邮箱、薪资等敏感概念的术语与映射，补充缺失的隐私脱敏约束和默认数据质量约束。',
  },
];

const ACCEPTED_EXT = '.md,.txt,.json,.yaml,.yml,.csv,.sql';
const MAX_DOC_BYTES = 200 * 1024;

export function OntologyAssistantSidebar({
  isAdmin,
  version,
  onClose,
  onProposalsCreated,
  onVersionPublished,
  onGoToProposals,
  onNavigateLlm,
}: OntologyAssistantSidebarProps) {
  const [mode, setMode] = useState<AssistantMode>('auto');
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [input, setInput] = useState('');
  const [attachedDoc, setAttachedDoc] = useState<{ name: string; text: string } | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const [selectedKeys, setSelectedKeys] = useState<Record<string, boolean>>({});
  const [appliedKeys, setAppliedKeys] = useState<Record<string, boolean>>({});
  const [expandedKeys, setExpandedKeys] = useState<Record<string, boolean>>({});
  const [applyingTurnId, setApplyingTurnId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const scrollEndRef = useRef<HTMLDivElement | null>(null);

  const scrollToBottom = () => {
    setTimeout(() => {
      scrollEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }, 40);
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_DOC_BYTES) {
      setError('需求文档大小不能超过 200KB，请裁剪核心内容后上传。');
      return;
    }
    try {
      const text = await file.text();
      if (!text.trim()) {
        setError('所选文档内容为空。');
        return;
      }
      setAttachedDoc({ name: file.name, text });
      setError('');
    } catch {
      setError('读取需求文档失败，请确认文件为 UTF-8 文本格式。');
    }
  };

  const sendMessage = async (overrideText?: string, overrideMode?: AssistantMode) => {
    const text = (overrideText ?? input).trim();
    const effMode = overrideMode ?? mode;
    if (!text && !attachedDoc) {
      setError('请输入需求描述或上传需求文档。');
      return;
    }
    if (sending) return;

    const userContent =
      text ||
      `请基于上传的需求文档「${attachedDoc?.name || '未命名文档'}」分析并${
        effMode === 'optimize' ? '优化当前本体' : '构建本体'
      }。`;

    const userTurn: ChatTurn = {
      id: `u_${Date.now().toString(36)}`,
      role: 'user',
      content: userContent,
      documentName: attachedDoc?.name,
    };

    const nextHistory = [...turns, userTurn];
    setTurns(nextHistory);
    setInput('');
    const docPayload = attachedDoc;
    setError('');
    setSending(true);
    scrollToBottom();

    try {
      const res = await api.askOntologyAssistant({
        mode: effMode,
        version,
        documentName: docPayload?.name,
        documentText: docPayload?.text,
        messages: nextHistory
          .filter((t) => t.role === 'user' || t.role === 'assistant')
          .slice(-10)
          .map((t) => ({ role: t.role, content: t.content })),
      });

      const assistantTurnId = `a_${Date.now().toString(36)}`;
      const defaults: Record<string, boolean> = {};
      (res.changes || []).forEach((c, idx) => {
        if (c.gate.passed) {
          defaults[`${assistantTurnId}:${idx}`] = true;
        }
      });
      setSelectedKeys((prev) => ({ ...prev, ...defaults }));

      setTurns((prev) => [
        ...prev,
        {
          id: assistantTurnId,
          role: 'assistant',
          content: res.reply,
          responseMode: res.mode,
          changes: res.changes,
          warnings: res.warnings,
          consistencySummary: res.consistencySummary,
        },
      ]);
      scrollToBottom();
    } catch (err) {
      const msg = (err as Error).message || 'AI 助手请求失败';
      setError(msg);
      setTurns((prev) => [
        ...prev,
        {
          id: `e_${Date.now().toString(36)}`,
          role: 'assistant',
          content: `请求失败：${msg}`,
        },
      ]);
      scrollToBottom();
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void sendMessage();
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void sendMessage();
    }
  };

  const handleApply = async (turn: ChatTurn, applyMode: 'propose' | 'publish') => {
    const allChanges = turn.changes || [];
    const chosenEntries = allChanges
      .map((c, idx) => ({ c, idx, key: `${turn.id}:${idx}` }))
      .filter(({ c, key }) => c.gate.passed && !appliedKeys[key] && selectedKeys[key]);
    if (chosenEntries.length === 0) {
      setError('请至少勾选一条通过门禁且尚未应用的本体变更。');
      return;
    }
    setApplyingTurnId(turn.id);
    setError('');
    try {
      const res = await api.applyOntologyAssistantChanges({
        mode: applyMode,
        baseVersion: version,
        changes: chosenEntries.map(({ c }) => ({
          family: c.family,
          operation: c.operation,
          record: c.record,
          reason: c.reason,
        })),
      });
      setAppliedKeys((prev) => {
        const next = { ...prev };
        for (const e of chosenEntries) next[e.key] = true;
        return next;
      });
      setSelectedKeys((prev) => {
        const next = { ...prev };
        for (const e of chosenEntries) next[e.key] = false;
        return next;
      });
      if (applyMode === 'propose') {
        const count = res.proposals?.length ?? chosenEntries.length;
        setTurns((prev) =>
          prev.map((t) =>
            t.id === turn.id
              ? { ...t, appliedNote: `已提交 ${count} 条演进提案至待审核队列` }
              : t
          )
        );
        onProposalsCreated();
      } else {
        setTurns((prev) =>
          prev.map((t) =>
            t.id === turn.id
              ? {
                  ...t,
                  appliedNote: `已发布新版本 ${res.published_version || ''}（本次应用 ${
                    res.applied_count ?? chosenEntries.length
                  } 条变更）`,
                  appliedVersion: res.published_version,
                }
              : t
          )
        );
        if (res.published_version) {
          onVersionPublished(res.published_version);
        }
      }
    } catch (err) {
      setError((err as Error).message || '应用本体变更失败');
    } finally {
      setApplyingTurnId(null);
    }
  };

  return (
    <aside className="bg-white border border-slate-200 rounded-xl flex flex-col h-[calc(100vh-8rem)] min-h-[540px] max-h-[820px] xl:sticky xl:top-6 overflow-hidden">
      {/* Header */}
      <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <div className="w-7 h-7 rounded-lg bg-slate-900 text-white flex items-center justify-center shrink-0">
            <Sparkles className="w-3.5 h-3.5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-xs font-semibold text-slate-900 truncate">
              本体 AI 助手
            </h2>
            <p className="text-[11px] text-slate-500 truncate">
              基线版本 <span className="font-mono">{version || 'active'}</span> · 门禁校验
            </p>
          </div>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {turns.length > 0 && (
            <button
              type="button"
              title="清空对话"
              onClick={() => {
                setTurns([]);
                setSelectedKeys({});
                setAppliedKeys({});
                setExpandedKeys({});
                setAttachedDoc(null);
                setError('');
              }}
              className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-200/70 rounded-md cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
          <button
            type="button"
            title="收起 AI 助手"
            onClick={onClose}
            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-200/70 rounded-md cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Mode Switch */}
      <div className="px-3 py-2 border-b border-slate-100 bg-white flex items-center gap-1 shrink-0">
        {(
          [
            ['auto', '智能判断'],
            ['build', '构建本体'],
            ['optimize', '优化本体'],
          ] as [AssistantMode, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setMode(id)}
            className={`flex-1 py-1.5 text-[11px] font-medium rounded-md transition-colors cursor-pointer ${
              mode === id
                ? 'bg-slate-900 text-white'
                : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto px-3.5 py-3.5 space-y-4">
        {turns.length === 0 ? (
          <div className="space-y-4 pt-2">
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-slate-900">
                对话或上传需求文档，快速构建与优化本体
              </p>
              <p className="text-[11px] leading-relaxed text-slate-500">
                支持描述业务场景、粘贴需求文档，或上传 .md / .txt / .json / .yaml / .sql 文件。所有变更都会先经过一致性验证门，再进入提案队列或由管理员发布。
              </p>
            </div>
            <div className="space-y-2">
              {QUICK_PROMPTS.map((qp) => (
                <button
                  key={qp.label}
                  type="button"
                  onClick={() => {
                    setMode(qp.mode);
                    void sendMessage(qp.text, qp.mode);
                  }}
                  className="w-full text-left px-3 py-2.5 text-xs text-slate-700 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors cursor-pointer"
                >
                  {qp.label}
                </button>
              ))}
            </div>
          </div>
        ) : (
          turns.map((turn) => {
            if (turn.role === 'user') {
              return (
                <div key={turn.id} className="flex justify-end">
                  <div className="max-w-[90%] bg-slate-900 text-white rounded-xl rounded-tr-sm px-3 py-2 text-xs space-y-1.5">
                    {turn.documentName && (
                      <div className="inline-flex items-center gap-1 text-[10px] text-slate-300 bg-white/10 px-2 py-0.5 rounded">
                        <FileText className="w-3 h-3 shrink-0" />
                        <span className="truncate max-w-[200px]">{turn.documentName}</span>
                      </div>
                    )}
                    <p className="whitespace-pre-wrap leading-relaxed">{turn.content}</p>
                  </div>
                </div>
              );
            }

            const changes = turn.changes || [];
            const selectedCount = changes.filter(
              (c, idx) =>
                c.gate.passed &&
                !appliedKeys[`${turn.id}:${idx}`] &&
                selectedKeys[`${turn.id}:${idx}`]
            ).length;
            const remainingCount = changes.filter(
              (c, idx) => c.gate.passed && !appliedKeys[`${turn.id}:${idx}`]
            ).length;

            return (
              <div key={turn.id} className="space-y-2.5">
                <div className="bg-slate-50 border border-slate-200 rounded-xl rounded-tl-sm px-3 py-2.5 text-xs text-slate-800 space-y-2">
                  <p className="whitespace-pre-wrap leading-relaxed">{turn.content}</p>

                  {turn.consistencySummary && (
                    <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-200/70">
                      当前体检：错误 {turn.consistencySummary.errors} · 告警{' '}
                      {turn.consistencySummary.warnings} · 提示{' '}
                      {turn.consistencySummary.info}
                    </div>
                  )}

                  {turn.warnings && turn.warnings.length > 0 && (
                    <div className="space-y-1 pt-1">
                      {turn.warnings.map((w, wi) => (
                        <div
                          key={wi}
                          className="flex items-start gap-1.5 text-[11px] text-amber-700"
                        >
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                          <span>{w}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {turn.responseMode === 'llm_not_configured' && onNavigateLlm && (
                    <button
                      type="button"
                      onClick={onNavigateLlm}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
                    >
                      <Settings className="w-3 h-3" />
                      前往大模型配置
                    </button>
                  )}
                </div>

                {/* Suggested changes cards */}
                {changes.length > 0 && (
                  <div className="border border-slate-200 rounded-xl overflow-hidden bg-white">
                    <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-semibold text-slate-900">
                        建议变更（{selectedCount}/{changes.length} 已选）
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          const allSelectableSelected = changes.every(
                            (c, idx) =>
                              !c.gate.passed ||
                              appliedKeys[`${turn.id}:${idx}`] ||
                              selectedKeys[`${turn.id}:${idx}`]
                          );
                          const next: Record<string, boolean> = {};
                          changes.forEach((c, idx) => {
                            if (c.gate.passed && !appliedKeys[`${turn.id}:${idx}`]) {
                              next[`${turn.id}:${idx}`] = !allSelectableSelected;
                            }
                          });
                          setSelectedKeys((prev) => ({ ...prev, ...next }));
                        }}
                        className="text-slate-600 hover:text-slate-900 cursor-pointer"
                      >
                        切换全选
                      </button>
                    </div>

                    <div className="divide-y divide-slate-100 max-h-[300px] overflow-y-auto">
                      {changes.map((c, idx) => {
                        const key = `${turn.id}:${idx}`;
                        const isApplied = Boolean(appliedKeys[key]);
                        const isChecked = !isApplied && c.gate.passed && Boolean(selectedKeys[key]);
                        const isExpanded = Boolean(expandedKeys[key]);
                        return (
                          <div key={key} className="px-3 py-2 text-[11px] space-y-1.5">
                            <div className="flex items-start gap-2">
                              <input
                                type="checkbox"
                                checked={isChecked}
                                disabled={!c.gate.passed || isApplied}
                                onChange={(e) =>
                                  setSelectedKeys((prev) => ({
                                    ...prev,
                                    [key]: e.target.checked,
                                  }))
                                }
                                className="mt-0.5 accent-slate-900 cursor-pointer disabled:cursor-not-allowed disabled:opacity-40 shrink-0"
                              />
                              <div className="flex-1 min-w-0 space-y-0.5">
                                <div className="flex items-center gap-1.5 flex-wrap">
                                  <span className="font-medium text-slate-900">
                                    {FAMILY_LABELS[c.family] || c.family} ·{' '}
                                    {c.operation === 'delete' ? '删除' : '新增/更新'}
                                  </span>
                                  <span
                                    className={`px-1.5 py-0.5 rounded border text-[10px] ${
                                      isApplied
                                        ? 'bg-slate-100 text-slate-600 border-slate-200'
                                        : c.gate.passed
                                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                          : 'bg-red-50 text-red-700 border-red-200'
                                    }`}
                                  >
                                    {isApplied ? '已应用' : c.gate.passed ? '通过' : '拦截'}
                                  </span>
                                  <span className="text-[10px] font-mono text-slate-400">
                                    {Math.round(c.confidence * 100)}%
                                  </span>
                                </div>
                                <div className="font-mono text-[10px] text-slate-600 truncate">
                                  {String(c.record.id || '')}
                                </div>
                                <p className="text-slate-600 leading-snug">{c.reason}</p>
                                {c.gate.blockers.length > 0 && (
                                  <p className="text-red-600">
                                    阻塞：{c.gate.blockers.join('；')}
                                  </p>
                                )}
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedKeys((prev) => ({
                                      ...prev,
                                      [key]: !prev[key],
                                    }))
                                  }
                                  className="inline-flex items-center gap-0.5 text-[10px] text-slate-500 hover:text-slate-900 cursor-pointer pt-0.5"
                                >
                                  {isExpanded ? (
                                    <ChevronDown className="w-3 h-3" />
                                  ) : (
                                    <ChevronRight className="w-3 h-3" />
                                  )}
                                  {isExpanded ? '收起 JSON' : '查看 JSON'}
                                </button>
                                {isExpanded && (
                                  <pre className="mt-1 p-2 bg-slate-50 border border-slate-200 rounded font-mono text-[10px] text-slate-700 overflow-x-auto max-h-40">
                                    {JSON.stringify(c.record, null, 2)}
                                  </pre>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>

                    <div className="px-3 py-2.5 bg-slate-50 border-t border-slate-200 space-y-2">
                      {turn.appliedNote && (
                        <div className="flex items-center justify-between gap-2 w-full text-[11px] text-emerald-700">
                          <span className="inline-flex items-center gap-1">
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            {turn.appliedNote}
                          </span>
                          {!turn.appliedVersion && (
                            <button
                              type="button"
                              onClick={onGoToProposals}
                              className="text-slate-900 underline hover:no-underline shrink-0 cursor-pointer"
                            >
                              去审批
                            </button>
                          )}
                        </div>
                      )}
                      {remainingCount > 0 && (
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            disabled={applyingTurnId === turn.id || selectedCount === 0}
                            onClick={() => void handleApply(turn, 'propose')}
                            className="flex-1 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 disabled:opacity-50 rounded-md cursor-pointer"
                          >
                            {applyingTurnId === turn.id && (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            )}
                            提交提案 ({selectedCount})
                          </button>
                          {isAdmin && (
                            <button
                              type="button"
                              disabled={applyingTurnId === turn.id || selectedCount === 0}
                              onClick={() => void handleApply(turn, 'publish')}
                              className="flex-1 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 text-[11px] font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-md cursor-pointer"
                            >
                              {applyingTurnId === turn.id ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <Check className="w-3 h-3" />
                              )}
                              直接发布
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}

        {sending && (
          <div className="flex items-center gap-2 text-xs text-slate-500 px-1">
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
            <span>正在分析需求并校验本体一致性…</span>
          </div>
        )}
        <div ref={scrollEndRef} />
      </div>

      {/* Composer */}
      <form
        onSubmit={handleSubmit}
        className="p-3 border-t border-slate-200 bg-white space-y-2 shrink-0"
      >
        {error && <p className="text-[11px] text-red-600 leading-snug">{error}</p>}

        {attachedDoc && (
          <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 bg-slate-50 border border-slate-200 rounded-lg text-[11px] text-slate-700">
            <div className="flex items-center gap-1.5 min-w-0">
              <FileText className="w-3.5 h-3.5 text-slate-500 shrink-0" />
              <span className="truncate">{attachedDoc.name}</span>
              <span className="text-slate-400 shrink-0">
                ({Math.max(1, Math.round(attachedDoc.text.length / 1000))}k 字符 · 随对话保留)
              </span>
            </div>
            <button
              type="button"
              title="移除当前文档上下文"
              onClick={() => setAttachedDoc(null)}
              className="text-slate-400 hover:text-slate-700 cursor-pointer shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        <div className="flex items-end gap-1.5">
          <input
            ref={fileInputRef}
            type="file"
            accept={ACCEPTED_EXT}
            onChange={(e) => void handleFileChange(e)}
            className="hidden"
          />
          <button
            type="button"
            title="上传需求文档（.md/.txt/.json/.yaml/.csv/.sql）"
            onClick={() => fileInputRef.current?.click()}
            className="h-9 w-9 inline-flex items-center justify-center text-slate-600 bg-slate-50 hover:bg-slate-100 border border-slate-300 rounded-lg shrink-0 cursor-pointer"
          >
            <Paperclip className="w-4 h-4" />
          </button>
          <textarea
            rows={2}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="描述你想构建或优化的本体，或上传需求文档…"
            className="flex-1 min-h-[38px] max-h-28 px-2.5 py-2 text-xs bg-white border border-slate-300 rounded-lg resize-none focus:outline-none focus:ring-2 focus:ring-slate-900/15"
          />
          <button
            type="submit"
            disabled={sending || (!input.trim() && !attachedDoc)}
            className="h-9 w-9 inline-flex items-center justify-center text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-40 rounded-lg shrink-0 cursor-pointer"
            title="发送（Enter）"
          >
            <Send className="w-3.5 h-3.5" />
          </button>
        </div>
      </form>
    </aside>
  );
}
