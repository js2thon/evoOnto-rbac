import { useEffect, useMemo, useRef, useState } from 'react';
import {
  LayoutGrid,
  List,
  Network,
  Plus,
  RotateCcw,
  Save,
  Send,
  Trash2,
  X,
} from 'lucide-react';
import type {
  EvoConstraint,
  EvoMapping,
  EvoRelation,
  EvoTerm,
  PolicyOntologyMeta,
} from '../../lib/api';
import {
  computeDeterministicGraphLayout,
  getTermTypeStyle,
  relaxNodePositions,
  slugifyId,
  truncateText,
  type NodePos,
  type SaveOntologyChangeInput,
} from './ontologyVisualUtils';

interface TermsVisualViewProps {
  terms: EvoTerm[];
  mappings: EvoMapping[];
  relations: EvoRelation[];
  constraints: EvoConstraint[];
  isAdmin: boolean;
  domainMeta?: PolicyOntologyMeta | null;
  onSyncEntityDomain?: (termId: string, domainId: string) => Promise<void>;
  onSaveChange: (input: SaveOntologyChangeInput) => Promise<void>;
  onJumpToMapping?: (termId: string) => void;
  onJumpToRelation?: (termId: string) => void;
  onManageDomains?: () => void;
}

type ViewMode = 'graph' | 'domain' | 'list';

const GRAPH_W = 860;
const GRAPH_H = 500;

export function TermsVisualView({
  terms,
  mappings,
  relations,
  constraints,
  isAdmin,
  domainMeta,
  onSyncEntityDomain,
  onSaveChange,
  onJumpToMapping,
  onJumpToRelation,
  onManageDomains,
}: TermsVisualViewProps) {
  const [viewMode, setViewMode] = useState<ViewMode>('domain');
  const [typeFilter, setTypeFilter] = useState<'all' | 'entity' | 'metric' | 'attribute'>('all');
  const [scopeFilter, setScopeFilter] = useState<string>('all');

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creatingNew, setCreatingNew] = useState(false);

  // Graph node positions (drag-editable)
  const [nodePositions, setNodePositions] = useState<Record<string, NodePos>>({});
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dragOffset, setDragOffset] = useState<NodePos>({ x: 0, y: 0 });

  // Editor draft
  const [draftId, setDraftId] = useState('');
  const [draftName, setDraftName] = useState('');
  const [draftType, setDraftType] = useState('metric');
  const [draftScope, setDraftScope] = useState('general');
  const [draftDef, setDraftDef] = useState('');
  const [draftAliases, setDraftAliases] = useState('');
  const [draftFormula, setDraftFormula] = useState('');
  const [draftTimeCol, setDraftTimeCol] = useState('');
  const [draftReason, setDraftReason] = useState('');
  const [saving, setSaving] = useState(false);

  const entityBindings = domainMeta?.entityBindings;
  const tableBindings = domainMeta?.tableBindings;

  const metaInferredByTerm = useMemo(() => {
    const map = new Map<string, string>();
    for (const e of domainMeta?.entities || []) {
      if (e.inferredDomain) map.set(e.id, e.inferredDomain);
    }
    return map;
  }, [domainMeta]);

  const mappedTableDomainByTerm = useMemo(() => {
    const stats = new Map<string, { exp: Map<string, number>; inf: Map<string, number> }>();
    for (const m of mappings) {
      const tid = String(m.term_id || '').trim();
      const tbl = String(m.table || '').trim().toLowerCase();
      if (!tid || !tbl) continue;
      const short = tbl.includes('.') ? tbl.split('.').pop() || tbl : tbl;
      const idKey = tbl.replace(/[^a-z0-9_]+/g, '_');
      let boundDom = '';
      if (tableBindings) {
        for (const k of [tbl, idKey, short]) {
          if (k && tableBindings[k]) {
            boundDom = tableBindings[k];
            break;
          }
        }
      }
      const schemaDom = tbl.includes('.') ? tbl.split('.')[0] : '';
      const dom = boundDom || schemaDom;
      if (!dom) continue;
      let bucket = stats.get(tid);
      if (!bucket) {
        bucket = { exp: new Map(), inf: new Map() };
        stats.set(tid, bucket);
      }
      const map = boundDom ? bucket.exp : bucket.inf;
      map.set(dom, (map.get(dom) || 0) + 1);
    }
    const pick = (counts: Map<string, number>) => {
      let best = '';
      let bestCount = -1;
      for (const [d, c] of counts.entries()) {
        if (c > bestCount || (c === bestCount && d.localeCompare(best) < 0)) {
          best = d;
          bestCount = c;
        }
      }
      return best;
    };
    const out = new Map<string, string>();
    for (const [tid, bucket] of stats.entries()) {
      const top = pick(bucket.exp) || pick(bucket.inf);
      if (top) out.set(tid, top);
    }
    return out;
  }, [mappings, tableBindings]);

  const resolveTermDomain = (term: EvoTerm): string => {
    const bound = entityBindings?.[term.id];
    if (bound) return bound;
    const fromTable = mappedTableDomainByTerm.get(term.id);
    if (fromTable) return fromTable;
    const fromMeta = metaInferredByTerm.get(term.id);
    if (fromMeta) return fromMeta;
    return (term.scope || '').trim() || 'default';
  };

  const domainLabelById = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of domainMeta?.domains || []) {
      m.set(d.id.toLowerCase(), d.label || d.id);
    }
    return m;
  }, [domainMeta]);

  const domainLabel = (id: string) => domainLabelById.get(id.toLowerCase()) || id;

  const scopes = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of domainMeta?.domains || []) {
      map.set(d.id.toLowerCase(), d.id);
    }
    for (const t of terms) {
      const s = resolveTermDomain(t);
      if (!map.has(s.toLowerCase())) map.set(s.toLowerCase(), s);
    }
    return Array.from(map.values()).sort((a, b) => a.localeCompare(b));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [terms, domainMeta, mappedTableDomainByTerm]);

  const mappingsByTerm = useMemo(() => {
    const map = new Map<string, EvoMapping[]>();
    for (const m of mappings) {
      if (!m.term_id) continue;
      const list = map.get(m.term_id) || [];
      list.push(m);
      map.set(m.term_id, list);
    }
    return map;
  }, [mappings]);

  const relationsByTerm = useMemo(() => {
    const map = new Map<string, EvoRelation[]>();
    for (const r of relations) {
      if (r.source) {
        map.set(r.source, [...(map.get(r.source) || []), r]);
      }
      if (r.target && r.target !== r.source) {
        map.set(r.target, [...(map.get(r.target) || []), r]);
      }
    }
    return map;
  }, [relations]);

  const constraintsByTerm = useMemo(() => {
    const map = new Map<string, EvoConstraint[]>();
    for (const c of constraints) {
      if (!c.target) continue;
      map.set(c.target, [...(map.get(c.target) || []), c]);
    }
    return map;
  }, [constraints]);

  const visibleTerms = useMemo(() => {
    return terms.filter((t) => {
      if (scopeFilter !== 'all' && resolveTermDomain(t).toLowerCase() !== scopeFilter.toLowerCase()) {
        return false;
      }
      if (typeFilter !== 'all') {
        const low = (t.type || '').toLowerCase();
        if (typeFilter === 'entity' && !low.includes('entity') && !low.includes('class')) return false;
        if (typeFilter === 'metric' && !low.includes('metric') && !low.includes('measure')) return false;
        if (typeFilter === 'attribute' && !low.includes('attr') && !low.includes('dim') && !low.includes('prop')) return false;
      }
      return true;
    });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [terms, scopeFilter, typeFilter, entityBindings]);

  const visibleIds = useMemo(() => new Set(visibleTerms.map((t) => t.id)), [visibleTerms]);

  const visibleEdges = useMemo(() => {
    return relations.filter(
      (r) => r.source && r.target && visibleIds.has(r.source) && visibleIds.has(r.target)
    );
  }, [relations, visibleIds]);

  const resetLayout = () => {
    const types = new Map<string, string>();
    for (const t of visibleTerms) types.set(t.id, t.type || '');
    const initial = computeDeterministicGraphLayout(
      visibleTerms.map((t) => t.id),
      types,
      GRAPH_W,
      GRAPH_H
    );
    const relaxed = relaxNodePositions(
      initial,
      visibleEdges.map((e) => ({ source: e.source!, target: e.target! })),
      GRAPH_W,
      GRAPH_H
    );
    setNodePositions(relaxed);
  };

  useEffect(() => {
    resetLayout();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visibleTerms.map((t) => t.id).join(','), visibleEdges.length]);

  const groupedByScope = useMemo(() => {
    const map = new Map<string, EvoTerm[]>();
    // Seed custom domains so newly defined domains are visible in the matrix even when empty
    if (scopeFilter === 'all') {
      for (const d of domainMeta?.domains || []) {
        if (d.isCustom) map.set(d.id, []);
      }
    }
    for (const t of visibleTerms) {
      const s = resolveTermDomain(t);
      map.set(s, [...(map.get(s) || []), t]);
    }
    return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visibleTerms, domainMeta, scopeFilter, entityBindings]);

  const selectedTerm = useMemo(
    () => terms.find((t) => t.id === selectedId) || null,
    [terms, selectedId]
  );

  const openEditorForTerm = (term: EvoTerm) => {
    setCreatingNew(false);
    setSelectedId(term.id);
    setDraftId(term.id);
    setDraftName(term.name || term.id);
    setDraftType(term.type || 'metric');
    setDraftScope(resolveTermDomain(term));
    setDraftDef(term.definition || '');
    setDraftAliases((term.aliases || []).join(', '));
    setDraftFormula(term.formula || term.derived_formula || '');
    setDraftTimeCol(term.time_column || '');
    setDraftReason('');
  };

  const openCreateTerm = () => {
    setSelectedId(null);
    setCreatingNew(true);
    setDraftId('');
    setDraftName('');
    setDraftType('metric');
    setDraftScope(scopeFilter !== 'all' ? scopeFilter : scopes[0] || 'general');
    setDraftDef('');
    setDraftAliases('');
    setDraftFormula('');
    setDraftTimeCol('');
    setDraftReason('');
  };

  const closeInspector = () => {
    setSelectedId(null);
    setCreatingNew(false);
  };

  const handleSave = async (publishImmediately: boolean) => {
    const id = (draftId.trim() || slugifyId('term', draftName || 'concept')).trim();
    if (!id || !draftName.trim()) return;
    setSaving(true);
    try {
      const nextScope = draftScope.trim() || 'general';
      await onSaveChange({
        family: 'terms',
        operation: 'upsert',
        record: {
          ...(selectedTerm || {}),
          id,
          name: draftName.trim(),
          type: draftType,
          scope: nextScope,
          definition: draftDef.trim(),
          formula: draftType === 'metric' && draftFormula.trim() ? draftFormula.trim() : undefined,
          time_column: draftType === 'metric' && draftTimeCol.trim() ? draftTimeCol.trim() : undefined,
          aliases: draftAliases
            .split(/[,，/]/)
            .map((a) => a.trim())
            .filter(Boolean),
          lifecycle: { state: 'active' },
        },
        reason:
          draftReason.trim() ||
          (creatingNew ? `新增业务术语 ${draftName.trim()}` : `更新业务术语 ${draftName.trim()}`),
        publishImmediately,
      });
      // Keep explicit entityBinding aligned with updated term.scope
      if (isAdmin && onSyncEntityDomain && entityBindings?.[id] && entityBindings[id] !== nextScope) {
        await onSyncEntityDomain(id, '');
      }
      setCreatingNew(false);
      setSelectedId(id);
      setDraftId(id);
      setDraftReason('');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (publishImmediately: boolean) => {
    if (!selectedTerm) return;
    setSaving(true);
    try {
      await onSaveChange({
        family: 'terms',
        operation: 'delete',
        record: { id: selectedTerm.id },
        reason: draftReason.trim() || `删除业务术语 ${selectedTerm.name || selectedTerm.id}`,
        publishImmediately,
      });
      closeInspector();
    } finally {
      setSaving(false);
    }
  };

  const neighborsOfSelected = useMemo(() => {
    if (!selectedId) return new Set<string>();
    const set = new Set<string>([selectedId]);
    for (const r of visibleEdges) {
      if (r.source === selectedId && r.target) set.add(r.target);
      if (r.target === selectedId && r.source) set.add(r.source);
    }
    return set;
  }, [selectedId, visibleEdges]);

  const svgRef = useRef<SVGSVGElement | null>(null);

  const toSvgCoords = (e: React.PointerEvent<Element>): NodePos => {
    const svgEl = svgRef.current;
    if (!svgEl) return { x: 0, y: 0 };
    const rect = svgEl.getBoundingClientRect();
    return {
      x: ((e.clientX - rect.left) / rect.width) * GRAPH_W,
      y: ((e.clientY - rect.top) / rect.height) * GRAPH_H,
    };
  };

  const inspectorOpen = creatingNew || Boolean(selectedTerm);

  return (
    <div className="space-y-4">
      {/* Compact toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-0.5 p-0.5 bg-slate-100 rounded-lg">
            {(
              [
                ['domain', '域矩阵', LayoutGrid],
                ['graph', '概念拓扑', Network],
                ['list', '列表', List],
              ] as [ViewMode, string, typeof LayoutGrid][]
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                onClick={() => setViewMode(id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  viewMode === id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {label}
              </button>
            ))}
          </div>

          <div className="inline-flex items-center gap-0.5 p-0.5 bg-slate-100 rounded-lg">
            {(
              [
                ['all', '全部类型'],
                ['entity', '实体'],
                ['metric', '指标'],
                ['attribute', '属性'],
              ] as ['all' | 'entity' | 'metric' | 'attribute', string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTypeFilter(id)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  typeFilter === id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {scopes.length > 0 && (
            <select
              value={scopeFilter}
              onChange={(e) => setScopeFilter(e.target.value)}
              className="h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-lg text-slate-700"
            >
              <option value="all">全部业务域 ({terms.length})</option>
              {scopes.map((s) => (
                <option key={s} value={s}>
                  域：{domainLabel(s)}
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {viewMode === 'graph' && (
            <button
              type="button"
              onClick={resetLayout}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              重排布局
            </button>
          )}
          <button
            type="button"
            onClick={openCreateTerm}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            新建术语
          </button>
        </div>
      </div>

      {/* Main split workspace: Canvas + Right Inspector/Editor */}
      <div
        className={`grid gap-4 items-start ${
          inspectorOpen ? 'grid-cols-1 xl:grid-cols-[1fr_360px]' : 'grid-cols-1'
        }`}
      >
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden min-h-[380px]">
          {visibleTerms.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              <p className="text-sm font-medium text-slate-900">当前筛选或权限下没有可见业务术语</p>
              <p className="text-xs text-slate-500">
                可调整类型/业务域筛选，或点击「新建术语」添加本体概念。
              </p>
              <button
                type="button"
                onClick={openCreateTerm}
                className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer"
              >
                新建第一个术语
              </button>
            </div>
          ) : viewMode === 'domain' ? (
            <div className="p-5 space-y-6">
              {groupedByScope.map(([scope, items]) => (
                <div key={scope} className="space-y-3">
                  <div className="flex items-baseline justify-between border-b border-slate-200 pb-2">
                    <h3 className="text-xs font-semibold text-slate-900">
                      业务域：{domainLabel(scope)}
                      {domainLabel(scope) !== scope && (
                        <span className="ml-1.5 font-mono font-normal text-slate-400">
                          {scope}
                        </span>
                      )}
                    </h3>
                    <span className="text-xs font-mono tabular-nums text-slate-500">
                      {items.length} 个术语
                    </span>
                  </div>
                  {items.length === 0 ? (
                    <div className="px-4 py-3 text-xs text-slate-400 border border-dashed border-slate-200 rounded-lg">
                      该业务域下暂无术语，可在新建或编辑术语时归入此域。
                    </div>
                  ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                    {items.map((t) => {
                      const st = getTermTypeStyle(t.type);
                      const isSel = selectedId === t.id;
                      const mCount = mappingsByTerm.get(t.id)?.length ?? 0;
                      const rCount = relationsByTerm.get(t.id)?.length ?? 0;
                      const cCount = constraintsByTerm.get(t.id)?.length ?? 0;
                      return (
                        <button
                          key={t.id}
                          type="button"
                          onClick={() => openEditorForTerm(t)}
                          className={`text-left p-4 rounded-lg border transition-colors cursor-pointer space-y-2 ${
                            isSel
                              ? 'border-slate-900 bg-slate-50'
                              : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/60'
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="text-sm font-semibold text-slate-900 leading-snug">
                              {t.name || t.id}
                            </span>
                            <span
                              className="text-[11px] font-medium shrink-0"
                              style={{ color: st.text }}
                            >
                              {st.label}
                            </span>
                          </div>
                          <p className="font-mono text-[11px] text-slate-400 truncate">
                            {t.id}
                          </p>
                          <p className="text-xs text-slate-600 line-clamp-2 min-h-[2.5rem]">
                            {t.definition || '点击编辑补充业务定义与统计口径。'}
                          </p>
                          <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[11px] text-slate-500 font-mono tabular-nums">
                            <span>映射 {mCount} · 关系 {rCount}</span>
                            {cCount > 0 && (
                              <span className="text-amber-700">约束 {cCount}</span>
                            )}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                  )}
                </div>
              ))}
            </div>
          ) : viewMode === 'graph' ? (
            <div className="space-y-0">
              <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span>点击节点查看/编辑 · 拖拽节点可微调位置</span>
                <div className="flex items-center gap-4">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-sm bg-slate-900 inline-block" />
                    实体
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-600 inline-block" />
                    指标
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rotate-45 bg-amber-600 inline-block" />
                    属性
                  </span>
                </div>
              </div>
              <svg
                ref={svgRef}
                viewBox={`0 0 ${GRAPH_W} ${GRAPH_H}`}
                className="w-full h-[500px] bg-slate-50/40 select-none touch-none"
                onPointerMove={(e) => {
                  if (!draggingId) return;
                  const pt = toSvgCoords(e);
                  setNodePositions((prev) => ({
                    ...prev,
                    [draggingId]: {
                      x: Math.max(70, Math.min(GRAPH_W - 70, pt.x - dragOffset.x)),
                      y: Math.max(36, Math.min(GRAPH_H - 36, pt.y - dragOffset.y)),
                    },
                  }));
                }}
                onPointerUp={() => setDraggingId(null)}
                onPointerLeave={() => setDraggingId(null)}
              >
                <defs>
                  <marker
                    id="termArrow"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
                  </marker>
                  <marker
                    id="termArrowActive"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#0f172a" />
                  </marker>
                </defs>

                {/* Relation lines */}
                {visibleEdges.map((edge) => {
                  const s = nodePositions[edge.source!];
                  const t = nodePositions[edge.target!];
                  if (!s || !t) return null;
                  const active =
                    !selectedId || edge.source === selectedId || edge.target === selectedId;
                  const mx = (s.x + t.x) / 2;
                  const my = (s.y + t.y) / 2;
                  return (
                    <g key={edge.id} opacity={active ? 1 : 0.18}>
                      <line
                        x1={s.x}
                        y1={s.y}
                        x2={t.x}
                        y2={t.y}
                        stroke={selectedId && active ? '#0f172a' : '#cbd5e1'}
                        strokeWidth={selectedId && active ? 1.8 : 1.2}
                        markerEnd={
                          selectedId && active ? 'url(#termArrowActive)' : 'url(#termArrow)'
                        }
                      />
                      <text
                        x={mx}
                        y={my - 5}
                        textAnchor="middle"
                        className="fill-slate-500 text-[10px] font-mono"
                      >
                        {truncateText(edge.relation_type || '', 16)}
                      </text>
                    </g>
                  );
                })}

                {/* Term nodes */}
                {visibleTerms.map((term) => {
                  const p = nodePositions[term.id];
                  if (!p) return null;
                  const st = getTermTypeStyle(term.type);
                  const isSel = selectedId === term.id;
                  const dimmed = Boolean(selectedId && !neighborsOfSelected.has(term.id));
                  const mCount = mappingsByTerm.get(term.id)?.length ?? 0;
                  const label = truncateText(term.name || term.id, 14);
                  const nodeW = Math.max(108, Math.min(168, label.length * 11 + 36));
                  const nodeH = 44;

                  return (
                    <g
                      key={term.id}
                      transform={`translate(${p.x}, ${p.y})`}
                      opacity={dimmed ? 0.25 : 1}
                      className="cursor-grab active:cursor-grabbing"
                      onPointerDown={(e) => {
                        e.stopPropagation();
                        const pt = toSvgCoords(e);
                        setDraggingId(term.id);
                        setDragOffset({ x: pt.x - p.x, y: pt.y - p.y });
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        openEditorForTerm(term);
                      }}
                    >
                      <rect
                        x={-nodeW / 2}
                        y={-nodeH / 2}
                        width={nodeW}
                        height={nodeH}
                        rx={st.label === '指标' ? 22 : st.label === '实体' ? 6 : 10}
                        fill={isSel ? '#0f172a' : st.fill}
                        stroke={isSel ? '#0f172a' : st.stroke}
                        strokeWidth={isSel ? 2 : 1.25}
                      />
                      <text
                        x={0}
                        y={-2}
                        textAnchor="middle"
                        fill={isSel ? '#ffffff' : '#0f172a'}
                        className="text-[12px] font-medium pointer-events-none"
                      >
                        {label}
                      </text>
                      <text
                        x={0}
                        y={13}
                        textAnchor="middle"
                        fill={isSel ? '#cbd5e1' : '#64748b'}
                        className="text-[10px] font-mono pointer-events-none"
                      >
                        {st.label} · 映射{mCount}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {visibleTerms.map((term) => {
                const st = getTermTypeStyle(term.type);
                const linkedMappings = mappingsByTerm.get(term.id) || [];
                const isSel = selectedId === term.id;
                return (
                  <button
                    key={term.id}
                    type="button"
                    onClick={() => openEditorForTerm(term)}
                    className={`w-full text-left p-5 space-y-1.5 transition-colors cursor-pointer ${
                      isSel ? 'bg-slate-50' : 'hover:bg-slate-50/70'
                    }`}
                  >
                    <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1">
                      <div className="flex items-baseline gap-2.5 flex-wrap">
                        <h3 className="text-sm font-semibold text-slate-900">
                          {term.name || term.id}
                        </h3>
                        <span className="font-mono text-xs text-slate-400">{term.id}</span>
                      </div>
                      <p className="text-xs text-slate-500">
                        <span style={{ color: st.text }}>{st.label}</span>
                        <span className="mx-1.5">·</span>
                        {domainLabel(resolveTermDomain(term))}
                        <span className="mx-1.5">·</span>
                        映射 {linkedMappings.length}
                      </p>
                    </div>
                    <p className="text-xs text-slate-600">{term.definition || '暂无定义说明。'}</p>
                    {term.aliases && term.aliases.length > 0 && (
                      <p className="text-[11px] text-slate-500">
                        别名：{term.aliases.join(' / ')}
                      </p>
                    )}
                    {term.type === 'entity' &&
                      (term.object_kind ||
                        (term.source_tables && term.source_tables.length > 0) ||
                        (term.identity?.business_keys && term.identity.business_keys.length > 0) ||
                        (term.business_lifecycle?.states && term.business_lifecycle.states.length > 0)) && (
                        <p className="text-[11px] text-slate-500 flex flex-wrap gap-x-2.5 gap-y-0.5">
                          {term.object_kind && (
                            <span>
                              角色：
                              {term.object_kind === 'event_fact'
                                ? '事实表'
                                : term.object_kind === 'dimension'
                                  ? '维度表'
                                  : term.object_kind === 'bridge'
                                    ? '关联表'
                                    : term.object_kind === 'summary'
                                      ? '汇总表'
                                      : '业务实体'}
                            </span>
                          )}
                          {term.boundary?.role === 'sub_entity' && (
                            <span>边界：子实体</span>
                          )}
                          {term.identity?.business_keys && term.identity.business_keys.length > 0 && (
                            <span>业务键：{term.identity.business_keys.join(', ')}</span>
                          )}
                          {term.business_lifecycle?.states && term.business_lifecycle.states.length > 0 && (
                            <span>生命周期：{term.business_lifecycle.states.slice(0, 6).join(' → ')}</span>
                          )}
                          {term.source_tables && term.source_tables.length > 1 && (
                            <span>聚类表：{term.source_tables.length} 张</span>
                          )}
                        </p>
                      )}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Inspector & Editor Panel */}
        {inspectorOpen && (
          <aside className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-100">
              <h3 className="text-sm font-semibold text-slate-900">
                {creatingNew ? '新建业务术语' : '术语详情与编辑'}
              </h3>
              <button
                type="button"
                onClick={closeInspector}
                className="p-1 text-slate-400 hover:text-slate-700 rounded cursor-pointer"
                aria-label="关闭编辑面板"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">术语 ID</span>
                <input
                  value={draftId}
                  disabled={!creatingNew}
                  onChange={(e) => setDraftId(e.target.value)}
                  placeholder="留空将自动生成，例如 term_gmv"
                  className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg disabled:bg-slate-50 disabled:text-slate-500"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">业务名称 *</span>
                <input
                  value={draftName}
                  onChange={(e) => setDraftName(e.target.value)}
                  placeholder="例如：成交总额（GMV）"
                  className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                />
              </label>

              <div className="grid grid-cols-2 gap-2.5">
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">类型</span>
                  <select
                    value={draftType}
                    onChange={(e) => setDraftType(e.target.value)}
                    className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                  >
                    <option value="entity">实体 (entity)</option>
                    <option value="metric">指标 (metric)</option>
                    <option value="attribute">属性 (attribute)</option>
                  </select>
                </label>

                <label className="block space-y-1">
                  <span className="flex items-center justify-between text-slate-600 font-medium">
                    <span>业务域</span>
                    {onManageDomains && (
                      <button
                        type="button"
                        onClick={onManageDomains}
                        className="text-[11px] font-normal text-blue-700 hover:text-blue-800 cursor-pointer"
                      >
                        管理业务域
                      </button>
                    )}
                  </span>
                  <select
                    value={draftScope}
                    onChange={(e) => setDraftScope(e.target.value)}
                    className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                  >
                    {!scopes.some((s) => s.toLowerCase() === draftScope.toLowerCase()) && draftScope && (
                      <option value={draftScope}>{draftScope}</option>
                    )}
                    {scopes.length === 0 && !draftScope && (
                      <option value="general">general</option>
                    )}
                    {scopes.map((s) => (
                      <option key={s} value={s}>
                        {domainLabel(s)}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">口径定义</span>
                <textarea
                  rows={3}
                  value={draftDef}
                  onChange={(e) => setDraftDef(e.target.value)}
                  placeholder="描述该术语的业务含义、计算口径与适用边界…"
                  className="w-full p-2.5 bg-white border border-slate-300 rounded-lg"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">检索别名（逗号分隔）</span>
                <input
                  value={draftAliases}
                  onChange={(e) => setDraftAliases(e.target.value)}
                  placeholder="销售额, 营收, gmv"
                  className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                />
              </label>

              {draftType === 'metric' && (
                <>
                  <label className="block space-y-1">
                    <span className="text-slate-600 font-medium">衍生指标公式（可选）</span>
                    <input
                      value={draftFormula}
                      onChange={(e) => setDraftFormula(e.target.value)}
                      placeholder="SUM(a) / NULLIF(COUNT(DISTINCT b), 0)"
                      className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 font-medium">时间维度列（可选）</span>
                    <input
                      value={draftTimeCol}
                      onChange={(e) => setDraftTimeCol(e.target.value)}
                      placeholder="order_date"
                      className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                    />
                  </label>
                </>
              )}

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">变更说明（可选）</span>
                <input
                  value={draftReason}
                  onChange={(e) => setDraftReason(e.target.value)}
                  placeholder="记录此次修改依据"
                  className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                />
              </label>
            </div>

            {/* Linked context for existing term */}
            {!creatingNew && selectedTerm && (
              <div className="pt-3 border-t border-slate-100 space-y-2.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-slate-500">
                    关联映射：{mappingsByTerm.get(selectedTerm.id)?.length ?? 0}
                  </span>
                  {onJumpToMapping && (
                    <button
                      type="button"
                      onClick={() => onJumpToMapping(selectedTerm.id)}
                      className="text-slate-700 hover:text-slate-900 underline underline-offset-4 cursor-pointer"
                    >
                      查看映射连线
                    </button>
                  )}
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-500">
                    关联关系：{relationsByTerm.get(selectedTerm.id)?.length ?? 0}
                  </span>
                  {onJumpToRelation && (
                    <button
                      type="button"
                      onClick={() => onJumpToRelation(selectedTerm.id)}
                      className="text-slate-700 hover:text-slate-900 underline underline-offset-4 cursor-pointer"
                    >
                      定位到关系图
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Save actions */}
            <div className="pt-3 border-t border-slate-100 flex flex-col gap-2">
              {isAdmin ? (
                <button
                  type="button"
                  disabled={saving || !draftName.trim()}
                  onClick={() => void handleSave(true)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 cursor-pointer"
                >
                  <Save className="w-3.5 h-3.5" />
                  {saving ? '处理中…' : '保存并发布新版本'}
                </button>
              ) : null}
              <button
                type="button"
                disabled={saving || !draftName.trim()}
                onClick={() => void handleSave(false)}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" />
                {isAdmin ? '仅提交至提案队列' : '提交修改提案（待审批）'}
              </button>
              {!creatingNew && selectedTerm && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleDelete(isAdmin)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs text-red-600 hover:bg-red-50 rounded-lg disabled:opacity-50 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {isAdmin ? '删除该术语并发布版本' : '提交删除提案'}
                </button>
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
