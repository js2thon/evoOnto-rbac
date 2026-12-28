import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  GitCommitHorizontal,
  Plus,
  Save,
  Send,
  Table2,
  Trash2,
  X,
} from 'lucide-react';
import type { EvoMapping, EvoTerm } from '../../lib/api';
import {
  getTermTypeStyle,
  slugifyId,
  type SaveOntologyChangeInput,
} from './ontologyVisualUtils';

interface MappingsVisualViewProps {
  terms: EvoTerm[];
  mappings: EvoMapping[];
  isAdmin: boolean;
  focusTermId?: string | null;
  onClearFocus?: () => void;
  onSaveChange: (input: SaveOntologyChangeInput) => Promise<void>;
}

interface CurveGeom {
  id: string;
  termId: string;
  tableName: string;
  d: string;
  mx: number;
  my: number;
  masked: boolean;
  agg: string;
}

export function MappingsVisualView({
  terms,
  mappings,
  isAdmin,
  focusTermId,
  onClearFocus,
  onSaveChange,
}: MappingsVisualViewProps) {
  const [viewMode, setViewMode] = useState<'lineage' | 'table'>('lineage');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [selectedMappingId, setSelectedMappingId] = useState<string | null>(null);
  const [hoveredMappingId, setHoveredMappingId] = useState<string | null>(null);
  const [activeTermId, setActiveTermId] = useState<string | null>(focusTermId || null);
  const [activeTable, setActiveTable] = useState<string | null>(null);
  const [creatingNew, setCreatingNew] = useState(false);

  // Editor draft
  const [draftId, setDraftId] = useState('');
  const [draftTermId, setDraftTermId] = useState('');
  const [draftSource, setDraftSource] = useState('postgresql');
  const [draftTable, setDraftTable] = useState('');
  const [draftColumn, setDraftColumn] = useState('');
  const [draftAgg, setDraftAgg] = useState('');
  const [draftGrain, setDraftGrain] = useState('');
  const [draftTimeCol, setDraftTimeCol] = useState('');
  const [draftDerivedFormula, setDraftDerivedFormula] = useState('');
  const [draftConfidence, setDraftConfidence] = useState('high');
  const [draftReason, setDraftReason] = useState('');
  const [saving, setSaving] = useState(false);

  // Refs for SVG curve anchoring
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const termRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const mappingRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [curves, setCurves] = useState<CurveGeom[]>([]);
  const [canvasSize, setCanvasSize] = useState({ width: 0, height: 0 });

  useEffect(() => {
    if (focusTermId) {
      setActiveTermId(focusTermId);
      setActiveTable(null);
      setSelectedMappingId(null);
    }
  }, [focusTermId]);

  const termMap = useMemo(() => {
    const map = new Map<string, EvoTerm>();
    for (const t of terms) map.set(t.id, t);
    return map;
  }, [terms]);

  const sources = useMemo(() => {
    const set = new Set<string>();
    for (const m of mappings) set.add(m.database_source || 'dataphin');
    return Array.from(set).sort();
  }, [mappings]);

  const visibleMappings = useMemo(() => {
    return mappings.filter((m) => {
      if (sourceFilter !== 'all' && (m.database_source || 'dataphin') !== sourceFilter) {
        return false;
      }
      return true;
    });
  }, [mappings, sourceFilter]);

  // Left column terms (only terms participating in visible mappings, sorted by mapping count desc)
  const mappedTerms = useMemo(() => {
    const countMap = new Map<string, number>();
    for (const m of visibleMappings) {
      const tid = m.term_id || '__unlinked__';
      countMap.set(tid, (countMap.get(tid) || 0) + 1);
    }
    return Array.from(countMap.entries())
      .map(([tid, count]) => ({
        id: tid,
        term: tid === '__unlinked__' ? undefined : termMap.get(tid),
        count,
      }))
      .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
  }, [visibleMappings, termMap]);

  // Right column ER tables grouped by table name
  const groupedTables = useMemo(() => {
    const map = new Map<string, { source: string; items: EvoMapping[] }>();
    for (const m of visibleMappings) {
      const tbl = m.table || 'unknown_table';
      const entry = map.get(tbl) || { source: m.database_source || 'dataphin', items: [] };
      entry.items.push(m);
      map.set(tbl, entry);
    }
    return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [visibleMappings]);

  const measureCurves = useCallback(() => {
    const root = canvasRef.current;
    if (!root || viewMode !== 'lineage') return;
    const rootRect = root.getBoundingClientRect();
    const nextCurves: CurveGeom[] = [];

    for (const m of visibleMappings) {
      const termKey = m.term_id || '__unlinked__';
      const tEl = termRefs.current.get(termKey);
      const mEl = mappingRefs.current.get(m.id);
      if (!tEl || !mEl) continue;

      const tRect = tEl.getBoundingClientRect();
      const mRect = mEl.getBoundingClientRect();

      const x1 = tRect.right - rootRect.left;
      const y1 = tRect.top - rootRect.top + tRect.height / 2;
      const x2 = mRect.left - rootRect.left;
      const y2 = mRect.top - rootRect.top + mRect.height / 2;
      const dx = Math.max(48, (x2 - x1) * 0.5);

      const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      nextCurves.push({
        id: m.id,
        termId: termKey,
        tableName: m.table || 'unknown_table',
        d,
        mx: (x1 + x2) / 2,
        my: (y1 + y2) / 2,
        masked: Boolean(m.masked_for_user),
        agg: m.aggregation_semantics || '',
      });
    }

    setCanvasSize({ width: rootRect.width, height: rootRect.height });
    setCurves(nextCurves);
  }, [visibleMappings, viewMode]);

  useLayoutEffect(() => {
    if (viewMode !== 'lineage') return;
    const raf = requestAnimationFrame(measureCurves);
    const root = canvasRef.current;
    let ro: ResizeObserver | undefined;
    if (root && typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(() => requestAnimationFrame(measureCurves));
      ro.observe(root);
    }
    window.addEventListener('resize', measureCurves);
    return () => {
      cancelAnimationFrame(raf);
      ro?.disconnect();
      window.removeEventListener('resize', measureCurves);
    };
  }, [measureCurves, viewMode, selectedMappingId, creatingNew]);

  const selectedMapping = useMemo(
    () => mappings.find((m) => m.id === selectedMappingId) || null,
    [mappings, selectedMappingId]
  );

  const openEditorForMapping = (m: EvoMapping) => {
    setCreatingNew(false);
    setSelectedMappingId(m.id);
    setDraftId(m.id);
    setDraftTermId(m.term_id || '');
    setDraftSource(m.database_source || 'postgresql');
    setDraftTable(m.table || '');
    setDraftColumn(m.column || '');
    setDraftAgg(m.aggregation_semantics || '');
    setDraftGrain(m.grain || '');
    setDraftTimeCol(m.time_column || '');
    setDraftDerivedFormula(m.derived_formula || '');
    setDraftConfidence(m.validation?.confidence || 'medium');
    setDraftReason('');
  };

  const openCreateMapping = (presetTermId?: string, presetTable?: string) => {
    setSelectedMappingId(null);
    setCreatingNew(true);
    setDraftId('');
    setDraftTermId(presetTermId || activeTermId || terms[0]?.id || '');
    setDraftSource(sources[0] || 'postgresql');
    setDraftTable(presetTable || activeTable || groupedTables[0]?.[0] || '');
    setDraftColumn('');
    setDraftAgg('');
    setDraftGrain('');
    setDraftTimeCol('');
    setDraftDerivedFormula('');
    setDraftConfidence('high');
    setDraftReason('');
  };

  const closeInspector = () => {
    setSelectedMappingId(null);
    setCreatingNew(false);
  };

  const handleSave = async (publishImmediately: boolean) => {
    if (!draftTable.trim() || !draftColumn.trim()) return;
    const id = (draftId.trim() || slugifyId('map', `${draftTable}_${draftColumn}`)).trim();
    setSaving(true);
    try {
      await onSaveChange({
        family: 'mappings',
        operation: 'upsert',
        record: {
          ...(selectedMapping || {}),
          id,
          term_id: draftTermId.trim(),
          database_source: draftSource.trim() || 'postgresql',
          table: draftTable.trim(),
          column: draftColumn.trim(),
          aggregation_semantics: draftAgg.trim() || undefined,
          grain: draftGrain.trim() || undefined,
          time_column: draftTimeCol.trim() || undefined,
          derived_formula: draftDerivedFormula.trim() || undefined,
          validation: {
            confidence: draftConfidence,
            evidence: selectedMapping?.validation?.evidence || [],
          },
          lifecycle: { state: 'active' },
        },
        reason:
          draftReason.trim() ||
          `${creatingNew ? '新增' : '更新'}映射 ${draftTable.trim()}.${draftColumn.trim()}`,
        publishImmediately,
      });
      setCreatingNew(false);
      setSelectedMappingId(id);
      setDraftId(id);
      setDraftReason('');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (publishImmediately: boolean) => {
    if (!selectedMapping) return;
    setSaving(true);
    try {
      await onSaveChange({
        family: 'mappings',
        operation: 'delete',
        record: { id: selectedMapping.id },
        reason:
          draftReason.trim() ||
          `删除映射 ${selectedMapping.table}.${selectedMapping.column}`,
        publishImmediately,
      });
      closeInspector();
    } finally {
      setSaving(false);
    }
  };

  const isCurveActive = (c: CurveGeom) => {
    if (hoveredMappingId) return c.id === hoveredMappingId;
    if (selectedMappingId) return c.id === selectedMappingId;
    if (activeTermId) return c.termId === activeTermId;
    if (activeTable) return c.tableName === activeTable;
    return true;
  };

  const hasHighlight = Boolean(hoveredMappingId || selectedMappingId || activeTermId || activeTable);
  const inspectorOpen = creatingNew || Boolean(selectedMapping);

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-0.5 p-0.5 bg-slate-100 rounded-lg">
            <button
              type="button"
              onClick={() => setViewMode('lineage')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'lineage'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <GitCommitHorizontal className="w-3.5 h-3.5" />
              映射连线图
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'table'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Table2 className="w-3.5 h-3.5" />
              明细表
            </button>
          </div>

          {sources.length > 1 && (
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-lg text-slate-700"
            >
              <option value="all">全部数据源</option>
              {sources.map((s) => (
                <option key={s} value={s}>
                  数据源：{s}
                </option>
              ))}
            </select>
          )}

          {(activeTermId || activeTable) && (
            <button
              type="button"
              onClick={() => {
                setActiveTermId(null);
                setActiveTable(null);
                onClearFocus?.();
              }}
              className="text-xs text-slate-600 hover:text-slate-900 underline underline-offset-4 cursor-pointer px-1"
            >
              清除高亮筛选
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={() => openCreateMapping()}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer whitespace-nowrap shrink-0"
        >
          <Plus className="w-3.5 h-3.5" />
          新建映射
        </button>
      </div>

      {/* Main split */}
      <div
        className={`grid gap-4 items-start ${
          inspectorOpen ? 'grid-cols-1 xl:grid-cols-[1fr_360px]' : 'grid-cols-1'
        }`}
      >
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden min-h-[380px]">
          {visibleMappings.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              <p className="text-sm font-medium text-slate-900">当前没有可见的物理映射</p>
              <p className="text-xs text-slate-500">
                可以通过 PostgreSQL 探查自动生成，或点击「新建映射」手动绑定术语与物理字段。
              </p>
              <button
                type="button"
                onClick={() => openCreateMapping()}
                className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer"
              >
                新建第一条映射
              </button>
            </div>
          ) : viewMode === 'lineage' ? (
            <div className="overflow-x-auto">
              <div className="px-5 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span>点击左侧术语、中间连线或右侧字段可高亮路径并编辑映射</span>
                <div className="flex items-center gap-4">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-4 h-0.5 bg-slate-400 inline-block" />
                    常规映射
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-4 border-t-2 border-dashed border-amber-500 inline-block" />
                    已按策略脱敏
                  </span>
                </div>
              </div>

              <div
                ref={canvasRef}
                className="relative min-w-[680px] grid grid-cols-[minmax(190px,240px)_1fr_minmax(260px,340px)] gap-x-4 p-5 items-start"
              >
                {/* SVG curve overlay */}
                {canvasSize.width > 0 && (
                  <svg
                    width={canvasSize.width}
                    height={canvasSize.height}
                    className="absolute inset-0 pointer-events-none"
                    style={{ zIndex: 1 }}
                  >
                    {curves.map((c) => {
                      const active = isCurveActive(c);
                      const isSel = c.id === selectedMappingId || c.id === hoveredMappingId;
                      return (
                        <g key={c.id}>
                          <path
                            d={c.d}
                            fill="none"
                            stroke="transparent"
                            strokeWidth={14}
                            className="pointer-events-auto cursor-pointer"
                            onMouseEnter={() => setHoveredMappingId(c.id)}
                            onMouseLeave={() => setHoveredMappingId(null)}
                            onClick={() => {
                              const target = mappings.find((m) => m.id === c.id);
                              if (target) openEditorForMapping(target);
                            }}
                          />
                          <path
                            d={c.d}
                            fill="none"
                            stroke={
                              isSel
                                ? '#0f172a'
                                : c.masked
                                  ? '#d97706'
                                  : active && hasHighlight
                                    ? '#0f172a'
                                    : '#cbd5e1'
                            }
                            strokeWidth={isSel ? 2.4 : active && hasHighlight ? 1.8 : 1.25}
                            strokeDasharray={c.masked ? '5 4' : undefined}
                            opacity={active ? 1 : 0.14}
                            className="transition-opacity duration-150"
                          />
                          {isSel && c.agg && (
                            <g transform={`translate(${c.mx}, ${c.my - 10})`}>
                              <rect
                                x={-26}
                                y={-9}
                                width={52}
                                height={16}
                                rx={4}
                                fill="#0f172a"
                              />
                              <text
                                x={0}
                                y={2.5}
                                textAnchor="middle"
                                fill="#ffffff"
                                className="text-[10px] font-mono"
                              >
                                {c.agg.slice(0, 8)}
                              </text>
                            </g>
                          )}
                        </g>
                      );
                    })}
                  </svg>
                )}

                {/* Left: Business Terms */}
                <div className="space-y-2 relative" style={{ zIndex: 2 }}>
                  <p className="text-[11px] font-semibold text-slate-500 pb-1">
                    业务术语 ({mappedTerms.length})
                  </p>
                  {mappedTerms.map(({ id, term, count }) => {
                    const st = getTermTypeStyle(term?.type);
                    const isActive = activeTermId === id;
                    return (
                      <button
                        key={id}
                        ref={(el) => {
                          if (el) termRefs.current.set(id, el);
                          else termRefs.current.delete(id);
                        }}
                        type="button"
                        onClick={() => {
                          setActiveTable(null);
                          setSelectedMappingId(null);
                          setActiveTermId(isActive ? null : id);
                        }}
                        className={`w-full text-left px-3 py-2.5 rounded-lg border transition-colors cursor-pointer ${
                          isActive
                            ? 'bg-slate-900 border-slate-900 text-white'
                            : 'bg-white border-slate-200 hover:border-slate-400 text-slate-900'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium truncate">
                            {term?.name || (id === '__unlinked__' ? '未关联术语' : id)}
                          </span>
                          <span
                            className={`text-[11px] font-mono tabular-nums shrink-0 ${
                              isActive ? 'text-slate-300' : 'text-slate-400'
                            }`}
                          >
                            {count}
                          </span>
                        </div>
                        <p
                          className={`text-[10px] font-mono truncate mt-0.5 ${
                            isActive ? 'text-slate-300' : 'text-slate-400'
                          }`}
                        >
                          {isActive ? id : `${st.label} · ${id}`}
                        </p>
                      </button>
                    );
                  })}
                </div>

                {/* Middle spacer for SVG curves */}
                <div aria-hidden="true" className="min-h-[120px]" />

                {/* Right: Physical ER Table Cards */}
                <div className="space-y-3 relative" style={{ zIndex: 2 }}>
                  <p className="text-[11px] font-semibold text-slate-500 pb-1">
                    物理数据表 ({groupedTables.length})
                  </p>
                  {groupedTables.map(([tableName, { source, items }]) => {
                    const isTableActive = activeTable === tableName;
                    return (
                      <div
                        key={tableName}
                        className={`rounded-lg border overflow-hidden bg-white ${
                          isTableActive ? 'border-slate-900' : 'border-slate-200'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setActiveTermId(null);
                            setSelectedMappingId(null);
                            setActiveTable(isTableActive ? null : tableName);
                          }}
                          className={`w-full px-3 py-2 flex items-center justify-between gap-2 text-left border-b cursor-pointer ${
                            isTableActive
                              ? 'bg-slate-900 text-white border-slate-900'
                              : 'bg-slate-50 text-slate-900 border-slate-200 hover:bg-slate-100'
                          }`}
                        >
                          <span className="font-mono text-[11px] font-semibold truncate">
                            {tableName}
                          </span>
                          <span
                            className={`text-[10px] shrink-0 ${
                              isTableActive ? 'text-slate-300' : 'text-slate-500'
                            }`}
                          >
                            {source}
                          </span>
                        </button>
                        <div className="divide-y divide-slate-100">
                          {items.map((m) => {
                            const isSel = selectedMappingId === m.id;
                            const isHov = hoveredMappingId === m.id;
                            return (
                              <button
                                key={m.id}
                                ref={(el) => {
                                  if (el) mappingRefs.current.set(m.id, el);
                                  else mappingRefs.current.delete(m.id);
                                }}
                                type="button"
                                onMouseEnter={() => setHoveredMappingId(m.id)}
                                onMouseLeave={() => setHoveredMappingId(null)}
                                onClick={() => openEditorForMapping(m)}
                                className={`w-full px-3 py-2 flex items-center justify-between gap-2 text-left text-xs transition-colors cursor-pointer ${
                                  isSel
                                    ? 'bg-slate-900 text-white'
                                    : isHov
                                      ? 'bg-slate-100 text-slate-900'
                                      : 'hover:bg-slate-50 text-slate-800'
                                }`}
                              >
                                <span className="font-mono text-[11px] truncate">
                                  {m.column}
                                </span>
                                <span
                                  className={`text-[10px] font-mono shrink-0 ${
                                    isSel
                                      ? 'text-slate-300'
                                      : m.masked_for_user
                                        ? 'text-amber-700'
                                        : 'text-slate-400'
                                  }`}
                                >
                                  {m.masked_for_user
                                    ? '脱敏'
                                    : m.aggregation_semantics || m.validation?.confidence || '—'}
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[700px]">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <th className="py-3 px-4">关联术语</th>
                    <th className="py-3 px-4">数据源 / 表.字段</th>
                    <th className="py-3 px-4">聚合语义</th>
                    <th className="py-3 px-4">粒度</th>
                    <th className="py-3 px-4">状态</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {visibleMappings.map((m) => {
                    const term = m.term_id ? termMap.get(m.term_id) : undefined;
                    const isSel = selectedMappingId === m.id;
                    return (
                      <tr
                        key={m.id}
                        onClick={() => openEditorForMapping(m)}
                        className={`cursor-pointer ${
                          isSel ? 'bg-slate-100' : 'hover:bg-slate-50/70'
                        }`}
                      >
                        <td className="py-3 px-4">
                          <p className="font-medium text-slate-900">{term?.name || m.term_id || '—'}</p>
                          <p className="font-mono text-[11px] text-slate-400">{m.id}</p>
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-800">
                          {m.table}.{m.column}
                          <p className="text-[11px] text-slate-400">{m.database_source || 'dataphin'}</p>
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-700">
                          {m.aggregation_semantics || '—'}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-600">{m.grain || '—'}</td>
                        <td className="py-3 px-4">
                          {m.masked_for_user ? (
                            <span className="text-amber-700 font-medium">已脱敏</span>
                          ) : (
                            <span className="text-slate-500">
                              置信度 {m.validation?.confidence || '—'}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Inspector & Editor */}
        {inspectorOpen && (
          <aside className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-100">
              <h3 className="text-sm font-semibold text-slate-900">
                {creatingNew ? '新建物理映射' : '映射详情与编辑'}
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
                <span className="text-slate-600 font-medium">映射 ID</span>
                <input
                  value={draftId}
                  disabled={!creatingNew}
                  onChange={(e) => setDraftId(e.target.value)}
                  placeholder="留空自动生成"
                  className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg disabled:bg-slate-50 disabled:text-slate-500"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">绑定业务术语</span>
                <select
                  value={draftTermId}
                  onChange={(e) => setDraftTermId(e.target.value)}
                  className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                >
                  <option value="">（暂不绑定术语）</option>
                  {terms.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name || t.id} ({t.id})
                    </option>
                  ))}
                </select>
              </label>

              <div className="grid grid-cols-2 gap-2.5">
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">数据源</span>
                  <input
                    value={draftSource}
                    onChange={(e) => setDraftSource(e.target.value)}
                    placeholder="postgresql"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">置信度</span>
                  <select
                    value={draftConfidence}
                    onChange={(e) => setDraftConfidence(e.target.value)}
                    className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                  >
                    <option value="high">高 (high)</option>
                    <option value="medium">中 (medium)</option>
                    <option value="low">低 (low)</option>
                  </select>
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">物理表名 *</span>
                <input
                  value={draftTable}
                  onChange={(e) => setDraftTable(e.target.value)}
                  placeholder="public.orders"
                  className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">物理字段名 *</span>
                <input
                  value={draftColumn}
                  onChange={(e) => setDraftColumn(e.target.value)}
                  placeholder="order_amount"
                  className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>

              <div className="grid grid-cols-2 gap-2.5">
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">聚合语义</span>
                  <input
                    value={draftAgg}
                    onChange={(e) => setDraftAgg(e.target.value)}
                    placeholder="SUM / AVG / COUNT"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">统计粒度</span>
                  <input
                    value={draftGrain}
                    onChange={(e) => setDraftGrain(e.target.value)}
                    placeholder="order_id / day"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">时间列（可选）</span>
                  <input
                    value={draftTimeCol}
                    onChange={(e) => setDraftTimeCol(e.target.value)}
                    placeholder="order_date"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">衍生公式（可选）</span>
                  <input
                    value={draftDerivedFormula}
                    onChange={(e) => setDraftDerivedFormula(e.target.value)}
                    placeholder="SUM(a)/COUNT(b)"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-slate-600 font-medium">变更说明（可选）</span>
                <input
                  value={draftReason}
                  onChange={(e) => setDraftReason(e.target.value)}
                  placeholder="记录映射调整原因"
                  className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                />
              </label>
            </div>

            {selectedMapping && !creatingNew && (
              <div className="pt-2 border-t border-slate-100 text-xs text-slate-600 space-y-1">
                {selectedMapping.masked_for_user ? (
                  <p className="text-amber-700">当前角色下该字段已按隐私策略脱敏。</p>
                ) : selectedMapping.sample_values && selectedMapping.sample_values.length > 0 ? (
                  <p>
                    样例值：
                    <span className="font-mono text-slate-900">
                      {selectedMapping.sample_values.join(', ')}
                    </span>
                  </p>
                ) : (
                  <p className="text-slate-400">暂无公开样例值</p>
                )}
              </div>
            )}

            <div className="pt-3 border-t border-slate-100 flex flex-col gap-2">
              {isAdmin && (
                <button
                  type="button"
                  disabled={saving || !draftTable.trim() || !draftColumn.trim()}
                  onClick={() => void handleSave(true)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 cursor-pointer"
                >
                  <Save className="w-3.5 h-3.5" />
                  {saving ? '处理中…' : '保存并发布新版本'}
                </button>
              )}
              <button
                type="button"
                disabled={saving || !draftTable.trim() || !draftColumn.trim()}
                onClick={() => void handleSave(false)}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" />
                {isAdmin ? '仅提交至提案队列' : '提交修改提案（待审批）'}
              </button>
              {!creatingNew && selectedMapping && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleDelete(isAdmin)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs text-red-600 hover:bg-red-50 rounded-lg disabled:opacity-50 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {isAdmin ? '删除映射并发布版本' : '提交删除提案'}
                </button>
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
