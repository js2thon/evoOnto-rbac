import { useEffect, useMemo, useRef, useState } from 'react';
import {
  List,
  Network,
  Plus,
  RotateCcw,
  Save,
  Send,
  ShieldAlert,
  Trash2,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type { EvoConstraint, EvoRelation, EvoTerm } from '../../lib/api';
import {
  computeDeterministicGraphLayout,
  getTermTypeStyle,
  relaxNodePositions,
  slugifyId,
  truncateText,
  type NodePos,
  type SaveOntologyChangeInput,
} from './ontologyVisualUtils';

interface RelationsGraphViewProps {
  terms: EvoTerm[];
  relations: EvoRelation[];
  constraints: EvoConstraint[];
  isAdmin: boolean;
  focusTermId?: string | null;
  onSaveChange: (input: SaveOntologyChangeInput) => Promise<void>;
}

type SelectionState =
  | { kind: 'node'; id: string }
  | { kind: 'relation'; id: string }
  | { kind: 'constraint'; id: string }
  | { kind: 'new_relation'; presetSource?: string }
  | { kind: 'new_constraint'; presetTarget?: string }
  | null;

const CANVAS_W = 900;
const CANVAS_H = 540;

export function RelationsGraphView({
  terms,
  relations,
  constraints,
  isAdmin,
  focusTermId,
  onSaveChange,
}: RelationsGraphViewProps) {
  const [viewMode, setViewMode] = useState<'graph' | 'list'>('graph');
  const [showConstraints, setShowConstraints] = useState(true);
  const [selection, setSelection] = useState<SelectionState>(
    focusTermId ? { kind: 'node', id: focusTermId } : null
  );

  // Pan / zoom / drag state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<NodePos>({ x: 0, y: 0 });
  const [panning, setPanning] = useState(false);
  const [panStart, setPanStart] = useState<NodePos>({ x: 0, y: 0 });
  const [nodePositions, setNodePositions] = useState<Record<string, NodePos>>({});
  const [draggingNodeId, setDraggingNodeId] = useState<string | null>(null);
  const [dragOffset, setDragOffset] = useState<NodePos>({ x: 0, y: 0 });

  // Editor drafts (shared for relation / constraint create & edit)
  const [draftId, setDraftId] = useState('');
  const [draftSource, setDraftSource] = useState('');
  const [draftTarget, setDraftTarget] = useState('');
  const [draftRelType, setDraftRelType] = useState('related_to');
  const [draftCondition, setDraftCondition] = useState('');
  const [draftCardinality, setDraftCardinality] = useState('N:1');
  const [draftIsDefault, setDraftIsDefault] = useState(false);
  const [draftSeverity, setDraftSeverity] = useState<'warn' | 'block'>('warn');
  const [draftScope, setDraftScope] = useState('sql_generation');
  const [draftSqlFilter, setDraftSqlFilter] = useState('');
  const [draftKeywords, setDraftKeywords] = useState('');
  const [draftDesc, setDraftDesc] = useState('');
  const [draftReason, setDraftReason] = useState('');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (focusTermId) {
      setSelection({ kind: 'node', id: focusTermId });
    }
  }, [focusTermId]);

  const termMap = useMemo(() => {
    const map = new Map<string, EvoTerm>();
    for (const t of terms) map.set(t.id, t);
    return map;
  }, [terms]);

  // Include every node referenced by terms, relations, or targeted constraints
  const graphNodes = useMemo(() => {
    const seen = new Map<string, EvoTerm>();
    for (const t of terms) seen.set(t.id, t);
    for (const r of relations) {
      if (r.source && !seen.has(r.source)) seen.set(r.source, { id: r.source, name: r.source, type: 'entity' });
      if (r.target && !seen.has(r.target)) seen.set(r.target, { id: r.target, name: r.target, type: 'entity' });
    }
    for (const c of constraints) {
      if (c.target && !seen.has(c.target)) seen.set(c.target, { id: c.target, name: c.target, type: 'entity' });
    }
    return Array.from(seen.values());
  }, [terms, relations, constraints]);

  const constraintsByTarget = useMemo(() => {
    const map = new Map<string, EvoConstraint[]>();
    for (const c of constraints) {
      const key = c.target || '__global__';
      map.set(key, [...(map.get(key) || []), c]);
    }
    return map;
  }, [constraints]);

  const globalConstraints = constraintsByTarget.get('__global__') || [];

  const resetLayout = () => {
    const types = new Map<string, string>();
    for (const n of graphNodes) types.set(n.id, n.type || '');
    const base = computeDeterministicGraphLayout(
      graphNodes.map((n) => n.id),
      types,
      CANVAS_W,
      CANVAS_H
    );
    const relaxed = relaxNodePositions(
      base,
      relations
        .filter((r) => r.source && r.target)
        .map((r) => ({ source: r.source!, target: r.target! })),
      CANVAS_W,
      CANVAS_H
    );
    setNodePositions(relaxed);
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  useEffect(() => {
    resetLayout();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graphNodes.map((n) => n.id).join(','), relations.length]);

  // Populate editor draft when selecting relation / constraint / new
  useEffect(() => {
    if (!selection) return;
    if (selection.kind === 'relation') {
      const r = relations.find((item) => item.id === selection.id);
      if (!r) return;
      setDraftId(r.id);
      setDraftSource(r.source || '');
      setDraftTarget(r.target || '');
      setDraftRelType(r.relation_type || 'related_to');
      setDraftCondition(r.connection_condition || '');
      setDraftCardinality(r.cardinality || 'N:1');
      setDraftIsDefault(Boolean(r.is_default));
      setDraftDesc(r.description || '');
      setDraftReason('');
    } else if (selection.kind === 'constraint') {
      const c = constraints.find((item) => item.id === selection.id);
      if (!c) return;
      setDraftId(c.id);
      setDraftTarget(c.target || '');
      setDraftSeverity(c.severity === 'block' ? 'block' : 'warn');
      setDraftScope(c.scope || 'sql_generation');
      setDraftSqlFilter(c.sql_filter || '');
      setDraftKeywords((c.trigger_keywords || []).join(', '));
      setDraftDesc(c.description || '');
      setDraftReason('');
    } else if (selection.kind === 'new_relation') {
      setDraftId('');
      setDraftSource(selection.presetSource || graphNodes[0]?.id || '');
      setDraftTarget(graphNodes[1]?.id || graphNodes[0]?.id || '');
      setDraftRelType('belongs_to');
      setDraftCondition('');
      setDraftCardinality('N:1');
      setDraftIsDefault(false);
      setDraftDesc('');
      setDraftReason('');
    } else if (selection.kind === 'new_constraint') {
      setDraftId('');
      setDraftTarget(selection.presetTarget || '');
      setDraftSeverity('warn');
      setDraftScope('sql_generation');
      setDraftSqlFilter('');
      setDraftKeywords('');
      setDraftDesc('');
      setDraftReason('');
    }
  }, [selection, relations, constraints, graphNodes]);

  // Group parallel edges between same node pair so curves separate cleanly
  const edgeCurvature = useMemo(() => {
    const pairCounts = new Map<string, number>();
    const pairIndex = new Map<string, number>();
    for (const r of relations) {
      const key = [r.source || '', r.target || ''].sort().join('||');
      pairCounts.set(key, (pairCounts.get(key) || 0) + 1);
    }
    const result = new Map<string, number>();
    for (const r of relations) {
      const key = [r.source || '', r.target || ''].sort().join('||');
      const total = pairCounts.get(key) || 1;
      const idx = pairIndex.get(key) || 0;
      pairIndex.set(key, idx + 1);
      if (r.source === r.target) {
        result.set(r.id, 46 + idx * 18);
      } else if (total === 1) {
        result.set(r.id, 18);
      } else {
        result.set(r.id, (idx - (total - 1) / 2) * 38);
      }
    }
    return result;
  }, [relations]);

  const activeNodeId =
    selection?.kind === 'node' ? selection.id : null;

  const neighborSet = useMemo(() => {
    if (!activeNodeId) return new Set<string>();
    const set = new Set<string>([activeNodeId]);
    for (const r of relations) {
      if (r.source === activeNodeId && r.target) set.add(r.target);
      if (r.target === activeNodeId && r.source) set.add(r.source);
    }
    return set;
  }, [activeNodeId, relations]);

  const svgRef = useRef<SVGSVGElement | null>(null);

  const toWorldCoords = (e: React.PointerEvent<Element>): NodePos => {
    const svgEl = svgRef.current;
    if (!svgEl) return { x: 0, y: 0 };
    const rect = svgEl.getBoundingClientRect();
    const sx = ((e.clientX - rect.left) / rect.width) * CANVAS_W;
    const sy = ((e.clientY - rect.top) / rect.height) * CANVAS_H;
    return {
      x: (sx - pan.x) / zoom,
      y: (sy - pan.y) / zoom,
    };
  };

  const handleSaveRelation = async (publishImmediately: boolean) => {
    if (!draftSource.trim() || !draftTarget.trim()) return;
    const id = (
      draftId.trim() || slugifyId('rel', `${draftSource}_${draftRelType}_${draftTarget}`)
    ).trim();
    const existing =
      selection?.kind === 'relation' ? relations.find((r) => r.id === selection.id) : undefined;
    setSaving(true);
    try {
      await onSaveChange({
        family: 'relations',
        operation: 'upsert',
        record: {
          ...(existing || {}),
          id,
          source: draftSource.trim(),
          relation_type: draftRelType.trim() || 'related_to',
          target: draftTarget.trim(),
          connection_condition: draftCondition.trim(),
          cardinality: draftCardinality || undefined,
          is_default: draftIsDefault || undefined,
          description: draftDesc.trim(),
          lifecycle: { state: 'active' },
        },
        reason:
          draftReason.trim() ||
          `${selection?.kind === 'new_relation' ? '新增' : '更新'}关系 ${draftSource} → ${draftTarget}`,
        publishImmediately,
      });
      setSelection({ kind: 'relation', id });
      setDraftId(id);
      setDraftReason('');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveConstraint = async (publishImmediately: boolean) => {
    if (!draftDesc.trim()) return;
    const id = (draftId.trim() || slugifyId('cst', draftTarget || 'global')).trim();
    const existing =
      selection?.kind === 'constraint'
        ? constraints.find((c) => c.id === selection.id)
        : undefined;
    setSaving(true);
    try {
      await onSaveChange({
        family: 'constraints',
        operation: 'upsert',
        record: {
          ...(existing || {}),
          id,
          target: draftTarget.trim(),
          constraint_type: draftSeverity === 'block' ? 'security' : 'semantic',
          severity: draftSeverity,
          scope: draftScope.trim() || 'sql_generation',
          sql_filter: draftSqlFilter.trim() || undefined,
          trigger_keywords: draftKeywords
            .split(/[,，/]/)
            .map((k) => k.trim())
            .filter(Boolean),
          description: draftDesc.trim(),
          lifecycle: { state: 'active' },
        },
        reason:
          draftReason.trim() ||
          `${selection?.kind === 'new_constraint' ? '新增' : '更新'}约束 ${id}`,
        publishImmediately,
      });
      setSelection({ kind: 'constraint', id });
      setDraftId(id);
      setDraftReason('');
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteCurrent = async (publishImmediately: boolean) => {
    if (!selection) return;
    if (selection.kind !== 'relation' && selection.kind !== 'constraint') return;
    setSaving(true);
    try {
      await onSaveChange({
        family: selection.kind === 'relation' ? 'relations' : 'constraints',
        operation: 'delete',
        record: { id: selection.id },
        reason: draftReason.trim() || `删除${selection.kind === 'relation' ? '关系' : '约束'} ${selection.id}`,
        publishImmediately,
      });
      setSelection(null);
    } finally {
      setSaving(false);
    }
  };

  const selectedNode = activeNodeId ? termMap.get(activeNodeId) || { id: activeNodeId, name: activeNodeId } : null;
  const selectedNodeRelations = activeNodeId
    ? relations.filter((r) => r.source === activeNodeId || r.target === activeNodeId)
    : [];
  const selectedNodeConstraints = activeNodeId ? constraintsByTarget.get(activeNodeId) || [] : [];

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-0.5 p-0.5 bg-slate-100 rounded-lg">
            <button
              type="button"
              onClick={() => setViewMode('graph')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'graph'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Network className="w-3.5 h-3.5" />
              交互图谱
            </button>
            <button
              type="button"
              onClick={() => setViewMode('list')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                viewMode === 'list'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <List className="w-3.5 h-3.5" />
              清单视图
            </button>
          </div>

          {viewMode === 'graph' && (
            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={showConstraints}
                onChange={(e) => setShowConstraints(e.target.checked)}
                className="rounded border-slate-300"
              />
              叠加安全/口径约束
            </label>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {viewMode === 'graph' && (
            <div className="inline-flex items-center gap-1 border border-slate-200 bg-white rounded-lg p-0.5">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
                className="p-1.5 text-slate-600 hover:text-slate-900 rounded cursor-pointer"
                title="缩小"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <span className="px-1.5 text-[11px] font-mono tabular-nums text-slate-600">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}
                className="p-1.5 text-slate-600 hover:text-slate-900 rounded cursor-pointer"
                title="放大"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={resetLayout}
                className="p-1.5 text-slate-600 hover:text-slate-900 rounded cursor-pointer"
                title="重置布局与缩放"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setSelection({ kind: 'new_relation' })}
            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            新建关系
          </button>
          <button
            type="button"
            onClick={() => setSelection({ kind: 'new_constraint' })}
            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            新建约束
          </button>
        </div>
      </div>

      {/* Main split */}
      <div
        className={`grid gap-4 items-start ${
          selection ? 'grid-cols-1 xl:grid-cols-[1fr_360px]' : 'grid-cols-1'
        }`}
      >
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden min-h-[420px]">
          {viewMode === 'graph' ? (
            <>
              {/* Legend & Global constraints bar */}
              <div className="px-4 py-2.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span>拖拽节点排布 · 拖拽空白平移 · 点击节点/连线/约束标记即可查看与编辑</span>
                <div className="flex items-center gap-4">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rotate-45 bg-red-600 inline-block" />
                    阻断约束
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rotate-45 bg-amber-500 inline-block" />
                    告警约束
                  </span>
                </div>
              </div>

              {showConstraints && globalConstraints.length > 0 && (
                <div className="px-4 py-2 border-b border-slate-100 bg-slate-50/70 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                  <span className="text-slate-500 font-medium">全局约束：</span>
                  {globalConstraints.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => setSelection({ kind: 'constraint', id: c.id })}
                      className={`inline-flex items-center gap-1 hover:underline underline-offset-4 cursor-pointer ${
                        c.severity === 'block' ? 'text-red-700' : 'text-amber-700'
                      }`}
                    >
                      <span className="font-mono">{c.id}</span>
                      <span className="text-slate-500">
                        ({c.severity === 'block' ? '阻断' : '告警'})
                      </span>
                    </button>
                  ))}
                </div>
              )}

              {graphNodes.length === 0 ? (
                <div className="p-12 text-center text-xs text-slate-500">
                  当前权限下暂无可见的关系图节点。
                </div>
              ) : (
                <svg
                  ref={svgRef}
                  viewBox={`0 0 ${CANVAS_W} ${CANVAS_H}`}
                  className="w-full h-[540px] bg-slate-50/40 select-none touch-none"
                  onPointerDown={(e) => {
                    if (draggingNodeId) return;
                    setPanning(true);
                    setPanStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
                  }}
                  onPointerMove={(e) => {
                    if (draggingNodeId) {
                      const pt = toWorldCoords(e);
                      setNodePositions((prev) => ({
                        ...prev,
                        [draggingNodeId]: {
                          x: pt.x - dragOffset.x,
                          y: pt.y - dragOffset.y,
                        },
                      }));
                    } else if (panning) {
                      setPan({ x: e.clientX - panStart.x, y: e.clientY - panStart.y });
                    }
                  }}
                  onPointerUp={() => {
                    setDraggingNodeId(null);
                    setPanning(false);
                  }}
                  onPointerLeave={() => {
                    setDraggingNodeId(null);
                    setPanning(false);
                  }}
                >
                  <defs>
                    <pattern id="evoDotGrid" width="24" height="24" patternUnits="userSpaceOnUse">
                      <circle cx="1" cy="1" r="1" fill="#e2e8f0" />
                    </pattern>
                    <marker
                      id="relArrow"
                      viewBox="0 0 10 10"
                      refX="9"
                      refY="5"
                      markerWidth="6.5"
                      markerHeight="6.5"
                      orient="auto"
                    >
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
                    </marker>
                    <marker
                      id="relArrowSel"
                      viewBox="0 0 10 10"
                      refX="9"
                      refY="5"
                      markerWidth="7"
                      markerHeight="7"
                      orient="auto"
                    >
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#0f172a" />
                    </marker>
                  </defs>

                  <rect width={CANVAS_W} height={CANVAS_H} fill="url(#evoDotGrid)" />

                  <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
                    {/* Directed relation edges */}
                    {relations.map((r) => {
                      const s = r.source ? nodePositions[r.source] : undefined;
                      const t = r.target ? nodePositions[r.target] : undefined;
                      if (!s || !t) return null;

                      const isSelf = r.source === r.target;
                      const isSel = selection?.kind === 'relation' && selection.id === r.id;
                      const connectedToActive =
                        !activeNodeId || r.source === activeNodeId || r.target === activeNodeId;
                      const curveOffset = edgeCurvature.get(r.id) ?? 18;

                      let pathD = '';
                      let lx = 0;
                      let ly = 0;
                      if (isSelf) {
                        pathD = `M ${s.x + 28} ${s.y - 18} C ${s.x + 90} ${s.y - 80}, ${s.x - 90} ${s.y - 80}, ${s.x - 28} ${s.y - 18}`;
                        lx = s.x;
                        ly = s.y - 68;
                      } else {
                        const dx = t.x - s.x;
                        const dy = t.y - s.y;
                        const dist = Math.hypot(dx, dy) || 1;
                        const nx = -dy / dist;
                        const ny = dx / dist;
                        const cx = (s.x + t.x) / 2 + nx * curveOffset;
                        const cy = (s.y + t.y) / 2 + ny * curveOffset;

                        // Trim start/end slightly away from node boxes
                        const padEnd = 36;
                        const ex = t.x - (dx / dist) * padEnd;
                        const ey = t.y - (dy / dist) * padEnd;
                        pathD = `M ${s.x} ${s.y} Q ${cx} ${cy}, ${ex} ${ey}`;
                        lx = 0.25 * s.x + 0.5 * cx + 0.25 * ex;
                        ly = 0.25 * s.y + 0.5 * cy + 0.25 * ey;
                      }

                      return (
                        <g
                          key={r.id}
                          opacity={isSel || connectedToActive ? 1 : 0.16}
                          className="cursor-pointer"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelection({ kind: 'relation', id: r.id });
                          }}
                        >
                          <path d={pathD} fill="none" stroke="transparent" strokeWidth={16} />
                          <path
                            d={pathD}
                            fill="none"
                            stroke={isSel ? '#0f172a' : '#94a3b8'}
                            strokeWidth={isSel ? 2.4 : 1.5}
                            markerEnd={isSel ? 'url(#relArrowSel)' : 'url(#relArrow)'}
                          />
                          <g transform={`translate(${lx}, ${ly})`}>
                            <rect
                              x={-Math.max(30, (r.relation_type || 'rel').length * 3.8 + 10)}
                              y={-9}
                              width={Math.max(60, (r.relation_type || 'rel').length * 7.6 + 20)}
                              height={18}
                              rx={4}
                              fill={isSel ? '#0f172a' : '#ffffff'}
                              stroke={isSel ? '#0f172a' : '#cbd5e1'}
                              strokeWidth={1}
                            />
                            <text
                              x={0}
                              y={3.5}
                              textAnchor="middle"
                              fill={isSel ? '#ffffff' : '#334155'}
                              className="text-[10px] font-mono pointer-events-none"
                            >
                              {truncateText(r.relation_type || 'rel', 16)}
                            </text>
                          </g>
                        </g>
                      );
                    })}

                    {/* Nodes & attached constraint diamonds */}
                    {graphNodes.map((node) => {
                      const p = nodePositions[node.id];
                      if (!p) return null;
                      const st = getTermTypeStyle(node.type);
                      const isSel = selection?.kind === 'node' && selection.id === node.id;
                      const dimmed = Boolean(activeNodeId && !neighborSet.has(node.id));
                      const label = truncateText(node.name || node.id, 13);
                      const nodeW = Math.max(112, Math.min(170, label.length * 11 + 34));
                      const nodeH = 44;
                      const attachedConstraints = showConstraints
                        ? constraintsByTarget.get(node.id) || []
                        : [];

                      return (
                        <g
                          key={node.id}
                          transform={`translate(${p.x}, ${p.y})`}
                          opacity={dimmed ? 0.22 : 1}
                          className="cursor-grab active:cursor-grabbing"
                          onPointerDown={(e) => {
                            e.stopPropagation();
                            const pt = toWorldCoords(e);
                            setDraggingNodeId(node.id);
                            setDragOffset({ x: pt.x - p.x, y: pt.y - p.y });
                          }}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelection({ kind: 'node', id: node.id });
                          }}
                        >
                          <rect
                            x={-nodeW / 2}
                            y={-nodeH / 2}
                            width={nodeW}
                            height={nodeH}
                            rx={8}
                            fill={isSel ? '#0f172a' : '#ffffff'}
                            stroke={isSel ? '#0f172a' : st.stroke}
                            strokeWidth={isSel ? 2.2 : 1.4}
                          />
                          <text
                            x={0}
                            y={-2}
                            textAnchor="middle"
                            fill={isSel ? '#ffffff' : '#0f172a'}
                            className="text-[12px] font-semibold pointer-events-none"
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
                            {truncateText(node.id, 18)}
                          </text>

                          {/* Constraint diamond badges attached on top-right corner */}
                          {attachedConstraints.map((c, ci) => {
                            const isCSel =
                              selection?.kind === 'constraint' && selection.id === c.id;
                            const color = c.severity === 'block' ? '#dc2626' : '#d97706';
                            const ox = nodeW / 2 - 4 - ci * 20;
                            const oy = -nodeH / 2 - 2;
                            return (
                              <g
                                key={c.id}
                                transform={`translate(${ox}, ${oy})`}
                                className="cursor-pointer"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelection({ kind: 'constraint', id: c.id });
                                }}
                              >
                                <title>{`${c.severity === 'block' ? '阻断' : '告警'}：${c.description}`}</title>
                                <polygon
                                  points="0,-9 9,0 0,9 -9,0"
                                  fill={isCSel ? '#0f172a' : color}
                                  stroke="#ffffff"
                                  strokeWidth={1.5}
                                />
                                <text
                                  x={0}
                                  y={3.5}
                                  textAnchor="middle"
                                  fill="#ffffff"
                                  className="text-[9px] font-bold pointer-events-none"
                                >
                                  !
                                </text>
                              </g>
                            );
                          })}
                        </g>
                      );
                    })}
                  </g>
                </svg>
              )}
            </>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
              <div className="divide-y divide-slate-100">
                <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-900">
                  实体关系 ({relations.length})
                </div>
                {relations.length === 0 ? (
                  <p className="p-8 text-center text-xs text-slate-500">暂无可见关系。</p>
                ) : (
                  relations.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() => setSelection({ kind: 'relation', id: r.id })}
                      className={`w-full text-left p-4 space-y-1 text-xs cursor-pointer ${
                        selection?.kind === 'relation' && selection.id === r.id
                          ? 'bg-slate-100'
                          : 'hover:bg-slate-50'
                      }`}
                    >
                      <p className="font-mono font-medium text-slate-900">
                        {r.source} <span className="text-slate-400">──{r.relation_type}──→</span>{' '}
                        {r.target}
                      </p>
                      {r.connection_condition && (
                        <p className="font-mono text-[11px] text-slate-500">
                          {r.connection_condition}
                        </p>
                      )}
                      {r.description && <p className="text-slate-600">{r.description}</p>}
                    </button>
                  ))
                )}
              </div>

              <div className="divide-y divide-slate-100">
                <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-900">
                  安全与口径约束 ({constraints.length})
                </div>
                {constraints.length === 0 ? (
                  <p className="p-8 text-center text-xs text-slate-500">暂无可见约束。</p>
                ) : (
                  constraints.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => setSelection({ kind: 'constraint', id: c.id })}
                      className={`w-full text-left p-4 space-y-1 text-xs cursor-pointer ${
                        selection?.kind === 'constraint' && selection.id === c.id
                          ? 'bg-slate-100'
                          : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-baseline justify-between gap-2">
                        <span className="font-mono font-medium text-slate-900">{c.id}</span>
                        <span
                          className={
                            c.severity === 'block' ? 'text-red-700 font-medium' : 'text-amber-700 font-medium'
                          }
                        >
                          {c.severity === 'block' ? '阻断' : '告警'}
                        </span>
                      </div>
                      <p className="text-slate-700">{c.description}</p>
                      <p className="text-[11px] text-slate-500">目标：{c.target || '全局'}</p>
                    </button>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* Right Inspector & Editor Panel */}
        {selection && (
          <aside className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-100">
              <h3 className="text-sm font-semibold text-slate-900">
                {selection.kind === 'node' && '节点关系与约束'}
                {selection.kind === 'relation' && '编辑实体关系'}
                {selection.kind === 'new_relation' && '新建实体关系'}
                {selection.kind === 'constraint' && '编辑安全/口径约束'}
                {selection.kind === 'new_constraint' && '新建安全/口径约束'}
              </h3>
              <button
                type="button"
                onClick={() => setSelection(null)}
                className="p-1 text-slate-400 hover:text-slate-700 rounded cursor-pointer"
                aria-label="关闭编辑面板"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {selection.kind === 'node' && selectedNode && (
              <div className="space-y-4 text-xs">
                <div>
                  <p className="text-sm font-semibold text-slate-900">
                    {selectedNode.name || selectedNode.id}
                  </p>
                  <p className="font-mono text-[11px] text-slate-400">{selectedNode.id}</p>
                  {selectedNode.definition && (
                    <p className="text-slate-600 mt-1.5 leading-relaxed">
                      {selectedNode.definition}
                    </p>
                  )}
                </div>

                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setSelection({ kind: 'new_relation', presetSource: selectedNode.id })
                    }
                    className="flex-1 py-1.5 px-2.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    从此节点连线
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setSelection({ kind: 'new_constraint', presetTarget: selectedNode.id })
                    }
                    className="flex-1 py-1.5 px-2.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
                  >
                    挂载约束
                  </button>
                </div>

                <div className="space-y-1.5 pt-2 border-t border-slate-100">
                  <p className="font-medium text-slate-700">
                    关联关系 ({selectedNodeRelations.length})
                  </p>
                  {selectedNodeRelations.length === 0 ? (
                    <p className="text-slate-400">暂无连接关系。</p>
                  ) : (
                    selectedNodeRelations.map((r) => (
                      <button
                        key={r.id}
                        type="button"
                        onClick={() => setSelection({ kind: 'relation', id: r.id })}
                        className="w-full text-left p-2 bg-slate-50 hover:bg-slate-100 rounded font-mono text-[11px] text-slate-800 cursor-pointer"
                      >
                        {r.source} ─{r.relation_type}→ {r.target}
                      </button>
                    ))
                  )}
                </div>

                <div className="space-y-1.5 pt-2 border-t border-slate-100">
                  <p className="font-medium text-slate-700">
                    挂载约束 ({selectedNodeConstraints.length})
                  </p>
                  {selectedNodeConstraints.length === 0 ? (
                    <p className="text-slate-400">暂无挂载约束。</p>
                  ) : (
                    selectedNodeConstraints.map((c) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => setSelection({ kind: 'constraint', id: c.id })}
                        className="w-full text-left p-2 bg-slate-50 hover:bg-slate-100 rounded space-y-0.5 cursor-pointer"
                      >
                        <span
                          className={`text-[11px] font-medium ${
                            c.severity === 'block' ? 'text-red-700' : 'text-amber-700'
                          }`}
                        >
                          {c.severity === 'block' ? '阻断' : '告警'} · {c.id}
                        </span>
                        <p className="text-slate-600">{c.description}</p>
                      </button>
                    ))
                  )}
                </div>
              </div>
            )}

            {(selection.kind === 'relation' || selection.kind === 'new_relation') && (
              <div className="space-y-3 text-xs">
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">关系 ID</span>
                  <input
                    value={draftId}
                    disabled={selection.kind === 'relation'}
                    onChange={(e) => setDraftId(e.target.value)}
                    placeholder="留空自动生成"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">源节点 (source) *</span>
                  <select
                    value={draftSource}
                    onChange={(e) => setDraftSource(e.target.value)}
                    className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                  >
                    <option value="">请选择…</option>
                    {graphNodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name || n.id} ({n.id})
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">关系类型 (relation_type) *</span>
                  <input
                    value={draftRelType}
                    onChange={(e) => setDraftRelType(e.target.value)}
                    placeholder="belongs_to / joins_with / computes"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">目标节点 (target) *</span>
                  <select
                    value={draftTarget}
                    onChange={(e) => setDraftTarget(e.target.value)}
                    className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                  >
                    <option value="">请选择…</option>
                    {graphNodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name || n.id} ({n.id})
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">连接条件 (JOIN ON)</span>
                  <input
                    value={draftCondition}
                    onChange={(e) => setDraftCondition(e.target.value)}
                    placeholder="orders.customer_id = customers.id"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                {selection.kind === 'relation' && (() => {
                  const curRel = relations.find((r) => r.id === selection.id);
                  if (!curRel || (!curRel.via_table && !curRel.source_kind && !(curRel.join_keys && curRel.join_keys.length))) {
                    return null;
                  }
                  return (
                    <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-600 space-y-1">
                      {curRel.source_kind && (
                        <div>来源类型：<span className="font-mono">{curRel.source_kind}</span></div>
                      )}
                      {curRel.via_table && (
                        <div>关联中转表：<span className="font-mono">{curRel.via_table}</span></div>
                      )}
                      {curRel.join_keys && curRel.join_keys.length > 0 && (
                        <div>
                          映射键：
                          <span className="font-mono">
                            {curRel.join_keys
                              .map((jk) => `${jk.source_column || '?'} = ${jk.target_column || '?'}`)
                              .join(' · ')}
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })()}

                <div className="grid grid-cols-2 gap-2.5 items-center">
                  <label className="block space-y-1">
                    <span className="text-slate-600 font-medium">关系基数</span>
                    <select
                      value={draftCardinality}
                      onChange={(e) => setDraftCardinality(e.target.value)}
                      className="w-full h-9 px-2 font-mono bg-white border border-slate-300 rounded-lg"
                    >
                      <option value="1:1">1:1</option>
                      <option value="1:N">1:N</option>
                      <option value="N:1">N:1</option>
                      <option value="N:M">N:M</option>
                    </select>
                  </label>
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 pt-5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={draftIsDefault}
                      onChange={(e) => setDraftIsDefault(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    默认推荐路径
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">说明</span>
                  <textarea
                    rows={2}
                    value={draftDesc}
                    onChange={(e) => setDraftDesc(e.target.value)}
                    placeholder="描述业务关联含义"
                    className="w-full p-2.5 bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">变更说明（可选）</span>
                  <input
                    value={draftReason}
                    onChange={(e) => setDraftReason(e.target.value)}
                    placeholder="记录修改依据"
                    className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <div className="pt-2 border-t border-slate-100 flex flex-col gap-2">
                  {isAdmin && (
                    <button
                      type="button"
                      disabled={saving || !draftSource.trim() || !draftTarget.trim()}
                      onClick={() => void handleSaveRelation(true)}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 cursor-pointer"
                    >
                      <Save className="w-3.5 h-3.5" />
                      {saving ? '处理中…' : '保存并发布新版本'}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={saving || !draftSource.trim() || !draftTarget.trim()}
                    onClick={() => void handleSaveRelation(false)}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    {isAdmin ? '仅提交至提案队列' : '提交修改提案（待审批）'}
                  </button>
                  {selection.kind === 'relation' && (
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => void handleDeleteCurrent(isAdmin)}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs text-red-600 hover:bg-red-50 rounded-lg disabled:opacity-50 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      {isAdmin ? '删除关系并发布版本' : '提交删除提案'}
                    </button>
                  )}
                </div>
              </div>
            )}

            {(selection.kind === 'constraint' || selection.kind === 'new_constraint') && (
              <div className="space-y-3 text-xs">
                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">约束 ID</span>
                  <input
                    value={draftId}
                    disabled={selection.kind === 'constraint'}
                    onChange={(e) => setDraftId(e.target.value)}
                    placeholder="留空自动生成"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">作用目标节点（留空为全局）</span>
                  <select
                    value={draftTarget}
                    onChange={(e) => setDraftTarget(e.target.value)}
                    className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                  >
                    <option value="">全局约束</option>
                    {graphNodes.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name || n.id} ({n.id})
                      </option>
                    ))}
                  </select>
                </label>

                <div className="grid grid-cols-2 gap-2.5">
                  <label className="block space-y-1">
                    <span className="text-slate-600 font-medium">级别</span>
                    <select
                      value={draftSeverity}
                      onChange={(e) => setDraftSeverity(e.target.value as 'warn' | 'block')}
                      className="w-full h-9 px-2 bg-white border border-slate-300 rounded-lg"
                    >
                      <option value="warn">告警 (warn)</option>
                      <option value="block">阻断 (block)</option>
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-600 font-medium">生效环节</span>
                    <input
                      value={draftScope}
                      onChange={(e) => setDraftScope(e.target.value)}
                      placeholder="sql_generation"
                      className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                    />
                  </label>
                </div>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">触发关键词（逗号分隔）</span>
                  <input
                    value={draftKeywords}
                    onChange={(e) => setDraftKeywords(e.target.value)}
                    placeholder="薪资, 手机号, 已取消"
                    className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">强制 SQL 过滤条件（可选）</span>
                  <input
                    value={draftSqlFilter}
                    onChange={(e) => setDraftSqlFilter(e.target.value)}
                    placeholder="status = 'paid'"
                    className="w-full h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">约束规则说明 *</span>
                  <textarea
                    rows={3}
                    value={draftDesc}
                    onChange={(e) => setDraftDesc(e.target.value)}
                    placeholder="例如：统计 GMV 时必须过滤 status = 'paid' 并排除测试账号。"
                    className="w-full p-2.5 bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-600 font-medium">变更说明（可选）</span>
                  <input
                    value={draftReason}
                    onChange={(e) => setDraftReason(e.target.value)}
                    placeholder="记录修改依据"
                    className="w-full h-9 px-2.5 bg-white border border-slate-300 rounded-lg"
                  />
                </label>

                <div className="pt-2 border-t border-slate-100 flex flex-col gap-2">
                  {isAdmin && (
                    <button
                      type="button"
                      disabled={saving || !draftDesc.trim()}
                      onClick={() => void handleSaveConstraint(true)}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 cursor-pointer"
                    >
                      <Save className="w-3.5 h-3.5" />
                      {saving ? '处理中…' : '保存并发布新版本'}
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={saving || !draftDesc.trim()}
                    onClick={() => void handleSaveConstraint(false)}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    {isAdmin ? '仅提交至提案队列' : '提交修改提案（待审批）'}
                  </button>
                  {selection.kind === 'constraint' && (
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => void handleDeleteCurrent(isAdmin)}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs text-red-600 hover:bg-red-50 rounded-lg disabled:opacity-50 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      {isAdmin ? '删除约束并发布版本' : '提交删除提案'}
                    </button>
                  )}
                </div>
              </div>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
