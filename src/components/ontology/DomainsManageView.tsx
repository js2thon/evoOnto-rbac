import { useMemo, useState } from 'react';
import {
  Check,
  Database,
  Layers,
  Pencil,
  Plus,
  Search,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import type { EvoMapping, EvoTerm, PolicyOntologyMeta } from '../../lib/api';

interface DomainsManageViewProps {
  terms: EvoTerm[];
  mappings: EvoMapping[];
  meta: PolicyOntologyMeta | null;
  metaLoading: boolean;
  isAdmin: boolean;
  onCreateDomain: (payload: { id: string; label: string; description?: string }) => Promise<void>;
  onUpdateDomain: (id: string, payload: { label: string; description?: string }) => Promise<void>;
  onDeleteDomain: (id: string) => Promise<void>;
  onBindTableDomain: (tableFullName: string, domainId: string) => Promise<void>;
  onBindEntityDomain: (termId: string, domainId: string) => Promise<void>;
}

function schemaOf(fullName: string): string {
  const clean = fullName.trim().toLowerCase();
  return clean.includes('.') ? clean.split('.')[0] : '';
}

export function DomainsManageView({
  terms,
  mappings,
  meta,
  metaLoading,
  isAdmin,
  onCreateDomain,
  onUpdateDomain,
  onDeleteDomain,
  onBindTableDomain,
  onBindEntityDomain,
}: DomainsManageViewProps) {
  const [showCreate, setShowCreate] = useState(false);
  const [newId, setNewId] = useState('');
  const [newLabel, setNewLabel] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editLabel, setEditLabel] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const [assignKeyword, setAssignKeyword] = useState('');

  const domainList = meta?.domains || [];
  const tableBindings = meta?.tableBindings || {};
  const entityBindings = meta?.entityBindings || {};

  const domainLabelById = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of domainList) {
      m.set(d.id.toLowerCase(), d.label || d.id);
    }
    return m;
  }, [domainList]);

  const domainLabel = (id: string) => domainLabelById.get(id.toLowerCase()) || id;

  const inheritedByTerm = useMemo(() => {
    const stats = new Map<
      string,
      {
        exp: Map<string, { count: number; table: string }>;
        inf: Map<string, { count: number; table: string }>;
      }
    >();
    for (const m of mappings) {
      const tid = String(m.term_id || '').trim();
      const tbl = String(m.table || '').trim();
      if (!tid || !tbl) continue;
      const low = tbl.toLowerCase();
      const short = low.includes('.') ? low.split('.').pop() || low : low;
      const idKey = low.replace(/[^a-z0-9_]+/g, '_');
      let boundDom = '';
      for (const k of [low, idKey, short]) {
        if (k && tableBindings[k]) {
          boundDom = tableBindings[k];
          break;
        }
      }
      const dom = boundDom || schemaOf(low);
      if (!dom) continue;
      let b = stats.get(tid);
      if (!b) {
        b = { exp: new Map(), inf: new Map() };
        stats.set(tid, b);
      }
      const target = boundDom ? b.exp : b.inf;
      const prev = target.get(dom);
      if (prev) prev.count += 1;
      else target.set(dom, { count: 1, table: tbl });
    }
    const pick = (m: Map<string, { count: number; table: string }>) => {
      let bestDom = '';
      let bestCount = -1;
      let bestTable = '';
      for (const [dom, info] of m.entries()) {
        if (info.count > bestCount || (info.count === bestCount && dom.localeCompare(bestDom) < 0)) {
          bestDom = dom;
          bestCount = info.count;
          bestTable = info.table;
        }
      }
      return bestDom ? { domain: bestDom, table: bestTable } : null;
    };
    const out = new Map<string, { domain: string; table: string; fromBoundTable: boolean }>();
    for (const [tid, b] of stats.entries()) {
      const exp = pick(b.exp);
      if (exp) {
        out.set(tid, { ...exp, fromBoundTable: true });
        continue;
      }
      const inf = pick(b.inf);
      if (inf) {
        out.set(tid, { ...inf, fromBoundTable: false });
      }
    }
    return out;
  }, [mappings, tableBindings]);

  const physicalTables = useMemo(() => {
    const map = new Map<string, { fullName: string; schema: string; mappingCount: number }>();
    for (const m of mappings) {
      const fullName = String(m.table || '').trim();
      if (!fullName) continue;
      const key = fullName.toLowerCase();
      const prev = map.get(key);
      if (prev) {
        prev.mappingCount += 1;
      } else {
        map.set(key, {
          fullName,
          schema: schemaOf(fullName),
          mappingCount: 1,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => a.fullName.localeCompare(b.fullName));
  }, [mappings]);

  const q = assignKeyword.trim().toLowerCase();
  const filteredTables = useMemo(() => {
    if (!q) return physicalTables;
    return physicalTables.filter((t) => t.fullName.toLowerCase().includes(q));
  }, [physicalTables, q]);

  const filteredTerms = useMemo(() => {
    if (!q) return terms;
    return terms.filter(
      (t) =>
        (t.name || '').toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q) ||
        (t.scope || '').toLowerCase().includes(q)
    );
  }, [terms, q]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = newId.trim();
    const label = newLabel.trim() || id;
    if (!id) {
      setError('请填写业务域标识。');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await onCreateDomain({ id, label, description: newDesc.trim() || undefined });
      setNewId('');
      setNewLabel('');
      setNewDesc('');
      setShowCreate(false);
    } catch (err) {
      setError((err as Error).message || '创建业务域失败。');
    } finally {
      setBusy(false);
    }
  };

  const handleSaveEdit = async (id: string) => {
    setBusy(true);
    setError('');
    try {
      await onUpdateDomain(id, {
        label: editLabel.trim() || id,
        description: editDesc.trim(),
      });
      setEditingId(null);
    } catch (err) {
      setError((err as Error).message || '更新业务域失败。');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDelete = async (id: string) => {
    setBusy(true);
    setError('');
    try {
      await onDeleteDomain(id);
      setConfirmDeleteId(null);
    } catch (err) {
      setError((err as Error).message || '删除业务域失败。');
    } finally {
      setBusy(false);
    }
  };

  if (metaLoading && !meta) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-8 text-center text-xs text-slate-500">
        正在加载业务域配置…
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Domain Registry */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-3 flex-wrap">
          <div>
            <h3 className="text-xs font-semibold text-slate-900">
              业务域定义（单一数据源）
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              在此统一新建、维护业务域并归类物理表与术语；「数据权限」模块将自动同步此处的域结构用于授权管控。
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span className="text-[11px] font-mono text-slate-500">
              共 {domainList.length} 个域
            </span>
            {isAdmin && (
              <button
                type="button"
                onClick={() => {
                  setShowCreate((v) => !v);
                  setError('');
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md transition-colors cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                新建业务域
              </button>
            )}
          </div>
        </div>

        {showCreate && isAdmin && (
          <form
            onSubmit={handleCreate}
            className="px-5 py-4 bg-slate-50/70 border-b border-slate-200 space-y-3"
          >
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">
                  域标识（唯一） *
                </label>
                <input
                  value={newId}
                  onChange={(e) => setNewId(e.target.value)}
                  placeholder="如 finance / supply_chain"
                  className="w-full h-8 px-2.5 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">
                  显示名称
                </label>
                <input
                  value={newLabel}
                  onChange={(e) => setNewLabel(e.target.value)}
                  placeholder="如 财务域"
                  className="w-full h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-700 mb-1">
                  说明（可选）
                </label>
                <input
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  placeholder="如 涵盖营收、成本、发票等数据"
                  className="w-full h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
              </div>
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setShowCreate(false);
                  setError('');
                }}
                className="px-3 py-1.5 text-xs text-slate-600 hover:text-slate-900 cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md disabled:opacity-60 cursor-pointer"
              >
                {busy ? '保存中…' : '创建业务域'}
              </button>
            </div>
          </form>
        )}

        {error && (
          <div className="px-5 py-2.5 bg-red-50 border-b border-red-200 text-xs text-red-700">
            {error}
          </div>
        )}

        {domainList.length === 0 ? (
          <div className="px-5 py-10 text-center space-y-1.5">
            <Layers className="w-5 h-5 text-slate-400 mx-auto" />
            <p className="text-sm font-medium text-slate-900">暂无业务域</p>
            <p className="text-xs text-slate-500">
              {isAdmin
                ? '点击右上角「新建业务域」提前规划域结构，或同步 PostgreSQL / 导入本体后自动识别。'
                : '管理员尚未配置业务域。'}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {domainList.map((dom) => {
              const isEditing = editingId === dom.id;
              const isConfirmingDel = confirmDeleteId === dom.id;
              return (
                <div
                  key={dom.id}
                  className="px-5 py-3 flex items-center justify-between gap-4 hover:bg-slate-50/60"
                >
                  {isEditing ? (
                    <div className="flex-1 flex flex-col sm:flex-row gap-2">
                      <input
                        value={editLabel}
                        onChange={(e) => setEditLabel(e.target.value)}
                        placeholder="显示名称"
                        className="h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-md sm:w-44"
                      />
                      <input
                        value={editDesc}
                        onChange={(e) => setEditDesc(e.target.value)}
                        placeholder="业务域说明（可选）"
                        className="h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-md flex-1"
                      />
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleSaveEdit(dom.id)}
                          className="p-1.5 text-emerald-700 hover:bg-emerald-50 rounded-md cursor-pointer"
                          title="保存"
                        >
                          <Check className="w-4 h-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="p-1.5 text-slate-500 hover:bg-slate-100 rounded-md cursor-pointer"
                          title="取消"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      </div>
                    </div>
                  ) : (
                    <>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-medium text-slate-900">
                            {dom.label || dom.id}
                          </span>
                          {dom.label && dom.label !== dom.id && (
                            <span className="text-[11px] font-mono text-slate-400">{dom.id}</span>
                          )}
                          <span className="text-[11px] text-slate-400">
                            {dom.isCustom ? '自定义' : '自动识别'}
                          </span>
                        </div>
                        <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
                          关联 {dom.tableCount} 张表 · {dom.entityCount} 个术语/实体
                          {dom.description ? ` · ${dom.description}` : ''}
                        </p>
                      </div>

                      {isAdmin && dom.isCustom && (
                        isConfirmingDel ? (
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleConfirmDelete(dom.id)}
                              className="px-2 py-1 text-[11px] font-medium text-red-700 bg-red-50 hover:bg-red-100 rounded-md cursor-pointer"
                            >
                              确认删除
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(null)}
                              className="px-1.5 py-1 text-[11px] text-slate-500 hover:text-slate-800 cursor-pointer"
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <div className="flex items-center gap-0.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => {
                                setEditingId(dom.id);
                                setEditLabel(dom.label || dom.id);
                                setEditDesc(dom.description || '');
                                setConfirmDeleteId(null);
                              }}
                              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
                              title="编辑业务域"
                            >
                              <Pencil className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(dom.id)}
                              className="p-1.5 text-slate-400 hover:text-red-700 rounded-md cursor-pointer"
                              title="删除业务域"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        )
                      )}
                    </>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Asset-to-Domain Assignment */}
      {isAdmin && domainList.length > 0 && (physicalTables.length > 0 || terms.length > 0) && (
        <div className="space-y-4">
          <div className="relative max-w-sm">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={assignKeyword}
              onChange={(e) => setAssignKeyword(e.target.value)}
              placeholder="筛选物理表或术语名称…"
              className="w-full h-9 pl-8 pr-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Tables assignment */}
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <Database className="w-3.5 h-3.5 text-slate-500" />
                  物理表归属
                </div>
                <span className="text-[11px] font-mono text-slate-500">
                  {filteredTables.length}
                </span>
              </div>
              {filteredTables.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500">暂无匹配物理表</div>
              ) : (
                <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto">
                  {filteredTables.map((t) => {
                    const bound = tableBindings[t.fullName.toLowerCase()] || '';
                    return (
                      <div
                        key={t.fullName}
                        className="px-4 py-2.5 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0">
                          <p className="text-xs font-mono text-slate-900 truncate">{t.fullName}</p>
                          <p className="text-[11px] text-slate-500 tabular-nums">
                            {t.mappingCount} 个字段映射
                          </p>
                        </div>
                        <select
                          value={bound}
                          onChange={(e) => void onBindTableDomain(t.fullName, e.target.value)}
                          className="h-7 px-2 text-xs bg-white border border-slate-300 rounded-md text-slate-700 shrink-0 max-w-36"
                        >
                          <option value="">自动{t.schema ? `（${t.schema}）` : ''}</option>
                          {domainList.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.label || d.id}
                            </option>
                          ))}
                        </select>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Entities/Terms assignment */}
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <Tag className="w-3.5 h-3.5 text-slate-500" />
                  术语 / 实体归属
                </div>
                <span className="text-[11px] font-mono text-slate-500">
                  {filteredTerms.length}
                </span>
              </div>
              <div className="px-4 py-2 bg-slate-50/50 border-b border-slate-100 text-[11px] text-slate-500">
                绑定物理表后，关联术语与实体将自动继承该表业务域；仅在需要单独归类时手动覆盖。
              </div>
              {filteredTerms.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500">暂无匹配术语</div>
              ) : (
                <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto">
                  {filteredTerms.map((t) => {
                    const bound = entityBindings[t.id] || '';
                    const inherited = inheritedByTerm.get(t.id);
                    const autoDom = inherited?.domain || t.scope || '';
                    return (
                      <div
                        key={t.id}
                        className="px-4 py-2.5 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-slate-900 truncate">
                            {t.name || t.id}
                          </p>
                          <p className="text-[11px] text-slate-500 truncate">
                            {bound
                              ? `已手动覆盖：${domainLabel(bound)}`
                              : inherited
                                ? `自动继承：${domainLabel(inherited.domain)}（来自 ${inherited.table}）`
                                : t.scope
                                  ? `默认：${domainLabel(t.scope)}`
                                  : t.id}
                          </p>
                        </div>
                        <select
                          value={bound}
                          onChange={(e) => void onBindEntityDomain(t.id, e.target.value)}
                          className="h-7 px-2 text-xs bg-white border border-slate-300 rounded-md text-slate-700 shrink-0 max-w-40"
                        >
                          <option value="">
                            自动{autoDom ? `（${domainLabel(autoDom)}）` : ''}
                          </option>
                          {domainList.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.label || d.id}
                            </option>
                          ))}
                        </select>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
