import { useMemo, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  GitBranch,
  Layers,
  Search,
  ShieldAlert,
  ShieldOff,
} from 'lucide-react';
import type {
  OntologyTableDef,
  SemanticAccess,
  SemanticPolicies,
  UserProfile,
} from '../types/governance';
import type { PolicyOntologyMeta } from '../lib/api';

const ACCESS_OPTIONS: { value: SemanticAccess; label: string }[] = [
  { value: 'inherit', label: '继承' },
  { value: 'allow', label: '允许' },
  { value: 'deny', label: '禁止' },
];

function lookupSemanticCI(
  map: Record<string, SemanticAccess> | undefined,
  key: string
): SemanticAccess {
  if (!map || !key) return 'inherit';
  if (key in map) return map[key];
  const low = key.trim().toLowerCase();
  for (const [k, v] of Object.entries(map)) {
    if (k.trim().toLowerCase() === low) return v;
  }
  return 'inherit';
}

function schemaOfTable(fullName: string): string {
  const clean = fullName.trim().toLowerCase();
  return clean.includes('.') ? clean.split('.')[0] : '';
}

function resolveTableDomainUI(
  t: OntologyTableDef,
  tableBindings?: Record<string, string>
): { domain: string; explicit: boolean; schema: string } {
  const schema = schemaOfTable(t.fullName);
  const lowFull = t.fullName.trim().toLowerCase();
  const lowId = t.id.trim().toLowerCase();
  if (tableBindings) {
    for (const key of [lowFull, lowId, t.tableName.trim().toLowerCase()]) {
      if (key && tableBindings[key]) {
        return { domain: tableBindings[key], explicit: true, schema };
      }
    }
  }
  return { domain: t.domain || schema, explicit: false, schema };
}

function AccessToggle({
  value,
  disabled,
  onChange,
}: {
  value: SemanticAccess;
  disabled: boolean;
  onChange: (next: SemanticAccess) => void;
}) {
  return (
    <div className="inline-flex items-center gap-0.5 p-0.5 bg-slate-100 rounded-lg shrink-0">
      {ACCESS_OPTIONS.map((opt) => {
        const active = value === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            disabled={disabled}
            onClick={() => onChange(opt.value)}
            className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              disabled ? 'cursor-not-allowed opacity-70' : 'cursor-pointer'
            } ${
              active
                ? opt.value === 'allow'
                  ? 'bg-white text-emerald-800 shadow-xs'
                  : opt.value === 'deny'
                    ? 'bg-white text-red-700 shadow-xs'
                    : 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-500 hover:text-slate-900'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

interface SemanticPolicyPanelProps {
  activeUser: UserProfile;
  isAdmin: boolean;
  meta: PolicyOntologyMeta | null;
  metaLoading: boolean;
  onUpdateSemantic: (layer: keyof SemanticPolicies, key: string, access: SemanticAccess) => void;
  onNavigateOntology?: () => void;
}

export function SemanticPolicyPanel({
  activeUser,
  isAdmin,
  meta,
  metaLoading,
  onUpdateSemantic,
  onNavigateOntology,
}: SemanticPolicyPanelProps) {
  const [keyword, setKeyword] = useState('');
  const sem = activeUser.semanticPolicies || {};
  const isTargetAdmin = activeUser.role === 'admin';
  const disabled = !isAdmin || isTargetAdmin;

  const domainList = meta?.domains || [];
  const entityList = meta?.entities || [];
  const relationList = meta?.relations || [];

  const domainLabelById = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of domainList) {
      m.set(d.id.toLowerCase(), d.label || d.id);
    }
    return m;
  }, [domainList]);

  const q = keyword.trim().toLowerCase();
  const filteredEntities = useMemo(() => {
    if (!q) return entityList;
    return entityList.filter(
      (e) =>
        e.name.toLowerCase().includes(q) ||
        e.id.toLowerCase().includes(q) ||
        e.domain.toLowerCase().includes(q)
    );
  }, [entityList, q]);

  const filteredRelations = useMemo(() => {
    if (!q) return relationList;
    return relationList.filter(
      (r) =>
        r.id.toLowerCase().includes(q) ||
        r.sourceName.toLowerCase().includes(q) ||
        r.targetName.toLowerCase().includes(q) ||
        r.relationType.toLowerCase().includes(q)
    );
  }, [relationList, q]);

  if (metaLoading) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-8 text-center text-xs text-slate-500">
        正在加载本体业务域、实体与关系元数据…
      </div>
    );
  }

  const hasOntologyObjects = entityList.length > 0 || relationList.length > 0;

  return (
    <div className="space-y-5">
      {isTargetAdmin && (
        <div className="bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-xs text-slate-600">
          该用户为管理员（<span className="font-mono">admin</span>），默认豁免全部 L1–L5 限制，以下配置仅对非管理员账号生效。
        </div>
      )}

      {/* L1: Domain / Scope (read definitions from Ontology Center, configure access here) */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-3 flex-wrap">
          <div>
            <h3 className="text-xs font-semibold text-slate-900">
              L1 · 业务域策略（Domain / Scope）
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              业务域结构同步自「本体中心」；此处仅配置授权。显式「禁止」将级联拦截该域下全部表、实体与查询。
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span className="text-[11px] font-mono text-slate-500">
              共 {domainList.length} 个域
            </span>
            {onNavigateOntology && (
              <button
                type="button"
                onClick={onNavigateOntology}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
              >
                前往本体中心管理业务域
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        {domainList.length === 0 ? (
          <div className="px-5 py-8 text-center space-y-2">
            <Layers className="w-4 h-4 text-slate-400 mx-auto" />
            <p className="text-xs text-slate-600">
              本体中心暂无业务域定义，请先前往本体中心创建业务域或同步 PostgreSQL / 本体文件。
            </p>
            {onNavigateOntology && (
              <button
                type="button"
                onClick={onNavigateOntology}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md cursor-pointer"
              >
                打开本体中心
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {domainList.map((dom) => {
              const current = lookupSemanticCI(sem.domains, dom.id);
              return (
                <div
                  key={dom.id}
                  className="px-5 py-3 flex items-center justify-between gap-4 hover:bg-slate-50/60"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <p className="text-sm font-medium text-slate-900 truncate">
                        {dom.label || dom.id}
                      </p>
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
                  <AccessToggle
                    value={current}
                    disabled={disabled}
                    onChange={(next) => onUpdateSemantic('domains', dom.id, next)}
                  />
                </div>
              );
            })}
          </div>
        )}
      </section>

      {hasOntologyObjects && (
        <>
          {/* Filter bar for L2/L3 */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="筛选实体 / 术语 / 关系关键词…"
              className="w-full h-9 pl-8 pr-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/20"
            />
          </div>

          {/* L2: Entity / Term */}
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-slate-900">
                  L2 · 对象 / 实体策略（Entity / Term）
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  「禁止」将隐藏该术语及其关联的物理映射、关系和约束（在本体召回、智能问答与 MCP 中同步生效）。
                </p>
              </div>
              <span className="text-[11px] font-mono text-slate-500 shrink-0">
                {filteredEntities.length}/{entityList.length}
              </span>
            </div>
            {filteredEntities.length === 0 ? (
              <div className="px-5 py-6 text-xs text-slate-500 text-center">无匹配实体/术语</div>
            ) : (
              <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto">
                {filteredEntities.map((ent) => {
                  const current = lookupSemanticCI(sem.entities, ent.id);
                  const domDenied = ent.domain
                    ? lookupSemanticCI(sem.domains, ent.domain) === 'deny'
                    : false;
                  return (
                    <div
                      key={ent.id}
                      className="px-5 py-2.5 flex items-center justify-between gap-3 hover:bg-slate-50/60"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-medium text-slate-900">{ent.name}</span>
                          <span className="text-[11px] font-mono text-slate-400">{ent.type}</span>
                          {ent.domain && (
                            <span className="text-[11px] text-slate-500">
                              域：{domainLabelById.get(ent.domain.toLowerCase()) || ent.domain}
                            </span>
                          )}
                          {domDenied && !isTargetAdmin && (
                            <span className="text-[11px] text-red-700 font-medium">
                              已被 L1 域禁止
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                          {ent.id} · {ent.mappingCount} 个物理映射
                        </p>
                      </div>
                      <AccessToggle
                        value={current}
                        disabled={disabled}
                        onChange={(next) => onUpdateSemantic('entities', ent.id, next)}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* L3: Relation / Link */}
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-slate-900">
                  L3 · 关系 / 链路策略（Relation / Link）
                </h3>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  控制允许召回和展示的跨实体关联关系；禁止后关系将从本体图谱、智能问答与 MCP 语义接口中隐藏。
                </p>
              </div>
              <span className="text-[11px] font-mono text-slate-500 shrink-0">
                {filteredRelations.length}/{relationList.length}
              </span>
            </div>
            {filteredRelations.length === 0 ? (
              <div className="px-5 py-6 text-xs text-slate-500 text-center">无匹配关系</div>
            ) : (
              <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto">
                {filteredRelations.map((rel) => {
                  const current = lookupSemanticCI(sem.relations, rel.id);
                  const srcDenied = lookupSemanticCI(sem.entities, rel.source) === 'deny';
                  const dstDenied = lookupSemanticCI(sem.entities, rel.target) === 'deny';
                  return (
                    <div
                      key={rel.id}
                      className="px-5 py-2.5 flex items-center justify-between gap-4 hover:bg-slate-50/60"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 flex-wrap text-xs text-slate-900">
                          <GitBranch className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          <span className="font-medium">{rel.sourceName}</span>
                          <span className="font-mono text-slate-500">──{rel.relationType}──▶</span>
                          <span className="font-medium">{rel.targetName}</span>
                          {(srcDenied || dstDenied) && !isTargetAdmin && (
                            <span className="text-[11px] text-red-700 font-medium">
                              端点已被 L2 禁止
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-slate-500 truncate mt-0.5">
                          {rel.description || rel.id}
                        </p>
                      </div>
                      <AccessToggle
                        value={current}
                        disabled={disabled}
                        onChange={(next) => onUpdateSemantic('relations', rel.id, next)}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}

export function EffectivePermissionPreview({
  activeUser,
  tables,
  meta,
}: {
  activeUser: UserProfile;
  tables: OntologyTableDef[];
  meta: PolicyOntologyMeta | null;
}) {
  const isTargetAdmin = activeUser.role === 'admin';
  const sem = activeUser.semanticPolicies || {};

  const domainResults = (meta?.domains || []).map((d) => {
    const mode = isTargetAdmin ? 'allow' : lookupSemanticCI(sem.domains, d.id);
    return {
      ...d,
      blocked: !isTargetAdmin && mode === 'deny',
      mode,
    };
  });

  const entityResults = (meta?.entities || []).map((e) => {
    const domBlocked = !isTargetAdmin && Boolean(e.domain) && lookupSemanticCI(sem.domains, e.domain) === 'deny';
    const entBlocked = !isTargetAdmin && lookupSemanticCI(sem.entities, e.id) === 'deny';
    const reason = isTargetAdmin
      ? '管理员豁免'
      : domBlocked
        ? `被 L1 域禁止（${e.domain}）`
        : entBlocked
          ? '被 L2 实体策略禁止'
          : '可继承（受 L5 映射表制约）';
    return {
      ...e,
      blocked: domBlocked || entBlocked,
      reason,
    };
  });

  const relationResults = (meta?.relations || []).map((r) => {
    const relBlocked = !isTargetAdmin && lookupSemanticCI(sem.relations, r.id) === 'deny';
    const srcBlocked = entityResults.some((e) => e.id === r.source && e.blocked);
    const dstBlocked = entityResults.some((e) => e.id === r.target && e.blocked);
    const reason = isTargetAdmin
      ? '管理员豁免'
      : relBlocked
        ? '被 L3 关系策略禁止'
        : srcBlocked || dstBlocked
          ? '关联端点已被上层策略隐藏'
          : '允许（受端点 L5 表制约）';
    return {
      ...r,
      blocked: relBlocked || srcBlocked || dstBlocked,
      reason,
    };
  });

  const tableResults = tables.map((t) => {
    const resolved = resolveTableDomainUI(t, meta?.tableBindings);
    const domBlocked =
      !isTargetAdmin &&
      (resolved.explicit
        ? lookupSemanticCI(sem.domains, resolved.domain) === 'deny'
        : lookupSemanticCI(sem.domains, resolved.domain) === 'deny' ||
          (Boolean(resolved.schema) && lookupSemanticCI(sem.domains, resolved.schema) === 'deny'));
    const pol = activeUser.policies[t.id];
    const tableVisible = Boolean(pol?.visible);
    const maskedCols = Object.entries(pol?.columns || {})
      .filter(([, m]) => m === 'mask')
      .map(([c]) => c);
    const deniedCols = Object.entries(pol?.columns || {})
      .filter(([, m]) => m === 'deny')
      .map(([c]) => c);

    let allowed = true;
    let layer = 'L5 放行';
    let reason = '业务域未禁止且 L5 表已授权可见';

    if (isTargetAdmin) {
      allowed = true;
      layer = '管理员豁免';
      reason = 'admin 角色拥有全量访问权限';
    } else if (domBlocked) {
      allowed = false;
      layer = 'L1 业务域拦截';
      reason = `所属业务域（${resolved.domain}）被显式禁止，即使 L5 勾选可见也会拦截`;
    } else if (!tableVisible) {
      allowed = false;
      layer = 'L5 物理表拦截';
      reason = 'L5 未授权该表可见（默认拒绝）';
    }

    return { table: t, allowed, layer, reason, maskedCols, deniedCols, rowRule: pol?.rowRule || null };
  });

  const allowedTablesCount = tableResults.filter((x) => x.allowed).length;
  const blockedDomainsCount = domainResults.filter((x) => x.blocked).length;
  const blockedEntitiesCount = entityResults.filter((x) => x.blocked).length;
  const blockedRelationsCount = relationResults.filter((x) => x.blocked).length;

  return (
    <div className="space-y-5">
      {/* Compact KPI summary */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div>
          <p className="text-xs text-slate-500">L1 禁止业务域</p>
          <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
            {blockedDomainsCount} / {domainResults.length}
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-500">L2 禁止实体</p>
          <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
            {blockedEntitiesCount} / {entityResults.length}
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-500">L3 阻断关系</p>
          <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
            {blockedRelationsCount} / {relationResults.length}
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-500">最终可见物理表</p>
          <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
            {allowedTablesCount} / {tableResults.length}
          </p>
        </div>
      </div>

      {/* Table effective decision breakdown */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200">
          <h3 className="text-xs font-semibold text-slate-900">
            物理表最终生效权限解释（按 L1 → L5 取最严交集）
          </h3>
        </div>
        {tableResults.length === 0 ? (
          <div className="px-5 py-8 text-xs text-slate-500 text-center">
            暂无已同步的物理表
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {tableResults.map((row) => (
              <div
                key={row.table.id}
                className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    {row.allowed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
                    ) : row.layer.startsWith('L1') ? (
                      <ShieldAlert className="w-4 h-4 text-red-700 shrink-0" />
                    ) : (
                      <ShieldOff className="w-4 h-4 text-slate-400 shrink-0" />
                    )}
                    <span className="text-sm font-medium text-slate-900">
                      {row.table.displayName}
                    </span>
                    <span className="text-[11px] font-mono text-slate-500">
                      {row.table.fullName}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 pl-6">{row.reason}</p>
                  {row.allowed && !isTargetAdmin && (
                    <p className="text-[11px] text-slate-500 pl-6 font-mono">
                      {row.rowRule
                        ? `RLS: ${row.rowRule.column} ${row.rowRule.operator} [${row.rowRule.values.join(', ')}]`
                        : 'RLS: 全量行'}
                      {' · '}
                      脱敏 {row.maskedCols.length} 列 · 禁访 {row.deniedCols.length} 列
                    </p>
                  )}
                </div>
                <span
                  className={`text-xs font-medium shrink-0 self-start sm:self-center ${
                    row.allowed
                      ? 'text-emerald-800'
                      : row.layer.startsWith('L1')
                        ? 'text-red-700'
                        : 'text-slate-500'
                  }`}
                >
                  {row.layer}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
