import { useEffect, useState } from 'react';
import { Plus, RotateCcw, Eye, EyeOff, Lock, ShieldCheck, Database, ArrowRight } from 'lucide-react';
import {
  AutoOntologyRole,
  ColumnAccess,
  DataphinAccountType,
  OntologyTableDef,
  SemanticAccess,
  SemanticPolicies,
  UserProfile,
} from '../types/governance';
import { ACCESS_LABELS, ROLE_LABELS } from '../data/seed';
import {
  api,
  type PolicyChangeLogItem,
  type PolicyOntologyMeta,
  type PolicyVersionSummary,
} from '../lib/api';
import {
  EffectivePermissionPreview,
  SemanticPolicyPanel,
} from './SemanticPolicyPanel';

interface PoliciesViewProps {
  currentUserRole: AutoOntologyRole;
  users: UserProfile[];
  tables: OntologyTableDef[];
  onUpdateUser: (userId: string, updater: (prev: UserProfile) => UserProfile) => void;
  onAddUser: (user: UserProfile) => void;
  onResetDefaults: () => void;
  onNavigateOntology?: () => void;
}

export function PoliciesView({
  currentUserRole,
  users,
  tables,
  onUpdateUser,
  onAddUser,
  onResetDefaults,
  onNavigateOntology,
}: PoliciesViewProps) {
  const isAdmin = currentUserRole === 'admin';
  const [selectedUserId, setSelectedUserId] = useState<string>(users[0]?.id ?? '');
  const [selectedTableId, setSelectedTableId] = useState<string>(tables[0]?.id ?? '');
  const [showAddForm, setShowAddForm] = useState(false);
  const [rightTab, setRightTab] = useState<'semantic' | 'tables' | 'preview' | 'versions'>('tables');
  const [ontologyMeta, setOntologyMeta] = useState<PolicyOntologyMeta | null>(null);
  const [metaLoading, setMetaLoading] = useState(false);
  const [activePolicyVersion, setActivePolicyVersion] = useState<string>('p0');
  const [policyStorageBackend, setPolicyStorageBackend] = useState<string>('json_atomic');
  const [versionHistory, setVersionHistory] = useState<PolicyVersionSummary[]>([]);
  const [changeLogs, setChangeLogs] = useState<PolicyChangeLogItem[]>([]);
  const [versionMsg, setVersionMsg] = useState<string | null>(null);
  const [versionErr, setVersionErr] = useState<string | null>(null);

  const [newName, setNewName] = useState('');
  const [newTitle, setNewTitle] = useState('');
  const [newRegion, setNewRegion] = useState('华南');
  const [newRole, setNewRole] = useState<AutoOntologyRole>('viewer');
  const [newAccountType, setNewAccountType] = useState<DataphinAccountType>('SOURCE_USER_ID');
  const [newDelegationUid, setNewDelegationUid] = useState('');

  useEffect(() => {
    let cancelled = false;
    setMetaLoading(true);
    api
      .getPolicyOntologyMeta()
      .then((res) => {
        if (!cancelled) setOntologyMeta(res);
      })
      .catch(() => {
        if (!cancelled) setOntologyMeta(null);
      })
      .finally(() => {
        if (!cancelled) setMetaLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tables.length]);

  const loadPolicyVersions = () => {
    if (!isAdmin) return;
    api
      .getPolicyVersions()
      .then((res) => {
        setActivePolicyVersion(res.activeVersion);
        setPolicyStorageBackend(res.storageBackend);
        setVersionHistory(res.history || []);
        setChangeLogs(res.changeLogs || []);
      })
      .catch((err) => setVersionErr((err as Error).message));
  };

  useEffect(() => {
    if (rightTab === 'versions' && isAdmin) {
      loadPolicyVersions();
    }
  }, [rightTab, isAdmin]);

  const handleCreateSnapshot = async () => {
    setVersionMsg(null);
    setVersionErr(null);
    try {
      const res = await api.createPolicySnapshot(undefined, '管理员手动保存策略快照');
      setVersionMsg(`已创建策略快照 ${res.snapshot.versionId}`);
      loadPolicyVersions();
    } catch (err) {
      setVersionErr((err as Error).message);
    }
  };

  const handleRollbackVersion = async (versionId: string) => {
    setVersionMsg(null);
    setVersionErr(null);
    try {
      const res = await api.rollbackPolicyVersion(versionId);
      setVersionMsg(`已回滚至快照 ${res.rolledBackTo}（新版本 ${res.activeVersion}），请刷新页面查看最新策略。`);
      loadPolicyVersions();
    } catch (err) {
      setVersionErr((err as Error).message);
    }
  };

  const activeUser = users.find((u) => u.id === selectedUserId) ?? users[0];
  const activeTable = tables.find((t) => t.id === selectedTableId) ?? tables[0];

  const makeDefaultPolicy = (table: OntologyTableDef) => {
    const cols: Record<string, ColumnAccess> = {};
    for (const c of table.columns) {
      cols[c.name] = c.sensitive ? 'mask' : 'allow';
    }
    return {
      visible: activeUser?.role === 'admin',
      allowSampleValues: false,
      rowRule: null,
      columns: cols,
    };
  };

  const activePolicy =
    activeUser && activeTable
      ? activeUser.policies[activeTable.id] || makeDefaultPolicy(activeTable)
      : undefined;

  const handleCreateUser = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newDelegationUid.trim()) return;

    const id = `user_${Date.now().toString(36)}`;
    const defaultPolicies: UserProfile['policies'] = {};
    for (const t of tables) {
      const cols: Record<string, ColumnAccess> = {};
      for (const c of t.columns) {
        cols[c.name] = c.sensitive ? 'mask' : 'allow';
      }
      const regionValues = newRegion
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const hasRegionColumn = t.columns.some((c) => c.name === 'region');
      defaultPolicies[t.id] = {
        visible: newRole === 'admin',
        allowSampleValues: newRole !== 'viewer',
        rowRule:
          newRole !== 'admin' && hasRegionColumn && regionValues.length > 0
            ? {
                column: 'region',
                operator: regionValues.length > 1 ? 'IN' : '=',
                values: regionValues,
              }
            : null,
        columns: cols,
      };
    }

    const created: UserProfile = {
      id,
      name: newName.trim(),
      title: newTitle.trim() || '业务分析用户',
      department: '业务部门',
      region: newRegion.trim() || '华南',
      email: `${id}@example.com`,
      role: newRole,
      accountType: newAccountType,
      delegationUid: newDelegationUid.trim(),
      defaultAuthMethod: 'mcp_oauth_bearer',
      policies: defaultPolicies,
    };

    onAddUser(created);
    setSelectedUserId(created.id);
    setNewName('');
    setNewTitle('');
    setNewDelegationUid('');
    setShowAddForm(false);
  };

  const setColumnAccess = (colName: string, access: ColumnAccess) => {
    if (!activeUser || !activeTable) return;
    onUpdateUser(activeUser.id, (prev) => {
      const existing = prev.policies[activeTable.id] || makeDefaultPolicy(activeTable);
      return {
        ...prev,
        policies: {
          ...prev.policies,
          [activeTable.id]: {
            ...existing,
            columns: {
              ...existing.columns,
              [colName]: access,
            },
          },
        },
      };
    });
  };

  const updateRowFilter = (column: string, value: string) => {
    if (!activeUser || !activeTable) return;
    const trimmed = value.trim();
    const targetCol = column || (activeTable.columns.some((c) => c.name === 'region') ? 'region' : activeTable.columns[0]?.name || 'region');
    onUpdateUser(activeUser.id, (prev) => {
      const existing = prev.policies[activeTable.id] || makeDefaultPolicy(activeTable);
      return {
        ...prev,
        policies: {
          ...prev.policies,
          [activeTable.id]: {
            ...existing,
            rowRule: trimmed
              ? {
                  column: targetCol,
                  operator: trimmed.includes(',') ? 'IN' : '=',
                  values: trimmed
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean),
                }
              : null,
          },
        },
      };
    });
  };

  const updateSemanticPolicy = (
    layer: keyof SemanticPolicies,
    key: string,
    access: SemanticAccess
  ) => {
    if (!activeUser) return;
    onUpdateUser(activeUser.id, (prev) => {
      const prevSem = prev.semanticPolicies || {};
      const nextMap: Record<string, string> = { ...(prevSem[layer] || {}) };
      if (access === 'inherit') {
        delete nextMap[key];
      } else {
        nextMap[key] = access;
      }
      return {
        ...prev,
        semanticPolicies: {
          ...prevSem,
          [layer]: nextMap,
        } as SemanticPolicies,
      };
    });
  };

  const activeTableBinding = activeTable
    ? ontologyMeta?.tableBindings?.[activeTable.fullName.toLowerCase()] ||
      ontologyMeta?.tableBindings?.[activeTable.id.toLowerCase()] ||
      ''
    : '';

  const isActiveTableDomainBlocked = (() => {
    if (!activeUser || !activeTable || activeUser.role === 'admin') return false;
    const domMap = activeUser.semanticPolicies?.domains;
    if (!domMap) return false;
    const schema = activeTable.fullName.includes('.')
      ? activeTable.fullName.split('.')[0].toLowerCase()
      : '';
    const effDomLow = (activeTableBinding || activeTable.domain || '').toLowerCase();
    return Object.entries(domMap).some(([k, v]) => {
      if (v !== 'deny') return false;
      const kl = k.trim().toLowerCase();
      if (activeTableBinding) return kl === effDomLow;
      return kl === effDomLow || (Boolean(schema) && kl === schema);
    });
  })();

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            身份映射与多层数据权限策略
          </h1>
          <p className="text-sm text-slate-600">
            支持 L1 业务域、L2 对象/实体、L3 关系链路与 L5 物理表/列/行（RLS）纵深管控；多层冲突时按最严交集执行。
          </p>
        </div>

        {isAdmin && (
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setShowAddForm((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              新增用户
            </button>
            <button
              type="button"
              onClick={onResetDefaults}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" />
              恢复默认策略
            </button>
          </div>
        )}
      </div>

      {!isAdmin && (
        <div className="bg-slate-50 border border-slate-200 rounded-xl px-4 py-3 text-xs text-slate-600">
          当前为只读视图：仅管理员（admin）可修改用户数据权限、行级过滤条件、字段脱敏策略与代理身份映射。
        </div>
      )}

      {/* Inline Add User Form */}
      {isAdmin && showAddForm && (
        <form
          onSubmit={handleCreateUser}
          className="bg-white border border-slate-200 rounded-xl p-5 grid grid-cols-1 md:grid-cols-6 gap-4 items-end"
        >
          <div className="space-y-1">
            <label className="block text-xs font-medium text-slate-600">姓名</label>
            <input
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="如：陈静"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs font-medium text-slate-600">岗位描述</label>
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="华南销售主管"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs font-medium text-slate-600">account_type</label>
            <select
              value={newAccountType}
              onChange={(e) => setNewAccountType(e.target.value as DataphinAccountType)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="SOURCE_USER_ID">SOURCE_USER_ID</option>
              <option value="ACCOUNT_NAME">ACCOUNT_NAME</option>
              <option value="USER_ID">USER_ID</option>
            </select>
          </div>
          <div className="space-y-1">
            <label className="block text-xs font-medium text-slate-600">delegation_uid</label>
            <input
              type="text"
              required
              value={newDelegationUid}
              onChange={(e) => setNewDelegationUid(e.target.value)}
              placeholder="EMP_E2009"
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs font-medium text-slate-600">大区行权限（默认）</label>
            <input
              type="text"
              value={newRegion}
              onChange={(e) => setNewRegion(e.target.value)}
              placeholder="华南 或 华东,华北"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <div className="flex items-center gap-2">
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as AutoOntologyRole)}
              className="flex-1 px-2.5 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="viewer">只读</option>
              <option value="editor">编辑</option>
              <option value="admin">管理</option>
            </select>
            <button
              type="submit"
              className="px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer whitespace-nowrap"
            >
              添加
            </button>
          </div>
        </form>
      )}

      {/* Main Split Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: User Directory */}
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          <div className="px-4 py-3 bg-slate-50 rounded-t-xl">
            <h2 className="text-xs font-semibold text-slate-600">用户身份目录</h2>
          </div>
          {users.map((u) => {
            const isSelected = activeUser ? u.id === activeUser.id : false;
            const visibleCount = tables.filter((t) => u.policies[t.id]?.visible).length;
            return (
              <button
                key={u.id}
                type="button"
                onClick={() => setSelectedUserId(u.id)}
                className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                  isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                }`}
              >
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900">{u.name}</span>
                  <span className="text-xs text-slate-500">{ROLE_LABELS[u.role]}</span>
                </div>
                <p className="text-xs text-slate-600 mt-0.5">
                  {u.title} · {u.region}
                </p>
                <div className="mt-2 flex items-center justify-between text-[11px] font-mono text-slate-500">
                  <span className="truncate">{u.accountType}={u.delegationUid}</span>
                  <span className="shrink-0 tabular-nums">可见 {visibleCount}/{tables.length} 表</span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Right: Identity Mapping + Table/Column Matrix */}
        <div className="lg:col-span-8 space-y-6">
          {/* Active User Dataphin Proxy Mapping */}
          {activeUser && (
          <div className="bg-white border border-slate-200 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-1">
              <label className="block text-xs text-slate-500">Auto-Ontology 平台角色</label>
              <select
                disabled={!isAdmin}
                value={activeUser.role}
                onChange={(e) =>
                  onUpdateUser(activeUser.id, (prev) => ({
                    ...prev,
                    role: e.target.value as AutoOntologyRole,
                  }))
                }
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600 disabled:bg-slate-50 disabled:text-slate-500 disabled:cursor-not-allowed"
              >
                <option value="viewer">只读访客（viewer）</option>
                <option value="editor">建模编辑（editor）</option>
                <option value="admin">管理员（admin）</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs text-slate-500">Dataphin account_type</label>
              <select
                disabled={!isAdmin}
                value={activeUser.accountType}
                onChange={(e) =>
                  onUpdateUser(activeUser.id, (prev) => ({
                    ...prev,
                    accountType: e.target.value as DataphinAccountType,
                  }))
                }
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600 disabled:bg-slate-50 disabled:text-slate-500 disabled:cursor-not-allowed"
              >
                <option value="SOURCE_USER_ID">SOURCE_USER_ID</option>
                <option value="ACCOUNT_NAME">ACCOUNT_NAME</option>
                <option value="USER_ID">USER_ID</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="block text-xs text-slate-500">delegation_uid 映射值</label>
              <input
                type="text"
                disabled={!isAdmin}
                value={activeUser.delegationUid}
                onChange={(e) =>
                  onUpdateUser(activeUser.id, (prev) => ({
                    ...prev,
                    delegationUid: e.target.value,
                  }))
                }
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 disabled:bg-slate-50 disabled:text-slate-500 disabled:cursor-not-allowed"
              />
            </div>
          </div>
          )}

          {/* Layer switcher tabs */}
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg w-fit flex-wrap">
            {(
              [
                { id: 'semantic', label: '业务域与语义（L1–L3）' },
                { id: 'tables', label: '物理表与字段（L5）' },
                { id: 'preview', label: '生效权限预览' },
                ...(isAdmin ? [{ id: 'versions' as const, label: '策略版本与回滚' }] : []),
              ] as const
            ).map((tab) => {
              const active = rightTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRightTab(tab.id)}
                  className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {rightTab === 'versions' && isAdmin ? (
            <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <h3 className="text-sm font-semibold text-slate-900">
                    策略版本快照与变更追溯
                  </h3>
                  <p className="text-xs text-slate-500 font-mono">
                    当前版本：{activePolicyVersion} · 存储模式：{policyStorageBackend === 'postgres' ? 'PostgreSQL' : 'JSON 原子写入'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleCreateSnapshot()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  创建手动快照
                </button>
              </div>

              {versionMsg && (
                <p className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
                  {versionMsg}
                </p>
              )}
              {versionErr && (
                <p className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                  {versionErr}
                </p>
              )}

              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-slate-700">历史快照（支持一键回滚）</h4>
                {versionHistory.length === 0 ? (
                  <p className="text-xs text-slate-500">暂无快照，策略变更前会自动保存历史快照。</p>
                ) : (
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg text-xs">
                    {versionHistory.map((snap) => (
                      <div key={snap.versionId} className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                        <div className="space-y-0.5">
                          <p className="font-medium text-slate-900">
                            <span className="font-mono text-blue-700 mr-2">{snap.versionId}</span>
                            {snap.label}
                          </p>
                          <p className="text-[11px] text-slate-500">
                            {snap.createdAt.slice(0, 19).replace('T', ' ')} · {snap.createdBy} · {snap.reason}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleRollbackVersion(snap.versionId)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
                        >
                          <RotateCcw className="w-3 h-3" />
                          回滚至此版本
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-slate-700">近期策略变更记录</h4>
                {changeLogs.length === 0 ? (
                  <p className="text-xs text-slate-500">暂无变更记录。</p>
                ) : (
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg text-xs max-h-64 overflow-y-auto">
                    {changeLogs.slice(0, 20).map((log) => (
                      <div key={log.id} className="px-3.5 py-2 flex flex-wrap items-baseline justify-between gap-2">
                        <span className="text-slate-800">{log.summary}</span>
                        <span className="font-mono text-[11px] text-slate-500">
                          {log.policyVersion} · {log.actorName} · {log.timestamp.slice(0, 16).replace('T', ' ')}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : rightTab === 'semantic' && activeUser ? (
            <SemanticPolicyPanel
              activeUser={activeUser}
              isAdmin={isAdmin}
              meta={ontologyMeta}
              metaLoading={metaLoading}
              onUpdateSemantic={updateSemanticPolicy}
              onNavigateOntology={onNavigateOntology}
            />
          ) : rightTab === 'preview' && activeUser ? (
            <EffectivePermissionPreview
              activeUser={activeUser}
              tables={tables}
              meta={ontologyMeta}
            />
          ) : !activeTable ? (
            <div className="bg-white border border-slate-200 rounded-xl p-10 flex flex-col items-center text-center gap-3">
              <div className="w-10 h-10 rounded-full bg-slate-100 flex items-center justify-center text-slate-500">
                <Database className="w-5 h-5" />
              </div>
              <div className="space-y-1 max-w-md">
                <h3 className="text-sm font-semibold text-slate-900">暂无已同步的本体数据表</h3>
                <p className="text-xs text-slate-500 leading-relaxed">
                  已移除内置测试用例数据表。请前往本体中心从 PostgreSQL 同步或导入真实本体后，再在此配置表级可见性、行级过滤与字段脱敏策略。
                </p>
              </div>
              {onNavigateOntology && (
                <button
                  type="button"
                  onClick={onNavigateOntology}
                  className="mt-1 inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors cursor-pointer"
                >
                  前往本体中心同步
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          ) : (
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex items-center gap-1 p-2 bg-slate-50 border-b border-slate-200 overflow-x-auto">
              {tables.map((t) => {
                const isSelected = t.id === activeTable.id;
                const isVisible = Boolean(activeUser?.policies[t.id]?.visible);
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setSelectedTableId(t.id)}
                    className={`flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-white text-slate-900 shadow-xs border border-slate-200'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {isVisible ? (
                      <Eye className="w-3.5 h-3.5 text-emerald-700" />
                    ) : (
                      <EyeOff className="w-3.5 h-3.5 text-slate-400" />
                    )}
                    <span>{t.displayName}</span>
                  </button>
                );
              })}
            </div>

            {/* L1 domain override warning */}
            {isActiveTableDomainBlocked && (
              <div className="px-5 py-2.5 bg-red-50 border-b border-red-200 text-xs text-red-800">
                注意：当前表所属业务域已被 L1 业务域策略显式禁止，即使下方勾选「本体召回可见」，该用户仍会被拦截。
              </div>
            )}

            {/* Table-Level Controls */}
            {activePolicy && (
              <div className="p-5 border-b border-slate-200 grid grid-cols-1 md:grid-cols-3 gap-5 items-center">
                <div className="space-y-1.5">
                  <p className="font-mono text-xs text-slate-500">{activeTable.fullName}</p>
                  <p className="text-sm text-slate-700">{activeTable.description}</p>
                  <div className="flex items-center gap-2 pt-0.5 text-[11px] text-slate-500">
                    <span>所属业务域：</span>
                    <span className="font-mono text-slate-700">
                      {(() => {
                        const eff = activeTableBinding || activeTable.domain;
                        const match = (ontologyMeta?.domains || []).find(
                          (d) => d.id.toLowerCase() === (eff || '').toLowerCase()
                        );
                        return match?.label && match.label !== eff
                          ? `${match.label} (${eff})`
                          : eff;
                      })()}
                    </span>
                    {onNavigateOntology && (
                      <button
                        type="button"
                        onClick={onNavigateOntology}
                        className="text-blue-700 hover:text-blue-800 cursor-pointer"
                      >
                        在本体中心调整
                      </button>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-5">
                  <label className={`inline-flex items-center gap-2 text-sm text-slate-800 ${isAdmin ? 'cursor-pointer' : 'opacity-70 cursor-not-allowed'}`}>
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={activePolicy.visible}
                      onChange={(e) =>
                        onUpdateUser(activeUser.id, (prev) => {
                          const existing = prev.policies[activeTable.id] || makeDefaultPolicy(activeTable);
                          return {
                            ...prev,
                            policies: {
                              ...prev.policies,
                              [activeTable.id]: {
                                ...existing,
                                visible: e.target.checked,
                              },
                            },
                          };
                        })
                      }
                      className="w-4 h-4 accent-blue-700 rounded disabled:cursor-not-allowed"
                    />
                    本体召回可见
                  </label>
                  <label className={`inline-flex items-center gap-2 text-sm text-slate-800 ${isAdmin ? 'cursor-pointer' : 'opacity-70 cursor-not-allowed'}`}>
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={activePolicy.allowSampleValues}
                      onChange={(e) =>
                        onUpdateUser(activeUser.id, (prev) => {
                          const existing = prev.policies[activeTable.id] || makeDefaultPolicy(activeTable);
                          return {
                            ...prev,
                            policies: {
                              ...prev.policies,
                              [activeTable.id]: {
                                ...existing,
                                allowSampleValues: e.target.checked,
                              },
                            },
                          };
                        })
                      }
                      className="w-4 h-4 accent-blue-700 rounded disabled:cursor-not-allowed"
                    />
                    允许非敏样本
                  </label>
                </div>

                <div className="space-y-1">
                  <label className="block text-xs text-slate-500">
                    行级过滤（字段 + 取值，留空表示全量）
                  </label>
                  <div className="flex items-center gap-2">
                    <select
                      disabled={!isAdmin}
                      value={
                        activePolicy.rowRule?.column ||
                        (activeTable.columns.some((c) => c.name === 'region')
                          ? 'region'
                          : activeTable.columns[0]?.name || '')
                      }
                      onChange={(e) =>
                        updateRowFilter(
                          e.target.value,
                          activePolicy.rowRule ? activePolicy.rowRule.values.join(', ') : ''
                        )
                      }
                      className="px-2 py-1.5 text-xs font-mono border border-slate-300 rounded-lg bg-white max-w-[130px] disabled:bg-slate-50 disabled:text-slate-500 disabled:cursor-not-allowed"
                    >
                      {activeTable.columns.map((c) => (
                        <option key={c.name} value={c.name}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                    <input
                      type="text"
                      disabled={!isAdmin}
                      value={activePolicy.rowRule ? activePolicy.rowRule.values.join(', ') : ''}
                      onChange={(e) =>
                        updateRowFilter(
                          activePolicy.rowRule?.column ||
                            (activeTable.columns.some((c) => c.name === 'region')
                              ? 'region'
                              : activeTable.columns[0]?.name || 'region'),
                          e.target.value
                        )
                      }
                      placeholder="例：华东 或 华东, 华北"
                      className="flex-1 min-w-0 px-3 py-1.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 disabled:bg-slate-50 disabled:text-slate-500 disabled:cursor-not-allowed"
                    />
                  </div>
                </div>
              </div>
            )}

            {/* Column ACL Grid */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[620px]">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                    <th className="py-2.5 px-4">字段名</th>
                    <th className="py-2.5 px-4">业务含义 / 类型</th>
                    <th className="py-2.5 px-4">敏感级别</th>
                    <th className="py-2.5 px-4 text-right">列级访问策略</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-sm">
                  {activeTable.columns.map((col) => {
                    const current = activePolicy?.columns[col.name] ?? 'allow';
                    return (
                      <tr key={col.name} className="hover:bg-slate-50/60">
                        <td className="py-3 px-4 font-mono text-xs text-slate-900">{col.name}</td>
                        <td className="py-3 px-4">
                          <span className="text-slate-900 font-medium">{col.label}</span>
                          <span className="text-slate-400 mx-1.5">·</span>
                          <span className="font-mono text-xs text-slate-500">{col.type}</span>
                        </td>
                        <td className="py-3 px-4 text-xs">
                          {col.sensitive ? (
                            <span className="inline-flex items-center gap-1 text-amber-800 font-medium">
                              <Lock className="w-3.5 h-3.5" />
                              敏感（禁样本）
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-slate-500">
                              <ShieldCheck className="w-3.5 h-3.5 text-slate-400" />
                              常规字段
                            </span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <div className="inline-flex items-center gap-1 p-0.5 bg-slate-100 rounded-lg">
                            {(['allow', 'mask', 'deny'] as ColumnAccess[]).map((opt) => {
                              const active = current === opt;
                              return (
                                <button
                                  key={opt}
                                  type="button"
                                  disabled={!isAdmin}
                                  onClick={() => setColumnAccess(col.name, opt)}
                                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                                    isAdmin ? 'cursor-pointer' : 'cursor-not-allowed opacity-75'
                                  } ${
                                    active
                                      ? opt === 'allow'
                                        ? 'bg-white text-emerald-800 shadow-xs'
                                        : opt === 'mask'
                                          ? 'bg-white text-amber-800 shadow-xs'
                                          : 'bg-white text-red-700 shadow-xs'
                                      : 'text-slate-500 hover:text-slate-900'
                                  }`}
                                >
                                  {ACCESS_LABELS[opt]}
                                </button>
                              );
                            })}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
          )}
        </div>
      </div>
    </div>
  );
}
