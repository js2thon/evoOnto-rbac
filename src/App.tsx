/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import {
  Layers,
  KeyRound,
  Users,
  ShieldCheck,
  TerminalSquare,
  ClipboardList,
  Menu,
  X,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  Network,
  MessageSquare,
  Cpu,
} from 'lucide-react';
import {
  AuditLogEntry,
  NavView,
  OntologyTableDef,
  SimulatorOptions,
  UserProfile,
} from './types/governance';
import {
  DEFAULT_SIMULATOR_OPTIONS,
  ONTOLOGY_TABLES,
  ROLE_LABELS,
} from './data/seed';
import {
  api,
  setAuthToken,
  type AuthStatus,
  type AuthUser,
} from './lib/api';
import { AuthGate } from './components/AuthGate';
import { OverviewView } from './components/OverviewView';
import { SsoConfigView } from './components/SsoConfigView';
import { UsersView } from './components/UsersView';
import { PoliciesView } from './components/PoliciesView';
import { SimulatorView } from './components/SimulatorView';
import { AuditView } from './components/AuditView';
import { OntologyView } from './components/OntologyView';
import { AskView } from './components/AskView';
import { LlmConfigView } from './components/LlmConfigView';

interface NavSection {
  key: string;
  label: string;
  subtitle: string;
  items: { id: NavView; label: string; routeHint: string; icon: typeof Layers }[];
}

const NAV_SECTIONS: NavSection[] = [
  {
    key: 'ontology-center',
    label: '本体管理',
    subtitle: 'Ontology Studio',
    items: [
      { id: 'ontology', label: '本体中心', routeHint: '/ontology', icon: Network },
      { id: 'ask', label: '智能问答', routeHint: '/ask', icon: MessageSquare },
    ],
  },
  {
    key: 'content-setup',
    label: '内容配置',
    subtitle: 'Content Setup',
    items: [
      { id: 'overview', label: '方案架构', routeHint: '/settings/overview', icon: Layers },
      { id: 'llm', label: '大模型配置', routeHint: '/settings/llm', icon: Cpu },
      { id: 'simulator', label: '问答仿真', routeHint: '/settings/semantic-input', icon: TerminalSquare },
    ],
  },
  {
    key: 'access-security',
    label: '访问与安全',
    subtitle: 'Access & Security',
    items: [
      { id: 'users', label: '用户与角色', routeHint: '/settings/users', icon: Users },
      { id: 'sso', label: 'SSO 与认证', routeHint: '/settings/sso', icon: KeyRound },
      { id: 'policies', label: '数据权限', routeHint: '/settings/data-permissions', icon: ShieldCheck },
    ],
  },
  {
    key: 'data-management',
    label: '数据管理',
    subtitle: 'Data Management',
    items: [
      { id: 'audit', label: '审计记录', routeHint: '/settings/import-export', icon: ClipboardList },
    ],
  },
];

const VIEW_TITLES: Record<NavView, string> = {
  ontology: 'EvoOntology 本体中心',
  ask: '本体智能问答',
  overview: '方案架构总览',
  llm: '大模型配置（OpenAI 兼容）',
  sso: 'SSO 单点登录与 API Token 管理',
  users: '用户目录与 RBAC 角色管理',
  policies: '身份映射与数据权限策略',
  simulator: 'MCP 问答权限仿真工作台',
  audit: '权限校验审计记录',
};

const VIEW_SECTION_LABELS: Record<NavView, string> = {
  ontology: '本体管理',
  ask: '本体管理',
  overview: '内容配置',
  llm: '内容配置',
  simulator: '内容配置',
  users: '访问与安全',
  sso: '访问与安全',
  policies: '访问与安全',
  audit: '数据管理',
};

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<NavView>('ontology');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const [users, setUsers] = useState<AuthUser[]>([]);
  const [ontologyTables, setOntologyTables] = useState<OntologyTableDef[]>(ONTOLOGY_TABLES);
  const [options, setOptions] = useState<SimulatorOptions>(DEFAULT_SIMULATOR_OPTIONS);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  useEffect(() => {
    api
      .authStatus()
      .then((s) => setAuthStatus(s))
      .catch((err) => setBootError((err as Error).message || '无法连接后端服务。'));
  }, []);

  const refreshOntologyTables = useCallback(async () => {
    try {
      const res = await api.getOntologyTables();
      if (Array.isArray(res.tables) && res.tables.length > 0) {
        setOntologyTables(res.tables);
      }
    } catch {
      // Keep current tables on transient error
    }
  }, []);

  const refreshWorkspace = useCallback(async () => {
    const [usersRes, optionsRes, auditRes, tablesRes] = await Promise.all([
      api.listUsers(),
      api.getOptions(),
      api.listAudit(),
      api.getOntologyTables().catch(() => ({ tables: ONTOLOGY_TABLES })),
    ]);
    setUsers(usersRes.users);
    setOptions(optionsRes.options);
    setAuditLogs(auditRes.logs);
    setOntologyTables(tablesRes.tables);
  }, []);

  const handleAuthenticated = async (user: AuthUser) => {
    setCurrentUser(user);
    try {
      await refreshWorkspace();
      const s = await api.authStatus();
      setAuthStatus(s);
    } catch (err) {
      setBootError((err as Error).message);
    }
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session regardless
    }
    setAuthToken(null);
    setCurrentUser(null);
    setUsers([]);
    setAuditLogs([]);
    setActiveView('ontology');
    const s = await api.authStatus().catch(() => authStatus);
    if (s) setAuthStatus(s);
  };

  const handleUpdateUserPolicy = (
    userId: string,
    updater: (prev: UserProfile) => UserProfile
  ) => {
    const existing = users.find((u) => u.id === userId);
    if (!existing) return;
    const updated = updater(existing) as AuthUser;

    // Optimistic UI update + real server persistence
    setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, ...updated } : u)));

    // Persist changed table policies & identity fields
    if (
      updated.role !== existing.role ||
      updated.accountType !== existing.accountType ||
      updated.delegationUid !== existing.delegationUid
    ) {
      api
        .updateUser(userId, {
          role: updated.role,
          accountType: updated.accountType,
          delegationUid: updated.delegationUid,
        })
        .catch(() => refreshWorkspace());
    }

    for (const tbl of ontologyTables) {
      const prevPolicy = existing.policies[tbl.id];
      const nextPolicy = updated.policies[tbl.id];
      if (nextPolicy && JSON.stringify(prevPolicy) !== JSON.stringify(nextPolicy)) {
        api.saveUserPolicy(userId, tbl.id, nextPolicy).catch(() => refreshWorkspace());
      }
    }

    if (
      JSON.stringify(existing.semanticPolicies || {}) !==
      JSON.stringify(updated.semanticPolicies || {})
    ) {
      api
        .saveUserSemanticPolicy(userId, updated.semanticPolicies || {})
        .catch(() => refreshWorkspace());
    }
  };

  const handleAddUser = async (user: UserProfile) => {
    try {
      await api.createUser({
        name: user.name,
        email: user.email,
        title: user.title,
        region: user.region,
        role: user.role,
        accountType: user.accountType,
        delegationUid: user.delegationUid,
        source: 'sso',
      });
      await refreshWorkspace();
    } catch {
      await refreshWorkspace();
    }
  };

  const handleResetDefaults = async () => {
    try {
      const res = await api.resetPolicies();
      setUsers(res.users);
      setOptions(res.options);
    } catch {
      // Ignore if non-admin
    }
  };

  const handleOptionsChange = (next: SimulatorOptions) => {
    setOptions(next);
    if (currentUser?.role === 'admin' || currentUser?.role === 'editor') {
      api.saveOptions(next).catch(() => {});
    }
  };

  const handleClearLogs = async () => {
    try {
      await api.clearAudit();
      setAuditLogs([]);
    } catch {
      // Ignore if non-admin
    }
  };

  const refreshAuditLogs = useCallback(() => {
    api
      .listAudit()
      .then((r) => setAuditLogs(r.logs))
      .catch(() => {});
  }, []);

  const handleNavigate = (view: NavView) => {
    setActiveView(view);
    setMobileMenuOpen(false);
    if (view === 'audit') {
      refreshAuditLogs();
    }
  };

  if (bootError && !authStatus) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 p-6">
        <div className="bg-white border border-slate-200 rounded-xl p-6 max-w-md w-full space-y-2 text-center">
          <p className="text-sm font-semibold text-slate-900">服务连接异常</p>
          <p className="text-xs text-slate-600">{bootError}</p>
        </div>
      </div>
    );
  }

  if (!authStatus) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 text-sm text-slate-500">
        正在加载认证状态…
      </div>
    );
  }

  if (!currentUser) {
    return <AuthGate status={authStatus} onAuthenticated={handleAuthenticated} />;
  }

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop Sidebar (mirrors upstream SettingsPanelLayout + SettingsNav) */}
      <aside
        className={`hidden lg:flex lg:flex-col shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen transition-[width] duration-200 ${
          sidebarCollapsed ? 'w-14' : 'w-60'
        }`}
      >
        <div
          className={`h-16 flex items-center border-b border-slate-200 ${
            sidebarCollapsed ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => handleNavigate('ontology')}
              className="text-left font-display text-sm font-bold tracking-tight text-slate-900 whitespace-nowrap truncate cursor-pointer"
            >
              EvoOntology 管控台
            </button>
          )}
          <button
            type="button"
            onClick={() => setSidebarCollapsed((prev) => !prev)}
            aria-label={sidebarCollapsed ? '展开侧栏导航' : '收起侧栏导航'}
            title={sidebarCollapsed ? '展开导航' : '收起导航'}
            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-md transition-colors cursor-pointer shrink-0"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="w-4 h-4" />
            ) : (
              <PanelLeftClose className="w-4 h-4" />
            )}
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto p-2.5 space-y-5">
          {NAV_SECTIONS.map((section, sectionIdx) => (
            <div key={section.key} className="space-y-1">
              {sidebarCollapsed ? (
                sectionIdx > 0 && <div className="h-px bg-slate-200 mx-1 mb-2" />
              ) : (
                <div className="px-2.5 pb-1">
                  <p className="text-[11px] font-semibold tracking-wide text-slate-500 uppercase truncate">
                    {section.label}
                  </p>
                </div>
              )}
              {section.items.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavigate(item.id)}
                    title={sidebarCollapsed ? `${section.label} · ${item.label}` : item.routeHint}
                    className={`w-full flex items-center rounded-lg text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                      sidebarCollapsed
                        ? 'justify-center p-2'
                        : 'gap-2.5 px-2.5 py-2'
                    } ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div
          className={`border-t border-slate-200 text-xs text-slate-500 ${
            sidebarCollapsed ? 'p-2 flex justify-center' : 'p-4 space-y-1'
          }`}
        >
          {sidebarCollapsed ? (
            <span
              title={`${currentUser.name} · ${ROLE_LABELS[currentUser.role]}`}
              className="w-7 h-7 rounded-md bg-slate-100 text-slate-700 font-semibold text-xs flex items-center justify-center"
            >
              {currentUser.name.slice(0, 1).toUpperCase()}
            </span>
          ) : (
            <>
              <p className="font-medium text-slate-700 truncate">{currentUser.name}</p>
              <p className="truncate font-mono text-[11px]">
                {ROLE_LABELS[currentUser.role]} · {currentUser.delegationUid}
              </p>
            </>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-64 max-w-[80vw] bg-white h-full border-r border-slate-200 flex flex-col z-10">
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200">
              <span className="font-display text-sm font-bold text-slate-900">
                EvoOntology 管控台
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="关闭菜单"
                className="p-1.5 text-slate-600 hover:text-slate-900 rounded-md cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto p-3 space-y-5">
              {NAV_SECTIONS.map((section) => (
                <div key={section.key} className="space-y-1">
                  <p className="px-2.5 pb-1 text-[11px] font-semibold tracking-wide text-slate-500 uppercase">
                    {section.label}
                  </p>
                  {section.items.map((item) => {
                    const Icon = item.icon;
                    const active = activeView === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => handleNavigate(item.id)}
                        className={`w-full flex items-center gap-2.5 px-2.5 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                          active
                            ? 'bg-slate-900 text-white'
                            : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                        }`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span>{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 lg:h-16 bg-white border-b border-slate-200 px-4 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="打开导航菜单"
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 hover:text-slate-900 rounded-md cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 whitespace-nowrap">
              <span className="hidden sm:inline text-slate-500">Settings</span>
              <span className="hidden sm:inline text-slate-300">/</span>
              <span className="hidden md:inline text-slate-500">
                {VIEW_SECTION_LABELS[activeView]}
              </span>
              <span className="hidden md:inline text-slate-300">/</span>
              <span className="font-medium text-slate-900 truncate">
                {VIEW_TITLES[activeView]}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            退出登录
          </button>
        </header>

        <main
          className={`flex-1 px-4 sm:px-6 lg:px-10 py-8 w-full mx-auto ${
            activeView === 'ontology' ? 'max-w-[1680px]' : 'max-w-[1320px]'
          }`}
        >
          {activeView === 'ontology' && (
            <OntologyView
              currentUserRole={currentUser.role}
              onNavigatePolicies={() => handleNavigate('policies')}
              onNavigateLlm={() => handleNavigate('llm')}
              onOntologyUpdated={() => {
                void refreshOntologyTables();
              }}
            />
          )}

          {activeView === 'ask' && (
            <AskView
              onAuditUpdated={() => {
                api.listAudit().then((r) => setAuditLogs(r.logs)).catch(() => {});
              }}
              onNavigateOntology={() => handleNavigate('ontology')}
              onNavigateLlm={() => handleNavigate('llm')}
            />
          )}

          {activeView === 'llm' && (
            <LlmConfigView currentUser={currentUser} />
          )}

          {activeView === 'overview' && (
            <OverviewView
              visibleUserCount={users.length}
              tableCount={ontologyTables.length}
              auditCount={auditLogs.length}
              onNavigate={handleNavigate}
            />
          )}

          {activeView === 'sso' && (
            <SsoConfigView
              currentUser={currentUser}
              onUserProvisioned={() => {
                refreshWorkspace().catch(() => {});
              }}
            />
          )}

          {activeView === 'users' && (
            <UsersView
              currentUser={currentUser}
              users={users}
              onRefresh={refreshWorkspace}
            />
          )}

          {activeView === 'policies' && (
            <PoliciesView
              currentUserRole={currentUser.role}
              users={users}
              tables={ontologyTables}
              onUpdateUser={handleUpdateUserPolicy}
              onAddUser={handleAddUser}
              onResetDefaults={handleResetDefaults}
              onNavigateOntology={() => handleNavigate('ontology')}
            />
          )}

          {activeView === 'simulator' && (
            <SimulatorView
              currentUserRole={currentUser.role}
              users={users}
              tables={ontologyTables}
              options={options}
              onOptionsChange={handleOptionsChange}
              onAuditUpdated={() => {
                api.listAudit().then((r) => setAuditLogs(r.logs)).catch(() => {});
              }}
            />
          )}

          {activeView === 'audit' && (
            <AuditView
              logs={auditLogs}
              onRefresh={refreshAuditLogs}
              onClearLogs={handleClearLogs}
            />
          )}
        </main>
      </div>
    </div>
  );
}
