import { useEffect, useState } from 'react';
import {
  Save,
  RefreshCw,
  Plus,
  Trash2,
  Copy,
  Check,
  KeyRound,
  UserCheck,
} from 'lucide-react';
import {
  api,
  type ApiTokenMeta,
  type ApiTokenScope,
  type AuthUser,
  type SsoProviderConfig,
} from '../lib/api';

const SCOPE_LABELS: Record<ApiTokenScope, string> = {
  'semantics:read': '语义读取',
  'sql:execute': 'SQL 查询',
  'metrics:read': '指标查询',
  'ontology:propose': '本体提案',
};
const ALL_SCOPES: ApiTokenScope[] = [
  'semantics:read',
  'sql:execute',
  'metrics:read',
  'ontology:propose',
];
import type { AutoOntologyRole, DataphinAccountType } from '../types/governance';
import { ROLE_LABELS } from '../data/seed';

interface SsoConfigViewProps {
  currentUser: AuthUser;
  onUserProvisioned: () => void;
}

export function SsoConfigView({ currentUser, onUserProvisioned }: SsoConfigViewProps) {
  const isAdmin = currentUser.role === 'admin';

  const [config, setConfig] = useState<SsoProviderConfig | null>(null);
  const [clientSecretSet, setClientSecretSet] = useState(false);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [discovering, setDiscovering] = useState(false);

  const [newGroup, setNewGroup] = useState('');
  const [newGroupRole, setNewGroupRole] = useState<AutoOntologyRole>('viewer');

  const [claimsJson, setClaimsJson] = useState(
    JSON.stringify(
      {
        sub: 'EMP_E2088',
        employee_id: 'EMP_E2088',
        email: 'chen.jing@example.com',
        name: '陈静',
        groups: ['bi-analysts'],
      },
      null,
      2
    )
  );
  const [provisionOnTest, setProvisionOnTest] = useState(true);
  const [testResult, setTestResult] = useState<string | null>(null);

  // API Tokens state
  const [tokens, setTokens] = useState<ApiTokenMeta[]>([]);
  const [tokenName, setTokenName] = useState('');
  const [tokenDays, setTokenDays] = useState(30);
  const [tokenScopes, setTokenScopes] = useState<ApiTokenScope[]>([
    'semantics:read',
    'sql:execute',
    'metrics:read',
  ]);
  const [mintedToken, setMintedToken] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const tokenRes = await api.listTokens();
      setTokens(tokenRes.tokens);
      if (isAdmin) {
        const ssoRes = await api.getSsoConfig();
        setConfig(ssoRes.config);
        setClientSecretSet(ssoRes.clientSecretConfigured);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [isAdmin]);

  const handleSaveConfig = async () => {
    if (!config) return;
    setSaving(true);
    setMessage(null);
    setError(null);
    try {
      const res = await api.saveSsoConfig(config);
      setConfig(res.config);
      setClientSecretSet(res.clientSecretConfigured);
      setMessage('SSO / OIDC 配置已保存到服务端。');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleDiscover = async () => {
    if (!config?.issuerUrl) return;
    setDiscovering(true);
    setMessage(null);
    setError(null);
    try {
      const meta = await api.discoverOidc(config.issuerUrl);
      setConfig({
        ...config,
        authorizationEndpoint: meta.authorizationEndpoint,
        tokenEndpoint: meta.tokenEndpoint,
        jwksUri: meta.jwksUri,
      });
      setMessage('已自动拉取并填充 OIDC Discovery 端点，请记得点击保存。');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setDiscovering(false);
    }
  };

  const handleAddMapping = () => {
    if (!config || !newGroup.trim()) return;
    setConfig({
      ...config,
      groupRoleMappings: [
        ...config.groupRoleMappings,
        { group: newGroup.trim(), role: newGroupRole },
      ],
    });
    setNewGroup('');
  };

  const handleRemoveMapping = (index: number) => {
    if (!config) return;
    setConfig({
      ...config,
      groupRoleMappings: config.groupRoleMappings.filter((_, i) => i !== index),
    });
  };

  const handleTestClaims = async () => {
    setError(null);
    setTestResult(null);
    try {
      const parsed = JSON.parse(claimsJson) as Record<string, unknown>;
      const res = await api.testSsoClaims(parsed, provisionOnTest);
      setTestResult(
        `映射成功：${res.name} (${res.email}) → role=${res.mappedRole}，${res.accountType}=${res.delegationUid}${
          res.provisionedUser ? '，已自动同步至用户目录' : ''
        }`
      );
      if (res.provisionedUser) {
        onUserProvisioned();
      }
    } catch (err) {
      setError((err as Error).message || 'Claims JSON 解析失败。');
    }
  };

  const toggleTokenScope = (scope: ApiTokenScope) => {
    setTokenScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokenName.trim()) return;
    if (tokenScopes.length === 0) {
      setError('请至少选择一个 API Token 作用域。');
      return;
    }
    setError(null);
    setMintedToken(null);
    try {
      const res = await api.createToken(tokenName.trim(), tokenDays, tokenScopes);
      setMintedToken(res.token);
      setTokenName('');
      setTokens((prev) => [res.meta, ...prev]);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleRotateToken = async (id: string) => {
    setError(null);
    setMintedToken(null);
    try {
      const res = await api.rotateToken(id);
      setMintedToken(res.token);
      setTokens((prev) => [res.meta, ...prev.filter((t) => t.id !== id)]);
      setMessage('Token 已轮换，旧凭证已立即吊销，请复制新 Token。');
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleRevokeToken = async (id: string) => {
    setError(null);
    try {
      await api.revokeToken(id);
      setTokens((prev) => prev.filter((t) => t.id !== id));
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const copyToken = async () => {
    if (!mintedToken) return;
    await navigator.clipboard.writeText(mintedToken);
    setCopiedToken(true);
    setTimeout(() => setCopiedToken(false), 1800);
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            SSO 单点登录与 API Token 管理
          </h1>
          <p className="text-sm text-slate-600">
            配置企业 OIDC SSO 参数、Claim 与 Dataphin <span className="font-mono text-xs">delegation_uid</span> 映射关系及用户组到 RBAC 角色的自动映射规则；同时管理个人 API Token（仅存 SHA-256 哈希）。
          </p>
        </div>

        {isAdmin && config && (
          <button
            type="button"
            disabled={saving}
            onClick={handleSaveConfig}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
          >
            <Save className="w-4 h-4" />
            {saving ? '保存中…' : '保存 SSO 配置'}
          </button>
        )}
      </div>

      {message && (
        <p className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg px-4 py-2.5">
          {message}
        </p>
      )}
      {error && (
        <p className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-4 py-2.5">
          {error}
        </p>
      )}

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-xl p-8 text-sm text-slate-500">
          正在读取认证配置…
        </div>
      ) : (
        <>
          {/* Admin SSO Configuration */}
          {isAdmin && config ? (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
              <div className="xl:col-span-7 bg-white border border-slate-200 rounded-xl p-6 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900">
                      OIDC Provider 基础配置
                    </h2>
                    <p className="text-xs text-slate-500 mt-0.5">
                      服务端 SSO_CLIENT_SECRET：{clientSecretSet ? '已通过环境变量注入' : '未配置（请在 .env / Secrets 中设置）'}
                    </p>
                  </div>

                  <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.enabled}
                      onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
                      className="w-4 h-4 accent-blue-700"
                    />
                    启用 SSO 登录
                  </label>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                  <div className="space-y-1">
                    <label className="block text-xs text-slate-500">Provider 显示名称</label>
                    <input
                      type="text"
                      value={config.name}
                      onChange={(e) => setConfig({ ...config, name: e.target.value })}
                      className="w-full px-3 py-2 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs text-slate-500">Client ID</label>
                    <input
                      type="text"
                      value={config.clientId}
                      onChange={(e) => setConfig({ ...config, clientId: e.target.value })}
                      placeholder="auto-ontology-prod"
                      className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1 md:col-span-2">
                    <label className="block text-xs text-slate-500">
                      OIDC Issuer URL（仅允许公网 https://，内置内网地址拦截）
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        type="url"
                        value={config.issuerUrl}
                        onChange={(e) => setConfig({ ...config, issuerUrl: e.target.value })}
                        placeholder="https://sso.company.com/realms/enterprise"
                        className="flex-1 px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                      <button
                        type="button"
                        disabled={discovering || !config.issuerUrl}
                        onClick={handleDiscover}
                        className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap cursor-pointer disabled:opacity-50"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${discovering ? 'animate-spin' : ''}`} />
                        自动发现端点
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1 md:col-span-2">
                    <label className="block text-xs text-slate-500">回调地址（Redirect URI）</label>
                    <input
                      type="text"
                      value={config.redirectUri}
                      onChange={(e) => setConfig({ ...config, redirectUri: e.target.value })}
                      className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="block text-xs text-slate-500">Dataphin account_type</label>
                    <select
                      value={config.accountType}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          accountType: e.target.value as DataphinAccountType,
                        })
                      }
                      className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      <option value="SOURCE_USER_ID">SOURCE_USER_ID</option>
                      <option value="ACCOUNT_NAME">ACCOUNT_NAME</option>
                      <option value="USER_ID">USER_ID</option>
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs text-slate-500">delegation_uid 来源 Claim</label>
                    <input
                      type="text"
                      value={config.delegationClaim}
                      onChange={(e) =>
                        setConfig({ ...config, delegationClaim: e.target.value })
                      }
                      placeholder="employee_id"
                      className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="block text-xs text-slate-500">JWKS URI</label>
                    <input
                      type="text"
                      value={config.jwksUri}
                      onChange={(e) => setConfig({ ...config, jwksUri: e.target.value })}
                      placeholder="https://.../protocol/openid-connect/certs"
                      className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs text-slate-500">默认未匹配组角色</label>
                    <select
                      value={config.defaultRole}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          defaultRole: e.target.value as AutoOntologyRole,
                        })
                      }
                      className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      <option value="viewer">只读访客（viewer）</option>
                      <option value="editor">建模编辑（editor）</option>
                      <option value="admin">管理员（admin）</option>
                    </select>
                  </div>
                </div>

                {/* Group -> Role Mapping */}
                <div className="pt-4 border-t border-slate-200 space-y-3">
                  <h3 className="text-sm font-semibold text-slate-900">
                    SSO 用户组 → Auto-Ontology 角色映射
                  </h3>
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                    {config.groupRoleMappings.map((m, idx) => (
                      <div
                        key={`${m.group}-${idx}`}
                        className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
                      >
                        <span className="font-mono text-slate-800">{m.group}</span>
                        <div className="flex items-center gap-3">
                          <span className="text-slate-600">{ROLE_LABELS[m.role]} ({m.role})</span>
                          <button
                            type="button"
                            onClick={() => handleRemoveMapping(idx)}
                            className="text-slate-400 hover:text-red-600 cursor-pointer"
                            aria-label="删除映射"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={newGroup}
                      onChange={(e) => setNewGroup(e.target.value)}
                      placeholder="输入 SSO 组名，如 finance-team"
                      className="flex-1 px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                    <select
                      value={newGroupRole}
                      onChange={(e) => setNewGroupRole(e.target.value as AutoOntologyRole)}
                      className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      <option value="viewer">viewer（只读）</option>
                      <option value="editor">editor（编辑）</option>
                      <option value="admin">admin（管理）</option>
                    </select>
                    <button
                      type="button"
                      onClick={handleAddMapping}
                      className="inline-flex items-center justify-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap cursor-pointer"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      添加规则
                    </button>
                  </div>
                </div>
              </div>

              {/* Right: Test SSO Claims Mapping & Auto-Provision */}
              <div className="xl:col-span-5 bg-white border border-slate-200 rounded-xl p-6 space-y-4">
                <div className="space-y-1">
                  <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                    <UserCheck className="w-4 h-4 text-blue-700" />
                    SSO Claims 映射测试与自动建号
                  </h2>
                  <p className="text-xs text-slate-500">
                    粘贴模拟的 OIDC ID Token Claims，验证后端能否正确提取角色和 Dataphin 代理标识。
                  </p>
                </div>

                <textarea
                  rows={8}
                  value={claimsJson}
                  onChange={(e) => setClaimsJson(e.target.value)}
                  className="w-full p-3 font-mono text-xs bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                />

                <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={provisionOnTest}
                    onChange={(e) => setProvisionOnTest(e.target.checked)}
                    className="w-3.5 h-3.5 accent-blue-700"
                  />
                  校验通过后自动同步写入「用户与角色」目录
                </label>

                <button
                  type="button"
                  onClick={handleTestClaims}
                  className="w-full px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                >
                  执行 Claims 映射验证
                </button>

                {testResult && (
                  <p className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg p-3 leading-relaxed">
                    {testResult}
                  </p>
                )}

                {config.enabled && (
                  <a
                    href="/api/auth/sso/login?redirect=1"
                    className="w-full inline-flex items-center justify-center px-4 py-2 text-xs font-medium text-blue-700 bg-blue-50 border border-blue-200 hover:bg-blue-100 rounded-lg transition-colors"
                  >
                    发起真实 OIDC 登录校验（PKCE + JWKS）
                  </a>
                )}
              </div>
            </div>
          ) : (
            <div className="bg-white border border-slate-200 rounded-xl p-6 text-sm text-slate-600">
              当前账号角色为 <span className="font-medium text-slate-900">{ROLE_LABELS[currentUser.role]}</span>，仅管理员可修改企业 OIDC SSO 配置；你可以在下方管理自己的 API Token。
            </div>
          )}

          {/* API Tokens Section (mirrors auto-ontology: SHA-256 hash, inherits owner role, instant revocation) */}
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-slate-700" />
                  API Token 管理（继承本人角色权限）
                </h2>
                <p className="text-xs text-slate-500">
                  仅保存 SHA-256 哈希；明文仅在签发时展示一次。Token 不可用于创建或吊销其他 Token。
                </p>
              </div>

              <form onSubmit={handleCreateToken} className="flex flex-col items-start lg:items-end gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    required
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    placeholder="用途名称，如 cursor-mcp"
                    className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                  <select
                    value={tokenDays}
                    onChange={(e) => setTokenDays(Number(e.target.value))}
                    className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
                  >
                    <option value={7}>7 天有效</option>
                    <option value={30}>30 天有效</option>
                    <option value={90}>90 天有效</option>
                    <option value={0}>长期有效</option>
                  </select>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg whitespace-nowrap cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    签发 Token
                  </button>
                </div>
                <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-600">
                  <span className="text-slate-400">作用域：</span>
                  {ALL_SCOPES.map((sc) => (
                    <label key={sc} className="inline-flex items-center gap-1 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={tokenScopes.includes(sc)}
                        onChange={() => toggleTokenScope(sc)}
                        className="w-3.5 h-3.5 accent-blue-700"
                      />
                      <span>{SCOPE_LABELS[sc]}</span>
                    </label>
                  ))}
                </div>
              </form>
            </div>

            {mintedToken && (
              <div className="px-5 py-3 bg-amber-50 border-b border-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5 min-w-0">
                  <p className="text-xs font-medium text-amber-900">
                    新 Token 已生成（请立即复制，刷新后不再显示）：
                  </p>
                  <p className="font-mono text-xs text-slate-900 break-all">{mintedToken}</p>
                </div>
                <button
                  type="button"
                  onClick={copyToken}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-amber-300 hover:bg-amber-100 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedToken ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedToken ? '已复制' : '复制'}
                </button>
              </div>
            )}

            {tokens.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                暂无已签发的 API Token，可在上方创建后通过 <span className="font-mono">x-api-key</span> 或 <span className="font-mono">Authorization: Bearer</span> 调用 <span className="font-mono">/api/mcp/query</span>。
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse min-w-[680px]">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                      <th className="py-2.5 px-4">名称</th>
                      <th className="py-2.5 px-4">前缀</th>
                      <th className="py-2.5 px-4">所属用户 / 角色</th>
                      <th className="py-2.5 px-4">作用域</th>
                      <th className="py-2.5 px-4">到期时间</th>
                      <th className="py-2.5 px-4 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-xs">
                    {tokens.map((t) => (
                      <tr key={t.id} className="hover:bg-slate-50/70">
                        <td className="py-3 px-4 font-medium text-slate-900">{t.name}</td>
                        <td className="py-3 px-4 font-mono text-slate-500">{t.prefix}</td>
                        <td className="py-3 px-4 text-slate-700">
                          {t.ownerName} · {ROLE_LABELS[t.ownerRole]}
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px] text-slate-600">
                          {(t.scopes || ['semantics:read', 'sql:execute', 'metrics:read']).join(', ')}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-500 tabular-nums">
                          {t.expiresAt ? t.expiresAt.slice(0, 10) : '长期'}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap space-x-3">
                          <button
                            type="button"
                            onClick={() => handleRotateToken(t.id)}
                            className="text-blue-700 hover:text-blue-900 font-medium cursor-pointer"
                          >
                            轮换
                          </button>
                          <button
                            type="button"
                            onClick={() => handleRevokeToken(t.id)}
                            className="text-red-700 hover:text-red-900 font-medium cursor-pointer"
                          >
                            吊销
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
