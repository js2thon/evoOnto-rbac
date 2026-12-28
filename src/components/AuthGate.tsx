import { useState } from 'react';
import { Lock, ShieldCheck, ArrowRight } from 'lucide-react';
import { api, setAuthToken, type AuthStatus, type AuthUser } from '../lib/api';

interface AuthGateProps {
  status: AuthStatus;
  onAuthenticated: (user: AuthUser) => void;
}

export function AuthGate({ status, onAuthenticated }: AuthGateProps) {
  const isBootstrapMode = !status.adminInitialized;

  const [name, setName] = useState('数据平台管理员');
  const [delegationUid, setDelegationUid] = useState('EMP_E1003');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const result = isBootstrapMode
        ? await api.bootstrapAdmin({
            email: email.trim(),
            password,
            name: name.trim(),
            delegationUid: delegationUid.trim(),
          })
        : await api.login(email.trim(), password);
      setAuthToken(result.token);
      onAuthenticated(result.user);
    } catch (err) {
      setError((err as Error).message || '认证失败，请重试。');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 grid grid-cols-1 lg:grid-cols-12">
      {/* Left Narrative Column */}
      <div className="lg:col-span-6 bg-slate-900 text-white p-8 lg:p-16 flex flex-col justify-between gap-12">
        <div className="font-display text-lg font-bold tracking-tight">
          Auto-Ontology 管控
        </div>

        <div className="max-w-lg space-y-5">
          <p className="text-xs font-medium text-blue-300">
            SSO · RBAC · 字段级数据权限 · Dataphin JDBC 代理
          </p>
          <h1 className="text-3xl lg:text-4xl font-semibold leading-tight tracking-tight">
            企业级本体 MCP 问答权限管控控制台
          </h1>
          <p className="text-sm leading-relaxed text-slate-300">
            统一管理 OIDC 单点登录映射、用户角色（admin / editor / viewer）、API Token 生命周期，以及表可见性、字段可见/脱敏/不可见与行级过滤规则。
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-6 pt-8 border-t border-slate-800 text-xs text-slate-300">
          <div className="space-y-1">
            <p className="font-semibold text-white flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-blue-400" />
              服务端强校验
            </p>
            <p>所有权限裁决与字段过滤均在 Express 服务端完成，密码经 scrypt 加盐哈希存储。</p>
          </div>
          <div className="space-y-1">
            <p className="font-semibold text-white flex items-center gap-1.5">
              <Lock className="w-4 h-4 text-blue-400" />
              凭证隔离
            </p>
            <p>SSO 密钥与 Dataphin 平台级 AK/SK 仅存于后端环境变量，会话令牌仅保存在内存。</p>
          </div>
        </div>
      </div>

      {/* Right Auth Form Column */}
      <div className="lg:col-span-6 flex items-center justify-center p-8 lg:p-16">
        <div className="w-full max-w-md space-y-8">
          <div className="space-y-2">
            <h2 className="text-2xl font-semibold text-slate-900">
              {isBootstrapMode ? '首次运行：初始化管理员账号' : '登录权限管控控制台'}
            </h2>
            <p className="text-sm text-slate-600 leading-relaxed">
              {isBootstrapMode
                ? '尚未检测到环境变量管理员密码，请设置首个管理员账号（提交后此初始化入口永久锁定）。'
                : '使用已配置的管理员或本地账号登录；登录后可配置企业 OIDC SSO 并管理全部用户权限。'}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {isBootstrapMode && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-slate-700">管理员姓名</label>
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-xs font-medium text-slate-700">Dataphin 代理标识</label>
                  <input
                    type="text"
                    required
                    value={delegationUid}
                    onChange={(e) => setDelegationUid(e.target.value)}
                    placeholder="EMP_E1003"
                    className="w-full px-3.5 py-2.5 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>
            )}

            <div className="space-y-1">
              <label className="block text-xs font-medium text-slate-700">邮箱地址</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@company.com"
                className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-slate-700">
                {isBootstrapMode ? '设置登录密码（至少 8 位）' : '登录密码'}
              </label>
              <input
                type="password"
                required
                minLength={isBootstrapMode ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="请输入密码"
                className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            {error && (
              <p className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors disabled:opacity-60 cursor-pointer"
            >
              <span>{submitting ? '正在校验…' : isBootstrapMode ? '创建管理员并进入' : '登录控制台'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {!isBootstrapMode && (
            <div className="pt-6 border-t border-slate-200 space-y-3">
              <p className="text-xs text-slate-500">
                单点登录（OIDC SSO）：
                {status.ssoEnabled
                  ? status.ssoClientSecretSet
                    ? ` 已启用（${status.ssoProviderName}）`
                    : ` 已启用但缺少后端 SSO_CLIENT_SECRET 环境变量`
                  : ' 暂未启用，管理员登录后可在「SSO 与认证」中配置'}
              </p>
              {status.ssoEnabled && (
                <a
                  href="/api/auth/sso/login?redirect=1"
                  className="w-full inline-flex items-center justify-center px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors"
                >
                  使用 {status.ssoProviderName} 登录
                </a>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
