import { useState } from 'react';
import { Plus, Ban, CheckCircle2 } from 'lucide-react';
import { api, type AuthUser } from '../lib/api';
import type { AutoOntologyRole, DataphinAccountType } from '../types/governance';
import { ROLE_LABELS } from '../data/seed';

interface UsersViewProps {
  currentUser: AuthUser;
  users: AuthUser[];
  onRefresh: () => Promise<void>;
}

export function UsersView({ currentUser, users, onRefresh }: UsersViewProps) {
  const isAdmin = currentUser.role === 'admin';
  const [showCreate, setShowCreate] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [title, setTitle] = useState('');
  const [region, setRegion] = useState('华南');
  const [role, setRole] = useState<AutoOntologyRole>('viewer');
  const [source, setSource] = useState<'sso' | 'local'>('sso');
  const [accountType, setAccountType] = useState<DataphinAccountType>('SOURCE_USER_ID');
  const [delegationUid, setDelegationUid] = useState('');
  const [password, setPassword] = useState('');

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      await api.createUser({
        name: name.trim(),
        email: email.trim(),
        title: title.trim(),
        region: region.trim(),
        role,
        accountType,
        delegationUid: delegationUid.trim(),
        source,
        password: source === 'local' && password ? password : undefined,
      });
      setName('');
      setEmail('');
      setTitle('');
      setDelegationUid('');
      setPassword('');
      setShowCreate(false);
      setMessage('用户已创建并同步保存至服务端。');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handlePatch = async (
    id: string,
    patch: Parameters<typeof api.updateUser>[1],
    successText: string
  ) => {
    setError(null);
    setMessage(null);
    try {
      await api.updateUser(id, patch);
      setMessage(successText);
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            用户目录与 RBAC 角色管理
          </h1>
          <p className="text-sm text-slate-600">
            所有角色变更与账号封禁均在服务端实时生效，封禁后立即吊销对应用户的活跃会话与 API Token。
          </p>
        </div>

        {isAdmin && (
          <button
            type="button"
            onClick={() => setShowCreate((v) => !v)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            新建用户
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

      {showCreate && isAdmin && (
        <form
          onSubmit={handleCreate}
          className="bg-white border border-slate-200 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end"
        >
          <div className="space-y-1">
            <label className="block text-xs text-slate-500">姓名</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="陈静"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs text-slate-500">邮箱</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="chen.jing@example.com"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs text-slate-500">用户来源</label>
            <select
              value={source}
              onChange={(e) => setSource(e.target.value as 'sso' | 'local')}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="sso">企业 SSO</option>
              <option value="local">本地账号</option>
            </select>
          </div>
          <div className="space-y-1">
            <label className="block text-xs text-slate-500">RBAC 角色</label>
            <select
              value={role}
              onChange={(e) => setRole(e.target.value as AutoOntologyRole)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="viewer">只读访客（viewer）</option>
              <option value="editor">建模编辑（editor）</option>
              <option value="admin">管理员（admin）</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="block text-xs text-slate-500">account_type</label>
            <select
              value={accountType}
              onChange={(e) => setAccountType(e.target.value as DataphinAccountType)}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg bg-white"
            >
              <option value="SOURCE_USER_ID">SOURCE_USER_ID</option>
              <option value="ACCOUNT_NAME">ACCOUNT_NAME</option>
              <option value="USER_ID">USER_ID</option>
            </select>
          </div>
          <div className="space-y-1">
            <label className="block text-xs text-slate-500">delegation_uid</label>
            <input
              type="text"
              required
              value={delegationUid}
              onChange={(e) => setDelegationUid(e.target.value)}
              placeholder="EMP_E2009"
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-xs text-slate-500">
              {source === 'local' ? '初始密码（可选，≥8位）' : '默认大区（行权限）'}
            </label>
            {source === 'local' ? (
              <input
                type="password"
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="留空则暂不支持密码登录"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
              />
            ) : (
              <input
                type="text"
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                placeholder="华南 / 全大区"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
              />
            )}
          </div>
          <button
            type="submit"
            className="px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer"
          >
            确认创建
          </button>
        </form>
      )}

      <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
        <table className="w-full text-left border-collapse min-w-[780px]">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
              <th className="py-3 px-4">用户</th>
              <th className="py-3 px-4">来源</th>
              <th className="py-3 px-4">RBAC 角色</th>
              <th className="py-3 px-4">Dataphin 代理映射</th>
              <th className="py-3 px-4">状态</th>
              {isAdmin && <th className="py-3 px-4 text-right">操作</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-xs">
            {users.map((u) => {
              const isSelf = u.id === currentUser.id;
              return (
                <tr key={u.id} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4">
                    <p className="font-semibold text-slate-900">{u.name}</p>
                    <p className="text-slate-500">{u.email}</p>
                  </td>
                  <td className="py-3 px-4 text-slate-600">
                    {u.source === 'sso' ? '企业 SSO' : '本地账号'}
                  </td>
                  <td className="py-3 px-4">
                    {isAdmin && !isSelf ? (
                      <select
                        value={u.role}
                        onChange={(e) =>
                          handlePatch(
                            u.id,
                            { role: e.target.value as AutoOntologyRole },
                            `已将 ${u.name} 的角色更新为 ${e.target.value}。`
                          )
                        }
                        className="px-2 py-1 border border-slate-300 rounded bg-white text-xs"
                      >
                        <option value="viewer">viewer（只读）</option>
                        <option value="editor">editor（编辑）</option>
                        <option value="admin">admin（管理）</option>
                      </select>
                    ) : (
                      <span className="font-medium text-slate-800">
                        {ROLE_LABELS[u.role]} ({u.role})
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700">
                    {u.accountType}={u.delegationUid}
                  </td>
                  <td className="py-3 px-4">
                    {u.banned ? (
                      <span className="inline-flex items-center gap-1 text-red-700 font-medium">
                        <Ban className="w-3.5 h-3.5" />
                        已封禁
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-emerald-800 font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        正常
                      </span>
                    )}
                  </td>
                  {isAdmin && (
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      {!isSelf ? (
                        <button
                          type="button"
                          onClick={() =>
                            handlePatch(
                              u.id,
                              { banned: !u.banned },
                              u.banned ? `已解封 ${u.name}。` : `已封禁 ${u.name} 并立即吊销会话。`
                            )
                          }
                          className={`font-medium cursor-pointer ${
                            u.banned
                              ? 'text-blue-700 hover:text-blue-900'
                              : 'text-red-700 hover:text-red-900'
                          }`}
                        >
                          {u.banned ? '解封账号' : '封禁并吊销'}
                        </button>
                      ) : (
                        <span className="text-slate-400">当前登录</span>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
