import { useMemo, useState } from 'react';
import { Check, Copy, Eye, EyeOff, PlugZap, ShieldAlert, X } from 'lucide-react';

export type McpKind = 'qa' | 'admin';
type ConfigFormat = 'mcp_json' | 'mcp_curl' | 'ask_curl';

interface McpConfigPanelProps {
  version: string;
  source?: string;
  isAdmin: boolean;
  onClose: () => void;
}

const QA_MCP_TOOLS = [
  { name: 'browse_semantics', desc: '按关键词浏览当前用户可见的术语、映射、关系与约束' },
  { name: 'resolve_semantics', desc: '将自然语言中的业务名词解析到受控物理表与字段' },
  { name: 'execute_sql', desc: '经过只读校验、列权限、脱敏与行级过滤后执行 SQL' },
  { name: 'get_my_permissions', desc: '查看当前 API Token 绑定的表/列/行级权限边界' },
];

const ADMIN_MCP_TOOLS = [
  { name: 'get_ontology_snapshot', desc: '读取指定或生效版本的完整本体与历史版本列表' },
  { name: 'upsert_ontology_item', desc: '创建/更新术语、映射、关系或约束（支持直接发布或提交提案）' },
  { name: 'delete_ontology_item', desc: '删除指定本体项（支持直接发布或提交提案）' },
  { name: 'list_evolution_proposals', desc: '查看待审核、已发布或已驳回的本体演进提案' },
  { name: 'publish_evolution_proposal', desc: '审核通过并发布待审提案为新版本' },
  { name: 'reject_evolution_proposal', desc: '驳回提案且不影响当前生效版本' },
  { name: 'import_ontology_bundle', desc: '解析并可选提交 JSON / JSON-LD / OWL Turtle / YAML 本体' },
  { name: 'introspect_postgres_schema', desc: '基于服务端 PG_ONTOLOGY_URL 只读探查并可选同步表映射' },
  { name: 'run_trajectory_evolution', desc: '启动多轮 Miner → Critic 离线轨迹自进化循环' },
  { name: 'list_evolution_runs', desc: '查看轨迹库统计与历史自进化运行报告' },
];

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below for restricted iframe contexts
  }
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.left = '-9999px';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function buildMcpServersConfig(
  origin: string,
  token?: string,
  kind: McpKind = 'qa'
): string {
  const cleanOrigin = origin.replace(/\/+$/, '');
  const bearer = token?.trim() || '<YOUR_API_TOKEN>';
  const serverKey = kind === 'admin' ? 'evo-ontology-admin' : 'evo-ontology-qa';
  const endpointPath = kind === 'admin' ? '/mcp/admin' : '/mcp';
  return JSON.stringify(
    {
      mcpServers: {
        [serverKey]: {
          type: 'http',
          url: `${cleanOrigin}${endpointPath}`,
          headers: {
            Authorization: `Bearer ${bearer}`,
          },
        },
      },
    },
    null,
    2
  );
}

function escapeShellSingleQuote(val: string): string {
  return val.replace(/'/g, "'\\''");
}

export function McpConfigPanel({ version, source, isAdmin, onClose }: McpConfigPanelProps) {
  const [mcpKind, setMcpKind] = useState<McpKind>('qa');
  const [format, setFormat] = useState<ConfigFormat>('mcp_json');
  const [tokenInput, setTokenInput] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [copied, setCopied] = useState(false);

  const effectiveKind: McpKind = isAdmin ? mcpKind : 'qa';
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'http://localhost:3000';
  const mcpUrl = effectiveKind === 'admin' ? `${origin}/mcp/admin` : `${origin}/mcp`;
  const askUrl = `${origin}/api/ai/ask`;
  const effectiveToken = tokenInput.trim() || '<YOUR_API_TOKEN>';

  const formatTabs: { id: ConfigFormat; label: string }[] =
    effectiveKind === 'admin'
      ? [
          { id: 'mcp_json', label: 'MCP JSON（管理 Agent）' },
          { id: 'mcp_curl', label: 'MCP 工具探测（curl）' },
        ]
      : [
          { id: 'mcp_json', label: 'MCP JSON（问答 Agent）' },
          { id: 'mcp_curl', label: 'MCP 工具探测（curl）' },
          { id: 'ask_curl', label: '智能问答接口（curl）' },
        ];

  const activeFormat: ConfigFormat =
    effectiveKind === 'admin' && format === 'ask_curl' ? 'mcp_json' : format;

  const snippet = useMemo(() => {
    if (activeFormat === 'mcp_json') {
      return buildMcpServersConfig(origin, tokenInput, effectiveKind);
    }
    const safeToken = escapeShellSingleQuote(effectiveToken);
    if (activeFormat === 'mcp_curl') {
      return [
        `curl -sS -X POST '${mcpUrl}' \\`,
        `  -H 'Content-Type: application/json' \\`,
        `  -H 'Authorization: Bearer ${safeToken}' \\`,
        `  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
      ].join('\n');
    }
    return [
      `curl -sS -X POST '${askUrl}' \\`,
      `  -H 'Content-Type: application/json' \\`,
      `  -H 'Authorization: Bearer ${safeToken}' \\`,
      `  -d '{"question":"请按当前授权本体统计核心业务指标"}'`,
    ].join('\n');
  }, [activeFormat, askUrl, effectiveKind, effectiveToken, mcpUrl, origin, tokenInput]);

  const handleCopy = async () => {
    const ok = await copyToClipboard(snippet);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  };

  const tools = effectiveKind === 'admin' ? ADMIN_MCP_TOOLS : QA_MCP_TOOLS;

  return (
    <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <PlugZap className="w-4 h-4 text-slate-700" />
            <h2 className="text-sm font-semibold text-slate-900">
              本体 MCP 接入配置（按角色分离）
            </h2>
            <span className="text-[11px] font-mono text-slate-500">
              版本 {version || '—'}
            </span>
          </div>
          <p className="text-xs text-slate-500">
            用户问答 MCP（<span className="font-mono">/mcp</span>）仅提供只读语义检索与受控查询；管理员治理 MCP（<span className="font-mono">/mcp/admin</span>）专供管理员创建、更新、维护、导入及自进化本体。
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
          aria-label="关闭 MCP 配置面板"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Role-separated MCP switcher */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        <button
          type="button"
          onClick={() => {
            setMcpKind('qa');
            setCopied(false);
          }}
          className={`px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
            effectiveKind === 'qa'
              ? 'bg-slate-900 text-white border-slate-900'
              : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
          }`}
        >
          用户问答 MCP（/mcp · 只读）
        </button>
        {isAdmin && (
          <button
            type="button"
            onClick={() => {
              setMcpKind('admin');
              if (format === 'ask_curl') setFormat('mcp_json');
              setCopied(false);
            }}
            className={`px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
              effectiveKind === 'admin'
                ? 'bg-amber-700 text-white border-amber-700'
                : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
            }`}
          >
            管理员治理 MCP（/mcp/admin · 创建/维护/自进化）
          </button>
        )}
      </div>

      {effectiveKind === 'admin' ? (
        <p className="px-3.5 py-2.5 text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded-lg flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-700" />
          <span>
            此端点严格校验 <span className="font-mono">admin</span> 角色，仅限管理员签发的 API Token 调用（非管理员将返回 403）。请勿将管理员配置分发给普通问答用户或公共 Agent。
          </span>
        </p>
      ) : source !== 'evo_gateway' ? (
        <p className="px-3.5 py-2.5 text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded-lg">
          说明：当前未连接独立 Dataphin 网关（<span className="font-mono">EVO_GATEWAY_URL</span> 未配置），<span className="font-mono">POST /mcp</span> 由 Node 服务内置处理（语义检索与权限查询立即可用；<span className="font-mono">execute_sql</span> 需配置服务端 <span className="font-mono">PG_ONTOLOGY_URL</span> 或接入 Dataphin 网关）。
        </p>
      ) : null}

      {/* Format switcher & copy action */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg w-fit flex-wrap">
          {formatTabs.map((tab) => {
            const active = activeFormat === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setFormat(tab.id);
                  setCopied(false);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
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

        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer shrink-0"
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" />
              已复制配置
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              一键复制
            </>
          )}
        </button>
      </div>

      {/* Optional in-memory token helper */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-6 space-y-1">
          <label className="block text-xs font-medium text-slate-700">
            MCP 端点地址
          </label>
          <input
            type="text"
            readOnly
            value={activeFormat === 'ask_curl' ? askUrl : mcpUrl}
            className="w-full h-9 px-3 text-xs font-mono text-slate-700 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none"
          />
        </div>
        <div className="md:col-span-6 space-y-1">
          <label className="block text-xs font-medium text-slate-700">
            可选：临时填入 API Token（仅在前端用于生成复制内容，不保存）
          </label>
          <div className="relative">
            <input
              type={showToken ? 'text' : 'password'}
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="留空则使用 <YOUR_API_TOKEN> 占位符"
              autoComplete="off"
              className="w-full h-9 pl-3 pr-9 text-xs font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
            <button
              type="button"
              onClick={() => setShowToken((v) => !v)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
              aria-label={showToken ? '隐藏 Token' : '显示 Token'}
            >
              {showToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>
      </div>

      {/* Config code block */}
      <pre className="p-4 bg-slate-950 text-slate-100 rounded-lg text-xs font-mono overflow-x-auto leading-relaxed">
        {snippet}
      </pre>

      {/* Exposed tools reference */}
      <div className="pt-2 border-t border-slate-100 space-y-2">
        <p className="text-xs font-medium text-slate-700">
          {effectiveKind === 'admin'
            ? '管理员治理 MCP 工具清单（共 10 个，仅 admin 可调用）'
            : '用户问答 MCP 工具清单（共 4 个，仅只读问答与权限查看）'}
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {tools.map((tool) => (
            <div
              key={tool.name}
              className="px-3 py-2 bg-slate-50 border border-slate-200 rounded-lg text-xs"
            >
              <span className="font-mono font-medium text-slate-900">{tool.name}</span>
              <p className="text-slate-500 mt-0.5">{tool.desc}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
