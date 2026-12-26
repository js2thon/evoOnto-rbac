import { useMemo, useState } from 'react';
import { Check, Copy, Eye, EyeOff, PlugZap, X } from 'lucide-react';

type ConfigFormat = 'mcp_json' | 'mcp_curl' | 'ask_curl';

interface McpConfigPanelProps {
  version: string;
  source?: string;
  onClose: () => void;
}

const FORMAT_TABS: { id: ConfigFormat; label: string }[] = [
  { id: 'mcp_json', label: 'MCP JSON（Agent 接入）' },
  { id: 'mcp_curl', label: 'MCP 工具探测（curl）' },
  { id: 'ask_curl', label: '智能问答接口（curl）' },
];

const MCP_TOOLS = [
  { name: 'browse_semantics', desc: '按关键词浏览当前用户可见的术语、映射、关系与约束' },
  { name: 'resolve_semantics', desc: '将自然语言中的业务名词解析到受控物理表与字段' },
  { name: 'execute_sql', desc: '经过只读校验、列权限、脱敏与行级过滤后执行 SQL' },
  { name: 'get_my_permissions', desc: '查看当前 API Token 绑定的表/列/行级权限边界' },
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

export function buildMcpServersConfig(origin: string, token?: string): string {
  const cleanOrigin = origin.replace(/\/+$/, '');
  const bearer = token?.trim() || '<YOUR_API_TOKEN>';
  return JSON.stringify(
    {
      mcpServers: {
        'evo-ontology': {
          type: 'http',
          url: `${cleanOrigin}/mcp`,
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

export function McpConfigPanel({ version, source, onClose }: McpConfigPanelProps) {
  const [format, setFormat] = useState<ConfigFormat>('mcp_json');
  const [tokenInput, setTokenInput] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [copied, setCopied] = useState(false);

  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'http://localhost:3000';
  const mcpUrl = `${origin}/mcp`;
  const askUrl = `${origin}/api/ai/ask`;
  const effectiveToken = tokenInput.trim() || '<YOUR_API_TOKEN>';

  const snippet = useMemo(() => {
    if (format === 'mcp_json') {
      return buildMcpServersConfig(origin, tokenInput);
    }
    const safeToken = escapeShellSingleQuote(effectiveToken);
    if (format === 'mcp_curl') {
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
  }, [askUrl, effectiveToken, format, mcpUrl, origin, tokenInput]);

  const handleCopy = async () => {
    const ok = await copyToClipboard(snippet);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <PlugZap className="w-4 h-4 text-slate-700" />
            <h2 className="text-sm font-semibold text-slate-900">
              本体 MCP 接入配置（供其他 Agent 快速接入）
            </h2>
            <span className="text-[11px] font-mono text-slate-500">
              版本 {version || '—'}
            </span>
          </div>
          <p className="text-xs text-slate-500">
            复制下方配置到 Cursor、Windsurf、Cline、Dify 或其他支持 HTTP MCP 的 Agent；所有调用自动继承所绑定 API Token 用户的表/列权限、脱敏与行级过滤策略。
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

      {source !== 'evo_gateway' && (
        <p className="px-3.5 py-2.5 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg">
          提示：当前未连接内部 EvoOntology 网关（<span className="font-mono">EVO_GATEWAY_URL</span> 未配置）。标准 <span className="font-mono">POST /mcp</span> 需通过单容器部署或配置网关地址后可用；直连自然语言问答接口 <span className="font-mono">POST /api/ai/ask</span> 在当前模式也可直接调用。
        </p>
      )}

      {/* Format switcher & copy action */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg w-fit flex-wrap">
          {FORMAT_TABS.map((tab) => {
            const active = format === tab.id;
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
            value={format === 'ask_curl' ? askUrl : mcpUrl}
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
          MCP 暴露工具清单（请在「SSO 与 API 令牌」页面创建对应权限的 Bearer Token）
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {MCP_TOOLS.map((tool) => (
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
