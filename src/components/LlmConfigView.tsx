import { useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Cpu,
  Save,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  api,
  type AuthUser,
  type LlmConfigPublic,
  type LlmTestResponse,
} from '../lib/api';

interface LlmConfigViewProps {
  currentUser: AuthUser;
}

interface ProviderPreset {
  id: string;
  label: string;
  baseUrl: string;
  model: string;
  note: string;
}

const PROVIDER_PRESETS: ProviderPreset[] = [
  {
    id: 'openai',
    label: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    note: '官方接口',
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    baseUrl: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    note: '高性价比中文推理',
  },
  {
    id: 'dashscope',
    label: '通义千问',
    baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
    model: 'qwen-plus',
    note: '阿里云百炼兼容端点',
  },
  {
    id: 'siliconflow',
    label: '硅基流动',
    baseUrl: 'https://api.siliconflow.cn/v1',
    model: 'Qwen/Qwen2.5-72B-Instruct',
    note: '国内多模型聚合',
  },
  {
    id: 'zhipu',
    label: '智谱 GLM',
    baseUrl: 'https://open.bigmodel.cn/api/paas/v4',
    model: 'glm-4-flash',
    note: 'OpenAI 协议兼容',
  },
  {
    id: 'ollama',
    label: '本地 Ollama',
    baseUrl: 'http://127.0.0.1:11434/v1',
    model: 'qwen2.5:14b',
    note: '免 API Key 私有化',
  },
];

const SOURCE_LABELS: Record<LlmConfigPublic['source'], string> = {
  web: 'Web 控制台配置',
  env: '服务端环境变量',
  none: '未配置',
};

export function LlmConfigView({ currentUser }: LlmConfigViewProps) {
  const isAdmin = currentUser.role === 'admin';

  const [loading, setLoading] = useState(true);
  const [meta, setMeta] = useState<LlmConfigPublic | null>(null);

  const [enabled, setEnabled] = useState(false);
  const [baseUrl, setBaseUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [clearApiKey, setClearApiKey] = useState(false);
  const [timeoutSec, setTimeoutSec] = useState(30);
  const [temperature, setTemperature] = useState(0.1);

  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<LlmTestResponse | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const applyPublicConfig = (cfg: LlmConfigPublic) => {
    setMeta(cfg);
    setEnabled(cfg.enabled);
    setBaseUrl(cfg.baseUrl);
    setModel(cfg.model);
    setTimeoutSec(cfg.timeoutSec);
    setTemperature(cfg.temperature);
    setClearApiKey(false);
  };

  useEffect(() => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    api
      .getLlmConfig()
      .then((cfg) => applyPublicConfig(cfg))
      .catch((err) => setError((err as Error).message || '读取大模型配置失败。'))
      .finally(() => setLoading(false));
  }, [isAdmin]);

  const handleApplyPreset = (preset: ProviderPreset) => {
    setBaseUrl(preset.baseUrl);
    setModel(preset.model);
    setEnabled(true);
    setTestResult(null);
    setTestError(null);
    setMessage(`已填入「${preset.label}」模板，请补充 API Key（本地 Ollama 可留空）后测试连通性并保存。`);
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    setTestError(null);
    setError(null);
    try {
      const res = await api.testLlmConfig({
        baseUrl: baseUrl.trim(),
        model: model.trim(),
        apiKey: apiKeyInput.trim() || undefined,
        timeoutSec,
      });
      setTestResult(res);
    } catch (err) {
      setTestError((err as Error).message || '连通性测试失败。');
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setMessage(null);
    setError(null);
    try {
      const updated = await api.saveLlmConfig({
        enabled,
        baseUrl: baseUrl.trim(),
        model: model.trim(),
        apiKey: apiKeyInput.trim() || undefined,
        clearApiKey,
        timeoutSec,
        temperature,
      });
      applyPublicConfig(updated);
      setApiKeyInput('');
      setMessage('大模型配置已保存到服务端，智能问答与 PG 术语语义补全将立即使用该接口。');
    } catch (err) {
      setError((err as Error).message || '保存大模型配置失败。');
    } finally {
      setSaving(false);
    }
  };

  if (!isAdmin) {
    return (
      <div className="space-y-6">
        <section className="pb-6 border-b border-slate-200 space-y-1.5">
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
            大模型配置（OpenAI 兼容）
          </h1>
          <p className="text-sm text-slate-600">
            仅系统管理员可查看与修改大模型接口地址、模型名称与 API 密钥。
          </p>
        </section>
        <div className="bg-white border border-slate-200 rounded-xl p-8 text-center space-y-2">
          <ShieldCheck className="w-6 h-6 text-slate-400 mx-auto" />
          <p className="text-sm font-medium text-slate-900">权限受限</p>
          <p className="text-xs text-slate-500">请联系管理员在「大模型配置」中完成接入。</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {/* Header */}
      <section className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
            大模型配置（OpenAI 兼容）
          </h1>
          <p className="text-sm text-slate-600 max-w-2xl">
            支持接入 OpenAI、DeepSeek、通义千问、硅基流动、智谱 GLM、OneAPI 及私有部署 Ollama / vLLM 等任意兼容 <span className="font-mono text-slate-800">/chat/completions</span> 的服务，保存后即时用于智能问答与 PG 自动术语补全。
          </p>
        </div>
        {meta && (
          <div className="text-xs text-slate-500 shrink-0 space-y-0.5 md:text-right">
            <p>
              当前状态：
              <span className={meta.configured ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                {meta.configured ? '已启用' : '未启用'}
              </span>
            </p>
            <p>配置来源：{SOURCE_LABELS[meta.source]}</p>
          </div>
        )}
      </section>

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-xl p-8 text-sm text-slate-500">
          正在读取大模型配置…
        </div>
      ) : (
        <>
          {/* Quick Presets */}
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">常用服务快捷模板</h2>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {PROVIDER_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleApplyPreset(preset)}
                  className="text-left px-3.5 py-2.5 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors cursor-pointer"
                >
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900">{preset.label}</span>
                    <span className="text-[11px] text-slate-500">{preset.note}</span>
                  </div>
                  <p className="mt-1 text-[11px] font-mono text-slate-600 truncate">
                    {preset.model}
                  </p>
                </button>
              ))}
            </div>
          </section>

          {/* Config Form */}
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-100">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">接口连接参数</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  API Key 仅保存在服务端持久化状态文件中，不会明文返回给浏览器。
                </p>
              </div>
              <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer shrink-0">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900/20"
                />
                启用大模型接口
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1.5 md:col-span-2">
                <label className="block text-xs font-medium text-slate-700">
                  Base URL（兼容接口地址）
                </label>
                <input
                  type="url"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder="https://api.openai.com/v1 或 http://127.0.0.1:11434/v1"
                  className="w-full h-10 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
                <p className="text-[11px] text-slate-500">
                  支持填写到 <span className="font-mono">/v1</span> 或完整的 <span className="font-mono">/v1/chat/completions</span>，系统会自动补齐路径。
                </p>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700">
                  模型名称（Model）
                </label>
                <input
                  type="text"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  placeholder="例如 gpt-4o-mini、deepseek-chat、qwen-plus"
                  className="w-full h-10 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label className="block text-xs font-medium text-slate-700">
                    API Key（本地 Ollama/vLLM 可留空）
                  </label>
                  {meta?.apiKeySet && !clearApiKey && (
                    <button
                      type="button"
                      onClick={() => {
                        setClearApiKey(true);
                        setApiKeyInput('');
                      }}
                      className="inline-flex items-center gap-1 text-[11px] text-red-600 hover:text-red-700 cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                      清除已保存密钥
                    </button>
                  )}
                </div>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={apiKeyInput}
                  onChange={(e) => {
                    setApiKeyInput(e.target.value);
                    if (clearApiKey && e.target.value) setClearApiKey(false);
                  }}
                  placeholder={
                    clearApiKey
                      ? '保存后将清除已存储的 API Key'
                      : meta?.apiKeySet
                        ? `已配置（${meta.apiKeyMasked}），留空则保持不变`
                        : 'sk-...'
                  }
                  className="w-full h-10 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700">
                  请求超时（秒，5–300）
                </label>
                <input
                  type="number"
                  min={5}
                  max={300}
                  value={timeoutSec}
                  onChange={(e) => setTimeoutSec(Number(e.target.value || 30))}
                  className="w-full h-10 px-3 text-sm font-mono tabular-nums bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
                <p className="text-[11px] text-slate-500">
                  轨迹自进化单轮至少使用 120s；推理模型建议设为 120–240s。
                </p>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700">
                  温度（Temperature，0–2）
                </label>
                <input
                  type="number"
                  min={0}
                  max={2}
                  step={0.1}
                  value={temperature}
                  onChange={(e) => setTemperature(Number(e.target.value))}
                  className="w-full h-10 px-3 text-sm font-mono tabular-nums bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                />
                <p className="text-[11px] text-slate-500">
                  SQL 规划与术语提炼建议保持在 0.0 – 0.2。
                </p>
              </div>
            </div>

            {meta && (meta.envFallback.baseUrlSet || meta.envFallback.modelSet || meta.envFallback.apiKeySet) && (
              <p className="text-[11px] text-slate-500 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
                检测到服务端环境变量回退项：
                {meta.envFallback.baseUrlSet ? ' LLM_BASE_URL' : ''}
                {meta.envFallback.modelSet ? ' LLM_MODEL' : ''}
                {meta.envFallback.apiKeySet ? ' LLM_API_KEY' : ''}
                。表单中留空的字段会自动使用对应环境变量。
              </p>
            )}

            {message && (
              <div className="px-3.5 py-2.5 text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg">
                {message}
              </div>
            )}
            {error && (
              <div className="px-3.5 py-2.5 text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg">
                {error}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                type="button"
                onClick={() => void handleTest()}
                disabled={testing || saving || !baseUrl.trim() || !model.trim()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <Activity className="w-3.5 h-3.5" />
                {testing ? '正在测试连通性…' : '测试连通性'}
              </button>
              <button
                type="button"
                onClick={() => void handleSave()}
                disabled={saving || testing}
                className="inline-flex items-center gap-2 px-5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                {saving ? '正在保存…' : '保存配置'}
              </button>
            </div>

            {testResult && (
              <div className="p-4 bg-emerald-50/70 border border-emerald-200 rounded-lg space-y-1.5 text-xs">
                <div className="flex items-center gap-2 text-emerald-800 font-semibold">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>连通成功 · 延迟 {testResult.latencyMs} ms</span>
                </div>
                <p className="text-slate-700">
                  请求端点：<span className="font-mono break-all">{testResult.endpoint}</span>
                </p>
                <p className="text-slate-700">
                  返回模型：<span className="font-mono">{testResult.model}</span>
                  {testResult.reply && (
                    <>
                      {' '}· 响应内容：<span className="font-mono">{testResult.reply}</span>
                    </>
                  )}
                </p>
              </div>
            )}

            {testError && (
              <div className="p-4 bg-red-50 border border-red-200 rounded-lg flex items-start gap-2 text-xs text-red-700">
                <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span className="break-all">{testError}</span>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
