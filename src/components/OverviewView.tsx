import { useState } from 'react';
import { ArrowRight, CheckCircle2, ShieldAlert, FileCode2, Play } from 'lucide-react';
import { ARCHITECTURE_STAGES, COMPARISON_ROWS } from '../data/seed';
import { NavView } from '../types/governance';

interface OverviewViewProps {
  visibleUserCount: number;
  tableCount: number;
  auditCount: number;
  onNavigate: (view: NavView) => void;
}

export function OverviewView({
  visibleUserCount,
  tableCount,
  auditCount,
  onNavigate,
}: OverviewViewProps) {
  const [selectedStageId, setSelectedStageId] = useState<string>(ARCHITECTURE_STAGES[1].id);
  const selectedStage =
    ARCHITECTURE_STAGES.find((s) => s.id === selectedStageId) ?? ARCHITECTURE_STAGES[0];

  return (
    <div className="space-y-10">
      {/* Intro Heading */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-8 border-b border-slate-200">
        <div className="max-w-3xl space-y-3">
          <p className="text-xs font-medium text-slate-500">
            NVIDIA auto-ontology · Dataphin JDBC Delegation Mode · MCP 问答安全链路
          </p>
          <h1 className="text-3xl font-semibold tracking-tight text-slate-900 leading-tight">
            面向本体 MCP 问答的多用户数据权限管控方案
          </h1>
          <p className="text-[15px] leading-relaxed text-slate-600">
            保留 auto-ontology“元数据映射 + 回源实时执行”的轻量化架构，通过网关签名透传真实用户
            <span className="font-mono text-[13px] text-slate-800 mx-1">delegation_uid</span>
            、本体召回预过滤、SQL 显式列守卫与 Dataphin JDBC 代理执行，实现表级、列级与行级的闭环隔离。
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('simulator')}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700"
          >
            <Play className="w-4 h-4" />
            打开权限仿真
          </button>
          <button
            type="button"
            onClick={() => onNavigate('blueprint')}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileCode2 className="w-4 h-4" />
            查看改造代码
          </button>
        </div>
      </section>

      {/* Clean horizontal summary strip (no nested card shadows) */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-xl bg-white divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5 space-y-1">
          <p className="text-xs text-slate-500">受控安全防线</p>
          <p className="text-2xl font-semibold text-slate-900 tabular-nums">4 层</p>
          <p className="text-xs text-slate-500">网关 · 召回 · SQL · 湖仓引擎</p>
        </div>
        <div className="p-5 space-y-1">
          <p className="text-xs text-slate-500">已配置策略账号</p>
          <p className="text-2xl font-semibold text-slate-900 tabular-nums">{visibleUserCount} 个</p>
          <p className="text-xs text-slate-500">含 3 类 Dataphin 映射方式</p>
        </div>
        <div className="p-5 space-y-1">
          <p className="text-xs text-slate-500">受管本体湖仓表</p>
          <p className="text-2xl font-semibold text-slate-900 tabular-nums">{tableCount} 张</p>
          <p className="text-xs text-slate-500">覆盖销售 / 客户 / 财务 / 人事域</p>
        </div>
        <div className="p-5 space-y-1">
          <p className="text-xs text-slate-500">累计校验审计记录</p>
          <p className="text-2xl font-semibold text-slate-900 tabular-nums">{auditCount} 条</p>
          <p className="text-xs text-slate-500">本地浏览器实时留痕</p>
        </div>
      </section>

      {/* Interactive Pipeline Architecture Diagram */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-2">
          <h2 className="text-lg font-semibold text-slate-900">端到端请求与鉴权链路</h2>
          <p className="text-xs text-slate-500">点击任意环节查看对应改造文件、输入输出契约与防护风险</p>
        </div>

        {/* Pipeline Step Rail */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2">
          {ARCHITECTURE_STAGES.map((stage, idx) => {
            const isSelected = stage.id === selectedStageId;
            return (
              <button
                key={stage.id}
                type="button"
                onClick={() => setSelectedStageId(stage.id)}
                className={`group relative text-left p-4 rounded-xl border transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 ${
                  isSelected
                    ? 'bg-slate-900 text-white border-slate-900'
                    : 'bg-white text-slate-900 border-slate-200 hover:border-slate-400'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      isSelected ? 'text-blue-300' : 'text-slate-400'
                    }`}
                  >
                    {stage.index}
                  </span>
                  {idx < ARCHITECTURE_STAGES.length - 1 && (
                    <ArrowRight
                      className={`hidden lg:block w-3.5 h-3.5 ${
                        isSelected ? 'text-slate-400' : 'text-slate-300'
                      }`}
                    />
                  )}
                </div>
                <p className="text-sm font-semibold leading-snug">{stage.title}</p>
                <p
                  className={`mt-1 text-xs leading-snug ${
                    isSelected ? 'text-slate-300' : 'text-slate-500'
                  }`}
                >
                  {stage.subtitle}
                </p>
              </button>
            );
          })}
        </div>

        {/* Selected Stage Inspector (flat hairline surface, no nested boxes) */}
        <div className="bg-white border border-slate-200 rounded-xl p-6 grid grid-cols-1 lg:grid-cols-12 gap-8">
          <div className="lg:col-span-7 space-y-4">
            <div className="space-y-1">
              <p className="text-xs text-slate-500">
                环节 {selectedStage.index} · {selectedStage.boundary}
              </p>
              <h3 className="text-xl font-semibold text-slate-900">
                {selectedStage.title}
              </h3>
            </div>

            <ul className="space-y-2.5 text-sm text-slate-700 leading-relaxed">
              {selectedStage.responsibilities.map((item, i) => (
                <li key={i} className="flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-blue-700 shrink-0 mt-0.5" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="lg:col-span-5 lg:border-l lg:border-slate-200 lg:pl-8 space-y-4 text-sm">
            <div className="space-y-1">
              <p className="text-xs text-slate-500">对应改造文件或组件</p>
              <p className="font-mono text-[13px] text-slate-900 break-all">
                {selectedStage.targetFile}
              </p>
            </div>
            <div className="space-y-1">
              <p className="text-xs text-slate-500">输入契约</p>
              <p className="text-slate-800">{selectedStage.inputContract}</p>
            </div>
            <div className="space-y-1">
              <p className="text-xs text-slate-500">输出契约</p>
              <p className="font-mono text-[12px] text-slate-800 break-words">
                {selectedStage.outputContract}
              </p>
            </div>
            <div className="space-y-1 pt-2 border-t border-slate-100">
              <p className="text-xs text-slate-500 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-700" />
                关键防护风险
              </p>
              <p className="text-slate-700">{selectedStage.riskPrevented}</p>
            </div>
          </div>
        </div>
      </section>

      {/* Architecture Comparison Table */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-2">
          <h2 className="text-lg font-semibold text-slate-900">与传统单一公共 AK 方案对比</h2>
          <p className="text-xs text-slate-500">覆盖元数据发现、样本值侧信道与湖仓执行隔离</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[680px]">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                <th className="py-3 px-4 w-48">管控维度</th>
                <th className="py-3 px-4">传统单一公共 AK / 直连模式</th>
                <th className="py-3 px-4">本方案（本体预过滤 + JDBC 代理）</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {COMPARISON_ROWS.map((row) => (
                <tr key={row.dimension} className="hover:bg-slate-50/70 transition-colors">
                  <td className="py-3.5 px-4 font-medium text-slate-900">{row.dimension}</td>
                  <td className="py-3.5 px-4 text-slate-500">{row.legacy}</td>
                  <td className="py-3.5 px-4 text-slate-900 font-medium">{row.proposed}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
