import { useState } from 'react';
import { Copy, Check, Download, FileText } from 'lucide-react';
import { BLUEPRINT_FILES, generateFullMarkdownDoc } from '../data/blueprints';

export function BlueprintView() {
  const [selectedId, setSelectedId] = useState<string>(BLUEPRINT_FILES[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeFile =
    BLUEPRINT_FILES.find((f) => f.id === selectedId) ?? BLUEPRINT_FILES[0];

  const handleCopy = async () => {
    await navigator.clipboard.writeText(activeFile.code);
    setCopiedId(activeFile.id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleDownloadFile = () => {
    const fileName = activeFile.path.split('/').pop() ?? 'blueprint.txt';
    const blob = new Blob([activeFile.code], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadMarkdown = () => {
    const doc = generateFullMarkdownDoc();
    const blob = new Blob([doc], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'auto-ontology-dataphin-permission-blueprint.md';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-200">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            实施代码与部署蓝图
          </h1>
          <p className="text-sm text-slate-600">
            按 <span className="font-mono text-xs text-slate-800">NVIDIA/auto-ontology</span> 真实目录结构整理的参考改造代码，支持单文件复制、下载或导出完整 Markdown 方案文档。
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadMarkdown}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <FileText className="w-4 h-4" />
          导出完整方案文档 (.md)
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* File List */}
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          <div className="px-4 py-3 bg-slate-50 rounded-t-xl">
            <h2 className="text-xs font-semibold text-slate-600">
              改造文件清单 · 共 {BLUEPRINT_FILES.length} 个
            </h2>
          </div>
          {BLUEPRINT_FILES.map((file) => {
            const isSelected = file.id === activeFile.id;
            return (
              <button
                key={file.id}
                type="button"
                onClick={() => setSelectedId(file.id)}
                className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                  isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                }`}
              >
                <p className="text-xs text-slate-500">{file.layer}</p>
                <p className="text-sm font-semibold text-slate-900 mt-0.5">{file.title}</p>
                <p className="font-mono text-[11px] text-slate-500 mt-1 truncate">
                  {file.path}
                </p>
              </button>
            );
          })}
        </div>

        {/* Code Viewer */}
        <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-start justify-between gap-4">
            <div className="space-y-1">
              <p className="font-mono text-xs text-blue-700">{activeFile.path}</p>
              <h2 className="text-base font-semibold text-slate-900">{activeFile.title}</h2>
              <p className="text-xs text-slate-600 leading-relaxed max-w-2xl">
                {activeFile.summary}
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                {copiedId === activeFile.id ? (
                  <Check className="w-3.5 h-3.5 text-emerald-700" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {copiedId === activeFile.id ? '已复制' : '复制代码'}
              </button>
              <button
                type="button"
                onClick={handleDownloadFile}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                下载
              </button>
            </div>
          </div>

          <pre className="p-5 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed overflow-x-auto max-h-[620px]">
            <code>{activeFile.code}</code>
          </pre>
        </div>
      </div>
    </div>
  );
}
