import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  Database,
  Download,
  GitBranch,
  PlugZap,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import {
  api,
  type EvoImpactReport,
  type EvoProposal,
  type EvoResolveResponse,
  type EvoVersionDiff,
  type EvoWorkspaceSnapshot,
  type ExternalImportResponse,
  type PgIntrospectBundle,
  type PolicyOntologyMeta,
} from '../lib/api';
import type { AutoOntologyRole } from '../types/governance';
import { EvolutionPanel } from './EvolutionPanel';
import { DomainsManageView } from './ontology/DomainsManageView';
import { TermsVisualView } from './ontology/TermsVisualView';
import { MappingsVisualView } from './ontology/MappingsVisualView';
import { RelationsGraphView } from './ontology/RelationsGraphView';
import { ReasoningPanel } from './ontology/ReasoningPanel';
import { OntologyAssistantSidebar } from './ontology/OntologyAssistantSidebar';
import {
  McpConfigPanel,
  buildMcpServersConfig,
  copyToClipboard,
} from './ontology/McpConfigPanel';
import type { SaveOntologyChangeInput } from './ontology/ontologyVisualUtils';

interface OntologyViewProps {
  currentUserRole: AutoOntologyRole;
  onNavigatePolicies: () => void;
  onNavigateLlm?: () => void;
  onOntologyUpdated?: () => void;
}

type OntologyTab =
  | 'domains'
  | 'terms'
  | 'mappings'
  | 'relations'
  | 'evidence'
  | 'reasoning'
  | 'evolution'
  | 'proposals';
type ProposalFamily = 'terms' | 'mappings' | 'relations' | 'constraints';

const FAMILY_LABELS: Record<ProposalFamily, string> = {
  terms: '业务术语',
  mappings: '物理映射',
  relations: '实体关系',
  constraints: '安全约束',
};

const STATUS_LABELS: Record<EvoProposal['status'], string> = {
  pending: '待审核',
  published: '已发布',
  rejected: '已驳回',
};

export function OntologyView({
  currentUserRole,
  onNavigatePolicies,
  onNavigateLlm,
  onOntologyUpdated,
}: OntologyViewProps) {
  const isAdmin = currentUserRole === 'admin';

  const [snapshot, setSnapshot] = useState<EvoWorkspaceSnapshot | null>(null);
  const [selectedVersion, setSelectedVersion] = useState<string>('');
  const [activeVersion, setActiveVersion] = useState<string>('');
  const [activatingVersion, setActivatingVersion] = useState(false);
  const [assistantOpen, setAssistantOpen] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<OntologyTab>('terms');
  const [domainMeta, setDomainMeta] = useState<PolicyOntologyMeta | null>(null);
  const [domainMetaLoading, setDomainMetaLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [focusTermId, setFocusTermId] = useState<string | null>(null);

  // Concept resolver state
  const [resolveInput, setResolveInput] = useState('');
  const [resolving, setResolving] = useState(false);
  const [resolveResult, setResolveResult] = useState<EvoResolveResponse | null>(null);
  const [resolveError, setResolveError] = useState<string | null>(null);

  // Evolution proposals state
  const [proposals, setProposals] = useState<EvoProposal[]>([]);
  const [proposalsError, setProposalsError] = useState<string | null>(null);
  const [proposalOpen, setProposalOpen] = useState(false);
  const [proposalFamily, setProposalFamily] = useState<ProposalFamily>('terms');
  const [proposalOp, setProposalOp] = useState<'upsert' | 'delete'>('upsert');
  const [proposalId, setProposalId] = useState('');
  const [proposalName, setProposalName] = useState('');
  const [proposalDef, setProposalDef] = useState('');
  const [proposalScope, setProposalScope] = useState('sales');
  const [proposalAliases, setProposalAliases] = useState('');
  const [proposalTermId, setProposalTermId] = useState('');
  const [proposalTable, setProposalTable] = useState('');
  const [proposalColumn, setProposalColumn] = useState('');
  const [proposalAgg, setProposalAgg] = useState('');
  const [proposalFormula, setProposalFormula] = useState('');
  const [proposalTimeCol, setProposalTimeCol] = useState('');
  const [proposalCardinality, setProposalCardinality] = useState('N:1');
  const [proposalIsDefault, setProposalIsDefault] = useState(false);
  const [proposalSqlFilter, setProposalSqlFilter] = useState('');
  const [proposalSource, setProposalSource] = useState('');
  const [proposalTarget, setProposalTarget] = useState('');
  const [proposalRelType, setProposalRelType] = useState('belongs_to');
  const [proposalReason, setProposalReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [enforceEvalGate, setEnforceEvalGate] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<{
    input: SaveOntologyChangeInput;
    impact: EvoImpactReport | null;
    loading: boolean;
    error: string | null;
  } | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  // PostgreSQL read-only schema introspection state (admin only)
  const [pgPanelOpen, setPgPanelOpen] = useState(false);
  const [pgEnvConfigured, setPgEnvConfigured] = useState(false);
  const [pgUseEnv, setPgUseEnv] = useState(false);
  const [pgHost, setPgHost] = useState('');
  const [pgPort, setPgPort] = useState('5432');
  const [pgDatabase, setPgDatabase] = useState('');
  const [pgUser, setPgUser] = useState('');
  const [pgPassword, setPgPassword] = useState('');
  const [pgSsl, setPgSsl] = useState(false);
  const [pgSchema, setPgSchema] = useState('public');
  const [pgTableFilter, setPgTableFilter] = useState('');
  const [pgEnrichAi, setPgEnrichAi] = useState(false);
  const [pgBusy, setPgBusy] = useState(false);
  const [pgError, setPgError] = useState<string | null>(null);
  const [pgPreview, setPgPreview] = useState<PgIntrospectBundle | null>(null);
  const [pgSelectedTables, setPgSelectedTables] = useState<string[]>([]);
  const [pgPreviewSearch, setPgPreviewSearch] = useState('');

  // External ontology import state (admin only)
  const [importOpen, setImportOpen] = useState(false);
  const [importFormat, setImportFormat] = useState<
    | 'auto'
    | 'evo_json'
    | 'json_ld'
    | 'turtle'
    | 'yaml'
    | 'dbt_yaml'
    | 'openapi_json'
    | 'csv_dict'
  >('auto');
  const [importContent, setImportContent] = useState('');
  const [importBusy, setImportBusy] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importPreview, setImportPreview] = useState<ExternalImportResponse['bundle'] | null>(
    null
  );

  // Version diff state
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffBase, setDiffBase] = useState('');
  const [diffTarget, setDiffTarget] = useState('');
  const [diffBusy, setDiffBusy] = useState(false);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [diffResult, setDiffResult] = useState<EvoVersionDiff | null>(null);

  // MCP config copy/panel state (accessible to all signed-in roles)
  const [mcpPanelOpen, setMcpPanelOpen] = useState(false);
  const [mcpCopied, setMcpCopied] = useState(false);

  const loadDomainMeta = useCallback(async () => {
    setDomainMetaLoading(true);
    try {
      const m = await api.getPolicyOntologyMeta();
      setDomainMeta(m);
    } catch {
      // keep previous metadata
    } finally {
      setDomainMetaLoading(false);
    }
  }, []);

  const loadWorkspace = useCallback(
    async (version?: string) => {
      setLoading(true);
      setError(null);
      try {
        const snap = await api.getEvoWorkspace(version || undefined);
        setSnapshot(snap);
        if (!version) {
          setSelectedVersion(snap.version);
          setActiveVersion(snap.version);
        }
        void loadDomainMeta();
      } catch (err) {
        setError((err as Error).message || '无法加载 EvoOntology 本体工作区。');
      } finally {
        setLoading(false);
      }
    },
    [loadDomainMeta]
  );

  const handleCreateDomain = async (payload: { id: string; label: string; description?: string }) => {
    const res = await api.createDomain(payload);
    setDomainMeta(res.meta);
    onOntologyUpdated?.();
  };

  const handleUpdateDomain = async (id: string, payload: { label: string; description?: string }) => {
    const res = await api.updateDomain(id, payload);
    setDomainMeta(res.meta);
    onOntologyUpdated?.();
  };

  const handleDeleteDomain = async (id: string) => {
    const res = await api.deleteDomain(id);
    setDomainMeta(res.meta);
    onOntologyUpdated?.();
  };

  const handleBindTableDomain = async (tableFullName: string, domainId: string) => {
    const res = await api.saveDomainBindings({
      tableBindings: { [tableFullName.toLowerCase()]: domainId },
    });
    setDomainMeta(res.meta);
    onOntologyUpdated?.();
  };

  const handleBindEntityDomain = async (termId: string, domainId: string) => {
    const res = await api.saveDomainBindings({
      entityBindings: { [termId]: domainId },
    });
    setDomainMeta(res.meta);
    onOntologyUpdated?.();
  };

  const loadProposals = useCallback(async () => {
    if (!isAdmin) return;
    setProposalsError(null);
    try {
      const res = await api.listEvoProposals();
      setProposals(res.data || []);
    } catch (err) {
      setProposalsError((err as Error).message || '无法读取演进提案列表。');
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadWorkspace();
    if (isAdmin) {
      void loadProposals();
      api
        .getPgIntrospectStatus()
        .then((s) => {
          setPgEnvConfigured(s.envConfigured);
          setPgUseEnv(s.envConfigured);
        })
        .catch(() => {});
    }
  }, [isAdmin, loadProposals, loadWorkspace]);

  const handlePgIntrospect = async (commit: boolean) => {
    if (commit && pgSelectedTables.length === 0) {
      setPgError('请至少勾选一张要导入的表。');
      return;
    }
    setPgBusy(true);
    setPgError(null);
    setActionMessage(null);
    try {
      const res = await api.introspectPostgres({
        useEnv: pgUseEnv,
        host: pgUseEnv ? undefined : pgHost.trim(),
        port: pgUseEnv ? undefined : Number(pgPort || 5432),
        database: pgUseEnv ? undefined : pgDatabase.trim(),
        user: pgUseEnv ? undefined : pgUser.trim(),
        password: pgUseEnv ? undefined : pgPassword,
        ssl: pgUseEnv ? undefined : pgSsl,
        schema: pgSchema.trim() || 'public',
        tableFilter: pgTableFilter.trim(),
        selectedTables: commit ? pgSelectedTables : undefined,
        commit,
        enrichWithAi: commit ? pgEnrichAi : false,
      });
      if (!commit) {
        setPgPreview(res.bundle);
        setPgSelectedTables(res.bundle.summary_tables.map((t) => t.table));
        setPgPreviewSearch('');
      }
      if (commit && res.committed) {
        setPgPassword('');
        setActionMessage(
          `已从 PostgreSQL 导入所选 ${res.bundle.tables_scanned} 张表、${res.bundle.columns_scanned} 个字段和 ${res.bundle.foreign_keys_found} 条外键关系${
            res.aiEnriched ? '（已完成 AI 语义补全）' : ''
          }，并发布新版本 ${res.committed.published_version}。${
            res.aiWarning ? ` 提示：${res.aiWarning}` : ''
          }`
        );
        await loadWorkspace();
        setSelectedVersion(res.committed.published_version);
        onOntologyUpdated?.();
      } else if (!commit && res.bundle.tables_scanned === 0) {
        setPgError(`schema "${res.bundle.schema}" 下未找到匹配的表或视图。`);
      }
    } catch (err) {
      setPgError((err as Error).message || 'PostgreSQL 只读探查失败。');
    } finally {
      setPgBusy(false);
    }
  };

  const togglePgTableSelection = (tableName: string) => {
    setPgSelectedTables((prev) =>
      prev.includes(tableName)
        ? prev.filter((name) => name !== tableName)
        : [...prev, tableName]
    );
  };

  const pgSelectedSet = useMemo(() => new Set(pgSelectedTables), [pgSelectedTables]);

  const filteredPgSummaryTables = useMemo(() => {
    const list = pgPreview?.summary_tables || [];
    const kw = pgPreviewSearch.trim().toLowerCase();
    if (!kw) return list;
    return list.filter(
      (t) =>
        t.table.toLowerCase().includes(kw) ||
        `${t.schema}.${t.table}`.toLowerCase().includes(kw) ||
        (t.comment || '').toLowerCase().includes(kw)
    );
  }, [pgPreview, pgPreviewSearch]);

  const pgSelectedColumnsCount = useMemo(() => {
    const list = pgPreview?.summary_tables || [];
    return list
      .filter((t) => pgSelectedSet.has(t.table))
      .reduce((sum, t) => sum + t.column_count, 0);
  }, [pgPreview, pgSelectedSet]);

  const handleImportFile = async (file: File | undefined) => {
    if (!file) return;
    setImportError(null);
    setImportPreview(null);
    if (file.size > 2 * 1024 * 1024) {
      setImportError('文件大小不能超过 2MB。');
      return;
    }
    const text = await file.text();
    setImportContent(text);
    const name = file.name.toLowerCase();
    if (name.endsWith('.ttl') || name.endsWith('.turtle')) setImportFormat('turtle');
    else if (name.endsWith('.jsonld')) setImportFormat('json_ld');
    else if (name.endsWith('.csv')) setImportFormat('csv_dict');
    else if (name.endsWith('.yaml') || name.endsWith('.yml')) setImportFormat('auto');
    else if (name.endsWith('.json')) setImportFormat('auto');
  };

  const runVersionDiff = async (baseVer: string, targetVer: string) => {
    if (!baseVer || !targetVer) {
      setDiffError('请选择要对比的两个版本。');
      return;
    }
    setDiffBusy(true);
    setDiffError(null);
    try {
      const res = await api.diffOntologyVersions(baseVer, targetVer);
      setDiffResult(res);
    } catch (err) {
      setDiffError((err as Error).message || '版本对比失败。');
    } finally {
      setDiffBusy(false);
    }
  };

  const handleExternalImport = async (commit: boolean) => {
    if (!importContent.trim()) {
      setImportError('请先上传或粘贴外部本体内容。');
      return;
    }
    setImportBusy(true);
    setImportError(null);
    setActionMessage(null);
    try {
      const res = await api.importExternalOntology({
        content: importContent,
        format: importFormat,
        commit,
      });
      setImportPreview(res.bundle);
      if (commit && res.committed) {
        setActionMessage(
          `已导入外部本体（${res.bundle.detected_format}）：术语 ${res.bundle.terms.length}、映射 ${res.bundle.mappings.length}、关系 ${res.bundle.relations.length}，发布新版本 ${res.committed.published_version}。`
        );
        setImportContent('');
        await loadWorkspace();
        setSelectedVersion(res.committed.published_version);
        onOntologyUpdated?.();
      }
    } catch (err) {
      setImportError((err as Error).message || '外部本体导入失败。');
    } finally {
      setImportBusy(false);
    }
  };

  const handleExport = async () => {
    try {
      const ver = selectedVersion || snapshot?.version;
      const data = await api.exportEvoVersion(ver);
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `evo-ontology-${ver || 'active'}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setActionMessage((err as Error).message || '导出本体失败。');
    }
  };

  const handleVersionChange = (nextVersion: string) => {
    setSelectedVersion(nextVersion);
    setResolveResult(null);
    void loadWorkspace(nextVersion);
  };

  const handleResolve = async (e: FormEvent) => {
    e.preventDefault();
    const mentions = resolveInput
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (mentions.length === 0) return;

    setResolving(true);
    setResolveError(null);
    try {
      const res = await api.resolveEvo(
        mentions,
        'ontology_studio_test',
        selectedVersion || undefined
      );
      setResolveResult(res);
    } catch (err) {
      setResolveError((err as Error).message || '语义解析失败。');
    } finally {
      setResolving(false);
    }
  };

  const handleStageProposal = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedId = proposalId.trim();
    if (!trimmedId) {
      setActionMessage('请填写条目 ID。');
      return;
    }

    let record: Record<string, unknown> = { id: trimmedId };
    if (proposalOp === 'upsert') {
      if (proposalFamily === 'terms') {
        record = {
          id: trimmedId,
          name: proposalName.trim() || trimmedId,
          type: 'metric',
          definition: proposalDef.trim(),
          scope: proposalScope.trim() || 'general',
          formula: proposalFormula.trim() || undefined,
          time_column: proposalTimeCol.trim() || undefined,
          aliases: proposalAliases
            .split(/[,，]/)
            .map((a) => a.trim())
            .filter(Boolean),
          lifecycle: { state: 'active' },
        };
      } else if (proposalFamily === 'mappings') {
        record = {
          id: trimmedId,
          term_id: proposalTermId.trim(),
          database_source: 'dataphin',
          table: proposalTable.trim(),
          column: proposalColumn.trim(),
          aggregation_semantics: proposalAgg.trim() || undefined,
          time_column: proposalTimeCol.trim() || undefined,
          derived_formula: proposalFormula.trim() || undefined,
          validation: { confidence: 'medium', evidence: [] },
          lifecycle: { state: 'active' },
        };
      } else if (proposalFamily === 'relations') {
        record = {
          id: trimmedId,
          source: proposalSource.trim(),
          relation_type: proposalRelType.trim() || 'related_to',
          target: proposalTarget.trim(),
          connection_condition: proposalDef.trim(),
          cardinality: proposalCardinality || undefined,
          is_default: proposalIsDefault || undefined,
          lifecycle: { state: 'active' },
        };
      } else {
        record = {
          id: trimmedId,
          target: proposalTarget.trim(),
          constraint_type: 'security',
          severity: 'warn',
          scope: 'sql_generation',
          sql_filter: proposalSqlFilter.trim() || undefined,
          trigger_keywords: proposalAliases
            .split(/[,，]/)
            .map((a) => a.trim())
            .filter(Boolean),
          description: proposalDef.trim(),
          lifecycle: { state: 'active' },
        };
      }
    }

    setSubmitting(true);
    setActionMessage(null);
    try {
      await api.proposeEvoChange({
        family: proposalFamily,
        operation: proposalOp,
        record,
        reason: proposalReason.trim() || '控制台提交本体演进提案',
      });
      setActionMessage(
        isAdmin
          ? '提案已进入待审核队列，点击“发布为新版本”即可生效。'
          : '提案已提交至待审核队列，需管理员审批后发布为新版本。'
      );
      setProposalOpen(false);
      setProposalId('');
      setProposalName('');
      setProposalDef('');
      setProposalAliases('');
      setProposalColumn('');
      setProposalAgg('');
      setProposalFormula('');
      setProposalTimeCol('');
      setProposalCardinality('N:1');
      setProposalIsDefault(false);
      setProposalSqlFilter('');
      setProposalReason('');
      if (isAdmin) {
        await loadProposals();
      }
      setActiveTab('proposals');
    } catch (err) {
      setActionMessage((err as Error).message || '提交提案失败。');
    } finally {
      setSubmitting(false);
    }
  };

  const handlePublish = async (id: string) => {
    setActionMessage(null);
    try {
      const res = await api.publishEvoProposal(id, { enforceEvalGate });
      const nextVer = res.data.published_version;
      setActionMessage(`已发布新本体版本 ${nextVer || ''}。`);
      await Promise.all([loadWorkspace(), loadProposals()]);
      if (nextVer) setSelectedVersion(nextVer);
      onOntologyUpdated?.();
    } catch (err) {
      setActionMessage((err as Error).message || '发布提案失败。');
    }
  };

  const handleReject = async (id: string) => {
    setActionMessage(null);
    try {
      await api.rejectEvoProposal(id);
      setActionMessage('提案已驳回，当前生效版本未受影响。');
      await loadProposals();
    } catch (err) {
      setActionMessage((err as Error).message || '驳回提案失败。');
    }
  };

  const handleActivateVersion = async (targetVer: string) => {
    if (!targetVer || targetVer === activeVersion) return;
    setActivatingVersion(true);
    setActionMessage(null);
    try {
      const res = await api.activateOntologyVersion(targetVer);
      setActiveVersion(res.active_version);
      setSelectedVersion(res.active_version);
      setActionMessage(
        `已切换/回滚生效本体版本：${res.previous_version} → ${res.active_version}（已记入审计日志）。`
      );
      await loadWorkspace(res.active_version);
      onOntologyUpdated?.();
    } catch (err) {
      setActionMessage((err as Error).message || '切换本体版本失败。');
    } finally {
      setActivatingVersion(false);
    }
  };

  const executeVisualChange = async (input: SaveOntologyChangeInput) => {
    setActionMessage(null);
    try {
      const staged = await api.proposeEvoChange({
        family: input.family,
        operation: input.operation,
        record: input.record,
        reason: input.reason,
      });
      if (input.publishImmediately && isAdmin) {
        const pub = await api.publishEvoProposal(staged.data.id, { enforceEvalGate });
        const nextVer = pub.data.published_version;
        setActionMessage(`已保存并发布新本体版本 ${nextVer || ''}。`);
        await Promise.all([loadWorkspace(), loadProposals()]);
        if (nextVer) setSelectedVersion(nextVer);
        onOntologyUpdated?.();
      } else {
        setActionMessage(
          isAdmin
            ? '变更提案已提交至待审核队列，可在「版本演进」中审核发布。'
            : '变更提案已提交至待审核队列，需管理员审批后发布为新版本。'
        );
        if (isAdmin) await loadProposals();
      }
    } catch (err) {
      setActionMessage((err as Error).message || '保存本体变更失败。');
      throw err;
    }
  };

  const handleSaveVisualChange = async (input: SaveOntologyChangeInput) => {
    if (input.operation === 'delete') {
      const id = String(input.record.id || '').trim();
      setPendingDelete({ input, impact: null, loading: true, error: null });
      try {
        const impact = await api.analyzeOntologyImpact(
          input.family,
          id,
          selectedVersion || snapshot?.version
        );
        setPendingDelete({ input, impact, loading: false, error: null });
      } catch (err) {
        setPendingDelete({
          input,
          impact: null,
          loading: false,
          error: (err as Error).message || '影响面分析失败，仍可确认删除。',
        });
      }
      return;
    }
    await executeVisualChange(input);
  };

  const q = searchQuery.trim().toLowerCase();

  const filteredTerms = useMemo(() => {
    const list = snapshot?.terms || [];
    if (!q) return list;
    return list.filter((t) =>
      JSON.stringify(t).toLowerCase().includes(q)
    );
  }, [snapshot, q]);

  const filteredMappings = useMemo(() => {
    const list = snapshot?.mappings || [];
    if (!q) return list;
    return list.filter((m) =>
      JSON.stringify(m).toLowerCase().includes(q)
    );
  }, [snapshot, q]);

  const filteredRelations = useMemo(() => {
    const list = snapshot?.relations || [];
    if (!q) return list;
    return list.filter((r) => JSON.stringify(r).toLowerCase().includes(q));
  }, [snapshot, q]);

  const filteredConstraints = useMemo(() => {
    const list = snapshot?.constraints || [];
    if (!q) return list;
    return list.filter((c) => JSON.stringify(c).toLowerCase().includes(q));
  }, [snapshot, q]);

  const filteredEvidence = useMemo(() => {
    const list = snapshot?.evidence || [];
    if (!q) return list;
    return list.filter((ev) => JSON.stringify(ev).toLowerCase().includes(q));
  }, [snapshot, q]);

  const pendingCount = proposals.filter((p) => p.status === 'pending').length;

  return (
    <div className="flex flex-col xl:flex-row gap-6 items-start">
      <div className="flex-1 min-w-0 w-full space-y-8">
      {/* Header & Summary */}
      <section className="space-y-5">
        <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
          <div className="space-y-1.5">
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
              EvoOntology 本体中心
            </h1>
            <p className="text-sm text-slate-600 max-w-2xl">
              查看当前用户权限视图下的业务术语、物理字段映射、实体关系、安全约束与验证证据，并通过版本演进提案受控发布新版本。
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            {snapshot && snapshot.available_versions.length > 0 && (
              <label className="inline-flex items-center gap-2 text-xs text-slate-600">
                <span>版本</span>
                <select
                  value={selectedVersion || snapshot.version}
                  onChange={(e) => handleVersionChange(e.target.value)}
                  className="h-9 px-2.5 text-xs font-mono bg-white border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                >
                  {snapshot.available_versions.map((ver) => (
                    <option key={ver} value={ver}>
                      {ver}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {snapshot && snapshot.available_versions.length >= 2 && (
              <button
                type="button"
                onClick={() => {
                  const nextOpen = !diffOpen;
                  setDiffOpen(nextOpen);
                  if (nextOpen) {
                    const versions = snapshot.available_versions;
                    const t = selectedVersion || snapshot.version || versions[0];
                    const b = versions.find((v) => v !== t) || versions[0];
                    setDiffBase(b);
                    setDiffTarget(t);
                    void runVersionDiff(b, t);
                  }
                }}
                className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
                  diffOpen
                    ? 'bg-slate-900 text-white border-slate-900'
                    : 'text-slate-700 bg-white border-slate-300 hover:bg-slate-50'
                }`}
              >
                <GitBranch className="w-3.5 h-3.5" />
                版本对比
              </button>
            )}
            {isAdmin &&
              selectedVersion &&
              activeVersion &&
              selectedVersion !== activeVersion && (
                <button
                  type="button"
                  disabled={activatingVersion}
                  onClick={() => void handleActivateVersion(selectedVersion)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-300 hover:bg-amber-100 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  {activatingVersion ? '切换中…' : '切换/回滚到此版本'}
                </button>
              )}
            <button
              type="button"
              onClick={() => {
                void loadWorkspace(selectedVersion || undefined);
                if (isAdmin) void loadProposals();
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              刷新
            </button>
            <button
              type="button"
              onClick={() => void handleExport()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              导出 JSON
            </button>
            <button
              type="button"
              onClick={() => setAssistantOpen((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer border ${
                assistantOpen
                  ? 'bg-slate-900 text-white border-slate-900 hover:bg-slate-800'
                  : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5" />
              AI 助手
            </button>
            <button
              type="button"
              onClick={async () => {
                const origin =
                  typeof window !== 'undefined' && window.location?.origin
                    ? window.location.origin
                    : 'http://localhost:3000';
                const ok = await copyToClipboard(buildMcpServersConfig(origin));
                if (ok) {
                  setMcpCopied(true);
                  window.setTimeout(() => setMcpCopied(false), 2000);
                  setActionMessage('已复制标准 MCP 配置（mcpServers JSON），填入 API Token 后即可接入其他 Agent。');
                }
                setMcpPanelOpen((prev) => !prev);
                setPgPanelOpen(false);
                setImportOpen(false);
                setProposalOpen(false);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              {mcpCopied ? (
                <Check className="w-3.5 h-3.5 text-emerald-700" />
              ) : (
                <PlugZap className="w-3.5 h-3.5" />
              )}
              {mcpCopied ? '已复制 MCP 配置' : '复制 MCP 配置'}
            </button>
            {isAdmin && (
              <button
                type="button"
                onClick={() => {
                  setImportOpen((prev) => !prev);
                  setPgPanelOpen(false);
                  setProposalOpen(false);
                  setMcpPanelOpen(false);
                  setImportError(null);
                  setActionMessage(null);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                导入外部本体
              </button>
            )}
            {isAdmin && (
              <button
                type="button"
                onClick={() => {
                  setPgPanelOpen((prev) => !prev);
                  setImportOpen(false);
                  setProposalOpen(false);
                  setMcpPanelOpen(false);
                  setPgError(null);
                  setActionMessage(null);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                <Database className="w-3.5 h-3.5" />
                从 PostgreSQL 导入
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setProposalOpen((prev) => !prev);
                setPgPanelOpen(false);
                setImportOpen(false);
                setMcpPanelOpen(false);
                setActionMessage(null);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              提交演进提案
            </button>
          </div>
        </div>

        {/* Clean Unboxed KPI Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-y-4 gap-x-6 py-4 border-y border-slate-200">
          <div>
            <p className="text-xs text-slate-500">当前生效版本</p>
            <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
              {snapshot?.version || '—'}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500">可见业务术语</p>
            <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
              {snapshot?.counts.terms ?? '—'}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500">物理字段映射</p>
            <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
              {snapshot?.counts.mappings ?? '—'}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500">关系 / 约束</p>
            <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
              {snapshot
                ? `${snapshot.counts.relations} / ${snapshot.counts.constraints}`
                : '—'}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500">权限隐藏项</p>
            <p className="mt-1 font-mono text-lg font-semibold text-slate-900 tabular-nums">
              {snapshot?.hidden_items_for_caller ?? '—'}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500">数据来源</p>
            <p className="mt-1 text-sm font-medium text-slate-900">
              {snapshot?.source === 'evo_gateway'
                ? 'EvoOntology 网关'
                : snapshot?.source === 'local_workspace'
                ? '本地工作区 JSON'
                : '加载中'}
            </p>
          </div>
        </div>
      </section>

      {/* MCP Config Copy Panel */}
      {mcpPanelOpen && (
        <McpConfigPanel
          version={snapshot?.version || ''}
          source={snapshot?.source}
          isAdmin={isAdmin}
          onClose={() => setMcpPanelOpen(false)}
        />
      )}

      {/* PostgreSQL Read-Only Schema Introspection Panel */}
      {isAdmin && pgPanelOpen && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-slate-900">
                PostgreSQL 只读元数据探查与本体导入
              </h2>
              <p className="text-xs text-slate-500">
                以只读事务扫描指定 schema 的表、字段、注释、主键、外键和潜在敏感字段，生成业务术语、物理映射、实体关系与隐私约束，不会读取原始业务行数据，也不会保存密码。
              </p>
            </div>
            <button
              type="button"
              onClick={() => setPgPanelOpen(false)}
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
              aria-label="关闭导入面板"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {pgEnvConfigured && (
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={pgUseEnv}
                onChange={(e) => setPgUseEnv(e.target.checked)}
                className="rounded border-slate-300"
              />
              使用服务端环境变量 <span className="font-mono">PG_ONTOLOGY_URL</span> 连接（推荐）
            </label>
          )}

          {!pgUseEnv && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">主机地址</span>
                <input
                  value={pgHost}
                  onChange={(e) => setPgHost(e.target.value)}
                  placeholder="127.0.0.1 或 db.example.com"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">端口</span>
                <input
                  value={pgPort}
                  onChange={(e) => setPgPort(e.target.value)}
                  placeholder="5432"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">数据库名</span>
                <input
                  value={pgDatabase}
                  onChange={(e) => setPgDatabase(e.target.value)}
                  placeholder="analytics"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">只读用户名</span>
                <input
                  value={pgUser}
                  onChange={(e) => setPgUser(e.target.value)}
                  placeholder="ontology_ro"
                  autoComplete="off"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">密码（仅本次使用）</span>
                <input
                  type="password"
                  value={pgPassword}
                  onChange={(e) => setPgPassword(e.target.value)}
                  placeholder="••••••••"
                  autoComplete="off"
                  className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-700 pt-6 cursor-pointer">
                <input
                  type="checkbox"
                  checked={pgSsl}
                  onChange={(e) => setPgSsl(e.target.checked)}
                  className="rounded border-slate-300"
                />
                启用 TLS/SSL 加密连接
              </label>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700">Schema</span>
              <input
                value={pgSchema}
                onChange={(e) => setPgSchema(e.target.value)}
                placeholder="public"
                className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
              />
            </label>
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700">表名包含（可选）</span>
              <input
                value={pgTableFilter}
                onChange={(e) => setPgTableFilter(e.target.value)}
                placeholder="例如：order"
                className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
              />
            </label>
            <div className="flex items-center gap-2 justify-end">
              <button
                type="button"
                disabled={pgBusy}
                onClick={() => void handlePgIntrospect(false)}
                className="h-9 px-4 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                {pgBusy ? '探查中…' : '只读探查预览'}
              </button>
              <button
                type="button"
                disabled={
                  pgBusy ||
                  !pgPreview ||
                  pgPreview.tables_scanned === 0 ||
                  pgSelectedTables.length === 0
                }
                onClick={() => void handlePgIntrospect(true)}
                className="h-9 px-4 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                {pgPreview && pgPreview.tables_scanned > 0
                  ? `导入所选 (${pgSelectedTables.length}) 张表并发布`
                  : '导入并发布新版本'}
              </button>
            </div>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={pgEnrichAi}
              onChange={(e) => setPgEnrichAi(e.target.checked)}
              className="rounded border-slate-300"
            />
            导入发布时使用 AI 自动补全中文术语名称、口径定义与检索别名（需在「大模型配置」中启用 OpenAI 兼容接口）
          </label>

          {pgError && (
            <p className="text-xs text-red-700">{pgError}</p>
          )}

          {pgPreview && pgPreview.tables_scanned > 0 && (
            <div className="pt-4 border-t border-slate-200 space-y-3">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <p className="text-xs text-slate-600">
                  已扫描 schema <span className="font-mono text-slate-900">{pgPreview.schema}</span>
                  <span className="mx-1.5">·</span>
                  共 <span className="font-mono tabular-nums text-slate-900">{pgPreview.tables_scanned}</span> 张表
                  <span className="mx-1.5">·</span>
                  已选{' '}
                  <span className="font-mono tabular-nums font-semibold text-slate-900">
                    {pgSelectedTables.length}
                  </span>{' '}
                  张表（{pgSelectedColumnsCount} 列）
                  <span className="mx-1.5">·</span>
                  <span className="font-mono tabular-nums text-slate-900">{pgPreview.foreign_keys_found}</span> 条外键关系
                  <span className="mx-1.5">·</span>
                  <span className="font-mono tabular-nums text-slate-900">{pgPreview.constraints.length}</span> 条敏感字段提示
                </p>
                <div className="flex items-center gap-2 shrink-0 flex-wrap">
                  <input
                    type="text"
                    value={pgPreviewSearch}
                    onChange={(e) => setPgPreviewSearch(e.target.value)}
                    placeholder="筛选表名或注释…"
                    className="h-8 px-2.5 text-xs bg-white border border-slate-300 rounded-md w-40 focus:outline-none focus:ring-2 focus:ring-slate-900/15"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      const visibleNames = filteredPgSummaryTables.map((t) => t.table);
                      setPgSelectedTables((prev) =>
                        Array.from(new Set([...prev, ...visibleNames]))
                      );
                    }}
                    className="h-8 px-2.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer whitespace-nowrap"
                  >
                    全选
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const visibleSet = new Set(filteredPgSummaryTables.map((t) => t.table));
                      setPgSelectedTables((prev) => {
                        const next = new Set(prev);
                        for (const name of visibleSet) {
                          if (next.has(name)) next.delete(name);
                          else next.add(name);
                        }
                        return Array.from(next);
                      });
                    }}
                    className="h-8 px-2.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer whitespace-nowrap"
                  >
                    反选
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (!pgPreviewSearch.trim()) {
                        setPgSelectedTables([]);
                      } else {
                        const visibleSet = new Set(filteredPgSummaryTables.map((t) => t.table));
                        setPgSelectedTables((prev) => prev.filter((name) => !visibleSet.has(name)));
                      }
                    }}
                    className="h-8 px-2.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer whitespace-nowrap"
                  >
                    清空
                  </button>
                </div>
              </div>

              <div className="max-h-64 overflow-y-auto border border-slate-200 rounded-lg divide-y divide-slate-100">
                {filteredPgSummaryTables.length === 0 ? (
                  <p className="px-4 py-6 text-xs text-slate-500 text-center">
                    没有匹配“{pgPreviewSearch}”的表
                  </p>
                ) : (
                  filteredPgSummaryTables.map((t) => {
                    const checked = pgSelectedSet.has(t.table);
                    return (
                      <label
                        key={`${t.schema}.${t.table}`}
                        className={`px-4 py-2.5 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2 cursor-pointer transition-colors ${
                          checked ? 'bg-slate-50/80 hover:bg-slate-100/70' : 'hover:bg-slate-50'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => togglePgTableSelection(t.table)}
                            className="rounded border-slate-300 shrink-0"
                          />
                          <div className="min-w-0 truncate">
                            <span className="font-mono font-medium text-slate-900">
                              {t.schema}.{t.table}
                            </span>
                            {t.comment && (
                              <span className="ml-2 text-slate-500">{t.comment}</span>
                            )}
                          </div>
                        </div>
                        <span className="text-slate-500 whitespace-nowrap shrink-0 pl-6 sm:pl-0">
                          {t.column_count} 列
                          {t.pii_columns.length > 0 && (
                            <span className="ml-2 text-amber-700">
                              敏感字段：{t.pii_columns.join(', ')}
                            </span>
                          )}
                        </span>
                      </label>
                    );
                  })
                )}
              </div>
              {pgSelectedTables.length === 0 && (
                <p className="text-xs text-amber-700">
                  请至少勾选 1 张表后再点击“导入并发布新版本”。
                </p>
              )}
            </div>
          )}
        </section>
      )}

      {/* Version Diff Panel */}
      {diffOpen && snapshot && snapshot.available_versions.length >= 2 && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-slate-700" />
                本体版本结构对比（Diff）
              </h2>
              <p className="text-xs text-slate-500">
                对比两个版本在授权视图内的术语、映射、关系、约束增删改明细与一致性错误变化。
              </p>
            </div>
            <button
              type="button"
              onClick={() => setDiffOpen(false)}
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
              aria-label="关闭版本对比面板"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="flex flex-wrap items-end gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-600 block">基线版本 (Base)</span>
              <select
                value={diffBase}
                onChange={(e) => setDiffBase(e.target.value)}
                className="h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
              >
                {snapshot.available_versions.map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
            <span className="pb-2 text-slate-400">→</span>
            <label className="space-y-1">
              <span className="text-slate-600 block">目标版本 (Target)</span>
              <select
                value={diffTarget}
                onChange={(e) => setDiffTarget(e.target.value)}
                className="h-9 px-2.5 font-mono bg-white border border-slate-300 rounded-lg"
              >
                {snapshot.available_versions.map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              disabled={diffBusy}
              onClick={() => void runVersionDiff(diffBase, diffTarget)}
              className="h-9 px-3.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg cursor-pointer"
            >
              {diffBusy ? '对比中…' : '执行对比'}
            </button>
          </div>

          {diffError && <p className="text-xs text-red-600">{diffError}</p>}

          {diffResult && (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <span className="px-2 py-0.5 rounded border bg-emerald-50 text-emerald-700 border-emerald-200 tabular-nums">
                  新增 {diffResult.summary.added}
                </span>
                <span className="px-2 py-0.5 rounded border bg-red-50 text-red-700 border-red-200 tabular-nums">
                  移除 {diffResult.summary.removed}
                </span>
                <span className="px-2 py-0.5 rounded border bg-amber-50 text-amber-800 border-amber-200 tabular-nums">
                  修改 {diffResult.summary.modified}
                </span>
                <span
                  className={`px-2 py-0.5 rounded border tabular-nums ${
                    diffResult.consistencyDelta.errorDelta > 0
                      ? 'bg-red-50 text-red-700 border-red-200'
                      : 'bg-slate-50 text-slate-700 border-slate-200'
                  }`}
                >
                  一致性错误：{diffResult.consistencyDelta.baseErrors} →{' '}
                  {diffResult.consistencyDelta.targetErrors}
                </span>
                <span className="text-slate-500 tabular-nums">
                  告警：{diffResult.consistencyDelta.baseWarnings} →{' '}
                  {diffResult.consistencyDelta.targetWarnings}
                </span>
              </div>

              {diffResult.summary.totalChanges === 0 ? (
                <p className="text-slate-500 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
                  两个版本在当前权限视图下无结构差异。
                </p>
              ) : (
                <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                  {(['terms', 'mappings', 'relations', 'constraints'] as const).map((fam) => {
                    const f = diffResult.families[fam];
                    const count = f.added.length + f.removed.length + f.modified.length;
                    if (count === 0) return null;
                    return (
                      <div key={fam} className="border border-slate-200 rounded-lg overflow-hidden">
                        <div className="bg-slate-50 px-3 py-1.5 font-medium text-slate-700 flex justify-between">
                          <span>{FAMILY_LABELS[fam]}</span>
                          <span className="font-mono text-[11px] text-slate-500">
                            +{f.added.length} / -{f.removed.length} / ~{f.modified.length}
                          </span>
                        </div>
                        <div className="divide-y divide-slate-100 px-3 py-1.5 font-mono text-[11px] space-y-1">
                          {f.added.slice(0, 15).map((item, i) => (
                            <div key={`a-${i}`} className="text-emerald-700">
                              + {String(item.id || '')} {String(item.name || item.table || '')}
                            </div>
                          ))}
                          {f.removed.slice(0, 15).map((item, i) => (
                            <div key={`r-${i}`} className="text-red-700">
                              - {String(item.id || '')} {String(item.name || item.table || '')}
                            </div>
                          ))}
                          {f.modified.slice(0, 15).map((item, i) => (
                            <div key={`m-${i}`} className="text-amber-800">
                              ~ {item.id}（变更字段：{item.changedFields.join(', ')}）
                            </div>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* External Ontology Import Panel */}
      {isAdmin && importOpen && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-sm font-semibold text-slate-900">
                导入外部本体（JSON / JSON-LD / Turtle / YAML / dbt / OpenAPI / CSV）
              </h2>
              <p className="text-xs text-slate-500">
                支持上传文件（最大 2MB）或直接粘贴外部本体定义。先预览解析结果，确认后再合并发布为新版本，不覆盖历史快照。
              </p>
            </div>
            <button
              type="button"
              onClick={() => setImportOpen(false)}
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
              aria-label="关闭外部导入面板"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-slate-700">
              <span>格式</span>
              <select
                value={importFormat}
                onChange={(e) =>
                  setImportFormat(
                    e.target.value as
                      | 'auto'
                      | 'evo_json'
                      | 'json_ld'
                      | 'turtle'
                      | 'yaml'
                      | 'dbt_yaml'
                      | 'openapi_json'
                      | 'csv_dict'
                  )
                }
                className="h-9 px-2.5 text-xs bg-white border border-slate-300 rounded-lg"
              >
                <option value="auto">自动识别</option>
                <option value="evo_json">EvoOntology JSON</option>
                <option value="json_ld">JSON-LD (@graph)</option>
                <option value="turtle">OWL / RDF Turtle (.ttl)</option>
                <option value="yaml">YAML</option>
                <option value="dbt_yaml">dbt schema.yml</option>
                <option value="openapi_json">OpenAPI JSON</option>
                <option value="csv_dict">CSV 数据字典</option>
              </select>
            </label>
            <label className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap">
              <Upload className="w-3.5 h-3.5" />
              选择本地文件
              <input
                type="file"
                accept=".json,.jsonld,.ttl,.turtle,.yaml,.yml,.csv,.txt"
                className="hidden"
                onChange={(e) => void handleImportFile(e.target.files?.[0])}
              />
            </label>
          </div>

          <textarea
            value={importContent}
            onChange={(e) => setImportContent(e.target.value)}
            rows={7}
            placeholder={'粘贴 EvoOntology JSON、JSON-LD、OWL Turtle、YAML、dbt schema.yml、OpenAPI JSON 或 CSV 数据字典内容…'}
            className="w-full p-3 text-xs font-mono bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
          />

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              disabled={importBusy || !importContent.trim()}
              onClick={() => void handleExternalImport(false)}
              className="h-9 px-4 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              {importBusy ? '解析中…' : '解析预览'}
            </button>
            <button
              type="button"
              disabled={
                importBusy ||
                !importPreview ||
                importPreview.terms.length +
                  importPreview.mappings.length +
                  importPreview.relations.length +
                  importPreview.constraints.length ===
                  0
              }
              onClick={() => void handleExternalImport(true)}
              className="h-9 px-4 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              导入并发布新版本
            </button>
          </div>

          {importError && <p className="text-xs text-red-700">{importError}</p>}

          {importPreview && (
            <div className="pt-4 border-t border-slate-200 space-y-2 text-xs text-slate-600">
              <p>
                识别格式：<span className="font-mono text-slate-900">{importPreview.detected_format}</span>
                <span className="mx-1.5">·</span>
                术语 <span className="font-mono tabular-nums text-slate-900">{importPreview.terms.length}</span>
                <span className="mx-1.5">·</span>
                映射 <span className="font-mono tabular-nums text-slate-900">{importPreview.mappings.length}</span>
                <span className="mx-1.5">·</span>
                关系 <span className="font-mono tabular-nums text-slate-900">{importPreview.relations.length}</span>
                <span className="mx-1.5">·</span>
                约束 <span className="font-mono tabular-nums text-slate-900">{importPreview.constraints.length}</span>
              </p>
              {importPreview.warnings.map((w, i) => (
                <p key={i} className="text-amber-700">{w}</p>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Inline Proposal Composer */}
      {proposalOpen && (
        <form
          onSubmit={handleStageProposal}
          className="bg-white border border-slate-200 rounded-xl p-6 space-y-5"
        >
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                提交本体演进提案（受控变更）
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                提案不会直接篡改当前线上版本，须由管理员审批发布后生成新版本快照。
              </p>
            </div>
            <button
              type="button"
              onClick={() => setProposalOpen(false)}
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md cursor-pointer"
              aria-label="关闭表单"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700">条目类型</span>
              <select
                value={proposalFamily}
                onChange={(e) => setProposalFamily(e.target.value as ProposalFamily)}
                className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
              >
                <option value="terms">业务术语 (terms)</option>
                <option value="mappings">物理映射 (mappings)</option>
                <option value="relations">实体关系 (relations)</option>
                <option value="constraints">安全约束 (constraints)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700">操作</span>
              <select
                value={proposalOp}
                onChange={(e) => setProposalOp(e.target.value as 'upsert' | 'delete')}
                className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
              >
                <option value="upsert">新增或更新</option>
                <option value="delete">删除</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-xs font-medium text-slate-700">条目 ID</span>
              <input
                required
                value={proposalId}
                onChange={(e) => setProposalId(e.target.value)}
                placeholder={
                  proposalFamily === 'terms'
                    ? 'term_refund_rate'
                    : proposalFamily === 'mappings'
                    ? 'map_refund_rate'
                    : proposalFamily === 'relations'
                    ? 'rel_order_refund'
                    : 'cst_refund_mask'
                }
                className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
              />
            </label>
          </div>

          {proposalOp === 'upsert' && proposalFamily === 'terms' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">术语名称</span>
                <input
                  required
                  value={proposalName}
                  onChange={(e) => setProposalName(e.target.value)}
                  placeholder="例如：订单退款率"
                  className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">业务域 (scope)</span>
                <select
                  value={proposalScope}
                  onChange={(e) => setProposalScope(e.target.value)}
                  className="w-full h-9 px-2.5 text-sm bg-white border border-slate-300 rounded-lg"
                >
                  {!(domainMeta?.domains || []).some(
                    (d) => d.id.toLowerCase() === proposalScope.toLowerCase()
                  ) &&
                    proposalScope && <option value={proposalScope}>{proposalScope}</option>}
                  {(domainMeta?.domains || []).map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.label || d.id}
                    </option>
                  ))}
                  {(domainMeta?.domains || []).length === 0 && !proposalScope && (
                    <option value="general">general</option>
                  )}
                </select>
              </label>
              <label className="space-y-1 md:col-span-2">
                <span className="text-xs font-medium text-slate-700">口径定义</span>
                <input
                  required
                  value={proposalDef}
                  onChange={(e) => setProposalDef(e.target.value)}
                  placeholder="退款订单金额占有效成交额的比例"
                  className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1 md:col-span-2">
                <span className="text-xs font-medium text-slate-700">
                  别名（英文逗号分隔）
                </span>
                <input
                  value={proposalAliases}
                  onChange={(e) => setProposalAliases(e.target.value)}
                  placeholder="refund_rate, 退款率"
                  className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">
                  衍生指标公式（可选）
                </span>
                <input
                  value={proposalFormula}
                  onChange={(e) => setProposalFormula(e.target.value)}
                  placeholder="SUM(refund_amt) / NULLIF(SUM(gmv), 0)"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">
                  时间维度字段（可选）
                </span>
                <input
                  value={proposalTimeCol}
                  onChange={(e) => setProposalTimeCol(e.target.value)}
                  placeholder="order_date"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
            </div>
          )}

          {proposalOp === 'upsert' && proposalFamily === 'mappings' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">关联术语 ID</span>
                <input
                  required
                  value={proposalTermId}
                  onChange={(e) => setProposalTermId(e.target.value)}
                  placeholder="term_order_gmv"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">物理表名</span>
                <input
                  required
                  value={proposalTable}
                  onChange={(e) => setProposalTable(e.target.value)}
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">字段名</span>
                <input
                  required
                  value={proposalColumn}
                  onChange={(e) => setProposalColumn(e.target.value)}
                  placeholder="gmv_amount"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">聚合语义</span>
                <input
                  value={proposalAgg}
                  onChange={(e) => setProposalAgg(e.target.value)}
                  placeholder="SUM(gmv_amount)"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">衍生公式（可选）</span>
                <input
                  value={proposalFormula}
                  onChange={(e) => setProposalFormula(e.target.value)}
                  placeholder="SUM(net_amt) / COUNT(DISTINCT user_id)"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">默认时间列（可选）</span>
                <input
                  value={proposalTimeCol}
                  onChange={(e) => setProposalTimeCol(e.target.value)}
                  placeholder="created_at"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
            </div>
          )}

          {proposalOp === 'upsert' && proposalFamily === 'relations' && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">源术语 ID</span>
                <input
                  required
                  value={proposalSource}
                  onChange={(e) => setProposalSource(e.target.value)}
                  placeholder="term_order_gmv"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">关系类型</span>
                <input
                  required
                  value={proposalRelType}
                  onChange={(e) => setProposalRelType(e.target.value)}
                  placeholder="belongs_to"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">目标术语 ID</span>
                <input
                  required
                  value={proposalTarget}
                  onChange={(e) => setProposalTarget(e.target.value)}
                  placeholder="term_customer_mobile"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1 md:col-span-2">
                <span className="text-xs font-medium text-slate-700">关联条件说明</span>
                <input
                  value={proposalDef}
                  onChange={(e) => setProposalDef(e.target.value)}
                  placeholder="a.customer_id = b.customer_id"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">关系基数</span>
                <select
                  value={proposalCardinality}
                  onChange={(e) => setProposalCardinality(e.target.value)}
                  className="w-full h-9 px-2.5 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                >
                  <option value="1:1">1:1</option>
                  <option value="1:N">1:N</option>
                  <option value="N:1">N:1</option>
                  <option value="N:M">N:M</option>
                </select>
              </label>
              <label className="md:col-span-3 inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={proposalIsDefault}
                  onChange={(e) => setProposalIsDefault(e.target.checked)}
                  className="rounded border-slate-300"
                />
                设为多路径消歧时的默认推荐路径（is_default）
              </label>
            </div>
          )}

          {proposalOp === 'upsert' && proposalFamily === 'constraints' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">目标术语 ID</span>
                <input
                  required
                  value={proposalTarget}
                  onChange={(e) => setProposalTarget(e.target.value)}
                  placeholder="term_order_gmv"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1">
                <span className="text-xs font-medium text-slate-700">
                  触发关键词（逗号分隔）
                </span>
                <input
                  value={proposalAliases}
                  onChange={(e) => setProposalAliases(e.target.value)}
                  placeholder="全部字段, SELECT *"
                  className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1 md:col-span-2">
                <span className="text-xs font-medium text-slate-700">
                  强制 SQL 过滤条件（可选，指标查询自动注入）
                </span>
                <input
                  value={proposalSqlFilter}
                  onChange={(e) => setProposalSqlFilter(e.target.value)}
                  placeholder="status = 'paid'"
                  className="w-full h-9 px-3 text-sm font-mono bg-white border border-slate-300 rounded-lg"
                />
              </label>
              <label className="space-y-1 md:col-span-2">
                <span className="text-xs font-medium text-slate-700">约束描述</span>
                <input
                  required
                  value={proposalDef}
                  onChange={(e) => setProposalDef(e.target.value)}
                  placeholder="查询必须包含日期分区条件"
                  className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
                />
              </label>
            </div>
          )}

          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pt-2 border-t border-slate-100">
            <label className="space-y-1 flex-1">
              <span className="text-xs font-medium text-slate-700">变更原因</span>
              <input
                value={proposalReason}
                onChange={(e) => setProposalReason(e.target.value)}
                placeholder="补充业务口径说明"
                className="w-full h-9 px-3 text-sm bg-white border border-slate-300 rounded-lg"
              />
            </label>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setProposalOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
              >
                {submitting ? '提交中…' : '提交至待审队列'}
              </button>
            </div>
          </div>
        </form>
      )}

      {actionMessage && (
        <div className="px-4 py-3 text-xs text-slate-800 bg-slate-100 border border-slate-200 rounded-lg flex items-center justify-between gap-4">
          <span>{actionMessage}</span>
          <button
            type="button"
            onClick={() => setActionMessage(null)}
            className="text-slate-500 hover:text-slate-800 cursor-pointer"
            aria-label="关闭提示"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Concept Resolver Bar */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">语义解析测试</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              输入业务词（如 <span className="font-mono">GMV, 手机号, 毛利率</span>），按当前登录账号的 RBAC 策略实时解析可见术语与物理映射。
            </p>
          </div>
          <button
            type="button"
            onClick={onNavigatePolicies}
            className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-4 whitespace-nowrap self-start sm:self-auto cursor-pointer"
          >
            调整数据权限
          </button>
        </div>

        <form onSubmit={handleResolve} className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Sparkles className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={resolveInput}
              onChange={(e) => setResolveInput(e.target.value)}
              placeholder="输入业务概念，多个词用逗号分隔，例如：GMV, 手机号"
              className="w-full h-10 pl-9 pr-3 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
            />
          </div>
          <button
            type="submit"
            disabled={resolving || !resolveInput.trim()}
            className="h-10 px-5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg disabled:opacity-50 whitespace-nowrap cursor-pointer"
          >
            {resolving ? '解析中…' : '解析语义'}
          </button>
        </form>

        {resolveError && (
          <p className="text-xs text-red-700">{resolveError}</p>
        )}

        {resolveResult && (
          <div className="pt-3 border-t border-slate-200 space-y-3">
            <p className="text-xs text-slate-500">
              版本 <span className="font-mono text-slate-800">{resolveResult.version}</span>
              <span className="mx-1.5">·</span>
              按当前角色隐藏 <span className="font-mono tabular-nums text-slate-800">{resolveResult.hidden_items_for_caller}</span> 项
            </p>
            <div className="divide-y divide-slate-100">
              {resolveResult.resolved.map((entry) => (
                <div key={entry.mention} className="py-2.5 flex flex-col gap-1 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-slate-900">
                      {entry.mention}
                    </span>
                    <span className="text-slate-400">→</span>
                    {entry.terms.length === 0 ? (
                      <span className="text-slate-500">
                        无匹配结果或当前角色无权查看该概念
                      </span>
                    ) : (
                      <span className="text-slate-700">
                        {entry.terms.map((t) => `${t.name || t.id} (${t.id})`).join('、')}
                      </span>
                    )}
                  </div>
                  {entry.mappings.length > 0 && (
                    <p className="font-mono text-[11px] text-slate-500">
                      映射：
                      {entry.mappings
                        .map(
                          (m) =>
                            `${m.table}.${m.column}${m.masked_for_user ? ' [脱敏]' : ''}`
                        )
                        .join(' · ')}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Main Tabbed Explorer */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg overflow-x-auto max-w-full">
            {(
              [
                ['domains', `业务域 (${domainMeta?.domains.length ?? 0})`],
                ['terms', `业务术语 (${snapshot?.counts.terms ?? 0})`],
                ['mappings', `物理映射 (${snapshot?.counts.mappings ?? 0})`],
                [
                  'relations',
                  `关系与约束 (${
                    (snapshot?.counts.relations ?? 0) +
                    (snapshot?.counts.constraints ?? 0)
                  })`,
                ],
                ['evidence', `验证证据 (${snapshot?.counts.evidence ?? 0})`],
                ['reasoning', '推理与校验'],
                ['evolution', '轨迹自进化'],
                [
                  'proposals',
                  `版本演进${isAdmin && pendingCount > 0 ? ` (${pendingCount})` : ''}`,
                ],
              ] as [OntologyTab, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {activeTab !== 'domains' &&
            activeTab !== 'proposals' &&
            activeTab !== 'evolution' &&
            activeTab !== 'reasoning' && (
            <div className="relative w-full md:w-72">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="筛选术语、表名或字段…"
                className="w-full h-9 pl-8 pr-3 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/15"
              />
            </div>
          )}
        </div>

        {error && (
          <div className="bg-white border border-red-200 rounded-xl p-6 text-sm text-red-700">
            {error}
          </div>
        )}

        {loading && !snapshot && (
          <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100">
            {[1, 2, 3].map((i) => (
              <div key={i} className="p-5 animate-pulse space-y-2">
                <div className="h-4 w-40 bg-slate-100 rounded" />
                <div className="h-3 w-2/3 bg-slate-100 rounded" />
              </div>
            ))}
          </div>
        )}

        {/* Domains Tab (Single source of truth) */}
        {activeTab === 'domains' && (
          <DomainsManageView
            terms={snapshot?.terms || []}
            mappings={snapshot?.mappings || []}
            meta={domainMeta}
            metaLoading={domainMetaLoading}
            isAdmin={isAdmin}
            onCreateDomain={handleCreateDomain}
            onUpdateDomain={handleUpdateDomain}
            onDeleteDomain={handleDeleteDomain}
            onBindTableDomain={handleBindTableDomain}
            onBindEntityDomain={handleBindEntityDomain}
          />
        )}

        {/* Terms Tab (Visual) */}
        {!loading && snapshot && activeTab === 'terms' && (
          <TermsVisualView
            terms={filteredTerms}
            mappings={snapshot.mappings}
            relations={snapshot.relations}
            constraints={snapshot.constraints}
            isAdmin={isAdmin}
            domainMeta={domainMeta}
            onSyncEntityDomain={handleBindEntityDomain}
            onManageDomains={() => setActiveTab('domains')}
            onSaveChange={handleSaveVisualChange}
            onJumpToMapping={(termId) => {
              setFocusTermId(termId);
              setActiveTab('mappings');
            }}
            onJumpToRelation={(termId) => {
              setFocusTermId(termId);
              setActiveTab('relations');
            }}
          />
        )}

        {/* Mappings Tab (Visual Lineage) */}
        {!loading && snapshot && activeTab === 'mappings' && (
          <MappingsVisualView
            terms={snapshot.terms}
            mappings={filteredMappings}
            isAdmin={isAdmin}
            focusTermId={focusTermId}
            onClearFocus={() => setFocusTermId(null)}
            onSaveChange={handleSaveVisualChange}
          />
        )}

        {/* Relations & Constraints Tab (Interactive Graph) */}
        {!loading && snapshot && activeTab === 'relations' && (
          <RelationsGraphView
            terms={snapshot.terms}
            relations={filteredRelations}
            constraints={filteredConstraints}
            isAdmin={isAdmin}
            focusTermId={focusTermId}
            onSaveChange={handleSaveVisualChange}
          />
        )}

        {/* Evidence Tab */}
        {!loading && snapshot && activeTab === 'evidence' && (
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            {filteredEvidence.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">
                当前权限下没有可见的验证证据记录。
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {filteredEvidence.map((ev) => (
                  <div key={ev.id} className="p-5 space-y-2 text-xs">
                    <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1">
                      <span className="font-mono font-semibold text-slate-900">
                        {ev.id}
                      </span>
                      <span className="text-slate-500">
                        {ev.source || 'catalog'}
                        <span className="mx-1.5">·</span>
                        {ev.validation_method || 'check'}
                        <span className="mx-1.5">·</span>
                        <span className="font-mono tabular-nums">
                          {ev.timestamp ? ev.timestamp.slice(0, 10) : '—'}
                        </span>
                      </span>
                    </div>
                    <pre className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-[11px] text-slate-800 overflow-x-auto">
                      {ev.query || '—'}
                    </pre>
                    <p className="text-slate-600">
                      结果预览：
                      <span className="font-mono text-slate-900">
                        {ev.result === '[redacted_for_policy]'
                          ? '已按隐私策略脱敏隐藏'
                          : ev.result || '—'}
                      </span>
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Reasoning & Validation Tab */}
        {activeTab === 'reasoning' && (
          <ReasoningPanel
            isAdmin={isAdmin}
            version={selectedVersion || snapshot?.version}
            availableVersions={snapshot?.available_versions || []}
            terms={snapshot?.terms || []}
            mappings={snapshot?.mappings || []}
            relations={snapshot?.relations || []}
            constraints={snapshot?.constraints || []}
            onProposalsCreated={() => {
              void loadProposals();
            }}
            onGoToProposals={() => {
              void loadProposals();
              setActiveTab('proposals');
            }}
          />
        )}

        {/* Offline Trajectory Self-Evolution Tab */}
        {activeTab === 'evolution' && (
          <EvolutionPanel
            isAdmin={isAdmin}
            onProposalsCreated={() => {
              void loadProposals();
            }}
            onVersionPublished={(version) => {
              void loadWorkspace();
              setSelectedVersion(version);
              onOntologyUpdated?.();
            }}
            onGoToProposals={() => {
              void loadProposals();
              setActiveTab('proposals');
            }}
          />
        )}

        {/* Evolution Proposals Tab */}
        {activeTab === 'proposals' && (
          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <GitBranch className="w-4 h-4 text-slate-600" />
                <h3 className="text-xs font-semibold text-slate-900">
                  受控演进提案队列
                </h3>
              </div>
              {isAdmin && (
                <div className="flex flex-wrap items-center gap-4">
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={enforceEvalGate}
                      onChange={(e) => setEnforceEvalGate(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    发布前启用 Golden Eval 回归门禁
                  </label>
                  <button
                    type="button"
                    onClick={() => void loadProposals()}
                    className="text-xs text-slate-600 hover:text-slate-900 cursor-pointer"
                  >
                    刷新队列
                  </button>
                </div>
              )}
            </div>

            {!isAdmin ? (
              <div className="p-8 text-center space-y-2">
                <p className="text-sm font-medium text-slate-900">
                  当前角色为只读审核权限
                </p>
                <p className="text-xs text-slate-500">
                  您可以点击右上角“提交演进提案”发起变更建议，由管理员审批并发布为新版本。
                </p>
              </div>
            ) : proposalsError ? (
              <div className="p-6 text-xs text-red-700">{proposalsError}</div>
            ) : proposals.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <p className="text-sm font-medium text-slate-900">暂无演进提案</p>
                <p className="text-xs text-slate-500">
                  提交术语、映射、关系或约束变更后，在此处审核并一键发布新版本（如 v0 → v1）。
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {proposals.map((p) => (
                  <div key={p.id} className="p-5 space-y-3 text-xs">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="flex items-baseline gap-2 flex-wrap">
                        <span className="font-medium text-slate-900">
                          {FAMILY_LABELS[p.family]} ·{' '}
                          {p.operation === 'upsert' ? '新增/更新' : '删除'}
                        </span>
                        <span className="font-mono text-slate-700">
                          {String(p.record.id || '')}
                        </span>
                        <span className="text-slate-500">
                          ({STATUS_LABELS[p.status]}
                          {p.published_version ? ` → ${p.published_version}` : ''})
                        </span>
                      </div>
                      {p.status === 'pending' && (
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => void handleReject(p.id)}
                            className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
                          >
                            驳回
                          </button>
                          <button
                            type="button"
                            onClick={() => void handlePublish(p.id)}
                            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
                          >
                            <Check className="w-3.5 h-3.5" />
                            发布为新版本
                          </button>
                        </div>
                      )}
                    </div>
                    <p className="text-slate-500">
                      基线版本 <span className="font-mono">{p.base_version}</span>
                      <span className="mx-1.5">·</span>
                      提交人 <span className="font-mono">{p.proposed_by}</span>
                      <span className="mx-1.5">·</span>
                      {p.reason || '无说明'}
                    </p>
                    <pre className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-[11px] text-slate-800 overflow-x-auto">
                      {JSON.stringify(p.record, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
      </div>

      {assistantOpen && (
        <div className="w-full xl:w-[390px] shrink-0">
          <OntologyAssistantSidebar
            isAdmin={isAdmin}
            version={selectedVersion || snapshot?.version}
            onClose={() => setAssistantOpen(false)}
            onProposalsCreated={() => {
              void loadProposals();
            }}
            onVersionPublished={(newVer) => {
              setActiveVersion(newVer);
              setSelectedVersion(newVer);
              void loadWorkspace(newVer);
              if (isAdmin) void loadProposals();
              onOntologyUpdated?.();
            }}
            onGoToProposals={() => {
              void loadProposals();
              setActiveTab('proposals');
            }}
            onNavigateLlm={onNavigateLlm}
          />
        </div>
      )}
      {pendingDelete && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-xl shadow-xl max-w-lg w-full p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="space-y-0.5">
                <h3 className="text-sm font-semibold text-slate-900">
                  删除影响面确认
                </h3>
                <p className="text-xs text-slate-500 font-mono">
                  {FAMILY_LABELS[pendingDelete.input.family]} · {String(pendingDelete.input.record.id || '')}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPendingDelete(null)}
                className="p-1 text-slate-400 hover:text-slate-700 rounded cursor-pointer"
                aria-label="关闭确认框"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {pendingDelete.loading ? (
              <p className="text-xs text-slate-600">正在分析直接与间接下游依赖…</p>
            ) : pendingDelete.error ? (
              <p className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                {pendingDelete.error}
              </p>
            ) : pendingDelete.impact ? (
              <div className="space-y-3 text-xs">
                <div className="flex items-center gap-2 flex-wrap">
                  <span
                    className={`px-2 py-0.5 text-[11px] font-medium rounded border ${
                      pendingDelete.impact.severity === 'high'
                        ? 'bg-red-50 text-red-700 border-red-200'
                        : pendingDelete.impact.severity === 'medium'
                          ? 'bg-amber-50 text-amber-700 border-amber-200'
                          : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    }`}
                  >
                    风险等级：{pendingDelete.impact.severity === 'high' ? '高' : pendingDelete.impact.severity === 'medium' ? '中' : '低'}
                  </span>
                  <span className="text-slate-700">{pendingDelete.impact.summary}</span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-slate-600">
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    映射：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedMappings.length}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    关系：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedRelations.length}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    约束：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedConstraints.length}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    指标：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedMetrics.length}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    衍生指标：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedDerivedMetrics?.length ?? 0}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    默认路径：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedDefaultPaths?.length ?? 0}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    评估用例：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedEvalCases?.length ?? 0}</strong>
                  </div>
                  <div className="bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5">
                    涉及用户：<strong className="text-slate-900 tabular-nums">{pendingDelete.impact.affectedUsersCount}</strong>
                  </div>
                </div>
              </div>
            ) : null}

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="button"
                onClick={() => setPendingDelete(null)}
                className="px-3.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                disabled={pendingDelete.loading}
                onClick={() => {
                  const targetInput = pendingDelete.input;
                  setPendingDelete(null);
                  void executeVisualChange(targetInput);
                }}
                className="px-3.5 py-1.5 text-xs font-medium text-white bg-red-600 hover:bg-red-700 disabled:opacity-50 rounded-lg cursor-pointer"
              >
                {pendingDelete.input.publishImmediately && isAdmin ? '确认删除并发布' : '确认提交删除提案'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
