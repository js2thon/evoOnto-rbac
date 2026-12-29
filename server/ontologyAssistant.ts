import {
  buildOntologyFromSchema,
  type RawSchemaColumn,
  type RawSchemaTable,
} from './constructionEngine.ts';
import { validateEvolutionCandidate, type RuleEvolutionCandidate } from './evolutionRules.ts';
import { assistOntologyDesign, isLlmConfigured } from './llmService.ts';
import type { OntologyRecordsMap } from './reasoningEngine.ts';
import { checkConsistency } from './reasoningEngine.ts';

export interface OntologyAssistantMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface OntologyAssistantResponse {
  mode: 'llm' | 'ddl_rule_fallback' | 'llm_not_configured';
  llmConfigured: boolean;
  ontologyVersion: string;
  reply: string;
  summary: string;
  changes: RuleEvolutionCandidate[];
  consistencySummary: {
    errors: number;
    warnings: number;
    info: number;
  };
  warnings: string[];
}

function splitTopLevelCommas(body: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  let quote: string | null = null;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (quote) {
      current += ch;
      if (ch === quote && body[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function stripIdent(raw: string): string {
  return raw.trim().replace(/^[`"[]+|[`"\]]+$/g, '');
}

export function parseCreateTableDdl(text: string): {
  tables: RawSchemaTable[];
  foreign_keys: {
    schema?: string;
    source_table: string;
    source_column: string;
    target_table: string;
    target_column: string;
  }[];
} {
  const tables: RawSchemaTable[] = [];
  const foreignKeys: {
    schema?: string;
    source_table: string;
    source_column: string;
    target_table: string;
    target_column: string;
  }[] = [];

  const createRe =
    /create\s+table\s+(?:if\s+not\s+exists\s+)?([`"\[\]A-Za-z0-9_$.]+)\s*\(([\s\S]*?)\)\s*(?:comment\s*=\s*'([^']*)')?\s*(?:;|(?=\bcreate\s+table\b)|$)/gi;

  let match: RegExpExecArray | null;
  while ((match = createRe.exec(text)) !== null && tables.length < 25) {
    const rawName = match[1].trim();
    const parts = rawName.split('.').map(stripIdent).filter(Boolean);
    const schema = parts.length >= 2 ? parts[parts.length - 2] : 'public';
    const tableName = parts[parts.length - 1];
    if (!tableName) continue;

    const body = match[2];
    const tableComment = (match[3] || '').trim();
    const entries = splitTopLevelCommas(body);
    const columns: RawSchemaColumn[] = [];
    const pkCols = new Set<string>();

    for (const rawEntry of entries) {
      const entry = rawEntry.replace(/--[^\n]*/g, '').trim();
      if (!entry) continue;

      const pkMatch = entry.match(/^(?:constraint\s+\S+\s+)?primary\s+key\s*\(([^)]+)\)/i);
      if (pkMatch) {
        for (const c of pkMatch[1].split(',')) {
          const cleaned = stripIdent(c);
          if (cleaned) pkCols.add(cleaned.toLowerCase());
        }
        continue;
      }

      const fkMatch = entry.match(
        /^(?:constraint\s+\S+\s+)?foreign\s+key\s*\(([^)]+)\)\s+references\s+([`"\[\]A-Za-z0-9_$.]+)\s*\(([^)]+)\)/i
      );
      if (fkMatch) {
        const srcCol = stripIdent(fkMatch[1].split(',')[0] || '');
        const tgtParts = fkMatch[2].split('.').map(stripIdent).filter(Boolean);
        const tgtTbl = tgtParts[tgtParts.length - 1] || '';
        const tgtCol = stripIdent(fkMatch[3].split(',')[0] || '');
        if (srcCol && tgtTbl && tgtCol) {
          foreignKeys.push({
            schema,
            source_table: tableName,
            source_column: srcCol,
            target_table: tgtTbl,
            target_column: tgtCol,
          });
        }
        continue;
      }

      if (/^(?:constraint|unique|key|index|check)\b/i.test(entry)) {
        continue;
      }

      const colMatch = entry.match(/^([`"\[\]A-Za-z_][`"\[\]A-Za-z0-9_$]*)\s+([A-Za-z0-9_(),\s]+?)(?:\s+(?:not\s+null|null|default|primary|unique|references|comment|auto_increment)\b|$)/i);
      if (!colMatch) continue;
      const colName = stripIdent(colMatch[1]);
      const dataType = colMatch[2].trim().split(/\s+/)[0] || 'text';
      const commentMatch = entry.match(/\bcomment\s+'([^']*)'/i);
      const isPk = /\bprimary\s+key\b/i.test(entry);
      const isNotNull = /\bnot\s+null\b/i.test(entry);

      columns.push({
        name: colName,
        type: dataType,
        comment: commentMatch ? commentMatch[1].trim() : undefined,
        is_pk: isPk,
        not_null: isNotNull,
      });
    }

    for (const col of columns) {
      if (pkCols.has(col.name.toLowerCase())) {
        col.is_pk = true;
      }
    }

    if (columns.length > 0) {
      tables.push({
        schema,
        name: tableName,
        comment: tableComment || undefined,
        columns,
      });
    }
  }

  return { tables, foreign_keys: foreignKeys };
}

function validateAssistantChanges(
  rawChanges: {
    family: 'terms' | 'mappings' | 'relations' | 'constraints';
    operation: 'upsert' | 'delete';
    record: Record<string, unknown>;
    confidence: number;
    reason: string;
  }[],
  baseRecords: OntologyRecordsMap
): RuleEvolutionCandidate[] {
  // Validate cumulatively so references between newly proposed terms/mappings/relations pass when ordered
  const runningRecords: OntologyRecordsMap = {
    terms: [...(baseRecords.terms || [])],
    mappings: [...(baseRecords.mappings || [])],
    relations: [...(baseRecords.relations || [])],
    constraints: [...(baseRecords.constraints || [])],
  };

  return rawChanges.map((change) => {
    const gate = validateEvolutionCandidate(
      {
        family: change.family,
        operation: change.operation,
        record: change.record,
        confidence: change.confidence,
      },
      runningRecords
    );
    if (gate.passed) {
      const rid = String(change.record.id || '');
      const list = runningRecords[change.family].filter(
        (item) => String(item.id || '') !== rid
      );
      if (change.operation === 'upsert') {
        list.push(change.record);
      }
      runningRecords[change.family] = list;
    }
    return {
      ...change,
      gate,
    };
  });
}

export async function runOntologyAssistant(params: {
  mode: 'auto' | 'build' | 'optimize';
  ontologyVersion: string;
  records: OntologyRecordsMap;
  messages: OntologyAssistantMessage[];
  documentName?: string;
  documentText?: string;
}): Promise<OntologyAssistantResponse> {
  const consistency = checkConsistency(params.records);
  const warnings: string[] = [];
  const docText = String(params.documentText || '').trim().slice(0, 120_000);
  const lastUserText =
    [...params.messages].reverse().find((m) => m.role === 'user')?.content || '';
  const combinedSourceText = [docText, lastUserText].filter(Boolean).join('\n\n');

  if (!isLlmConfigured()) {
    const ddl = parseCreateTableDdl(combinedSourceText);
    if (ddl.tables.length > 0) {
      const constructed = buildOntologyFromSchema(ddl, {
        existingTerms: params.records.terms,
        sourceName: params.documentName || 'ddl_upload',
        minConfidence: 0.5,
        documentText: combinedSourceText,
      });
      const rawChanges: {
        family: 'terms' | 'mappings' | 'relations' | 'constraints';
        operation: 'upsert';
        record: Record<string, unknown>;
        confidence: number;
        reason: string;
      }[] = [];
      for (const fam of ['terms', 'mappings', 'relations', 'constraints'] as const) {
        for (const rec of constructed[fam]) {
          if (rawChanges.length >= 24) break;
          if (!String(rec.id || '').trim()) continue;
          rawChanges.push({
            family: fam,
            operation: 'upsert',
            record: rec,
            confidence: Number(rec.confidence ?? 0.78),
            reason: `从 SQL DDL 规则解析生成（来源：${params.documentName || '对话文本'}）`,
          });
        }
      }
      const validated = validateAssistantChanges(rawChanges, params.records);
      return {
        mode: 'ddl_rule_fallback',
        llmConfigured: false,
        ontologyVersion: params.ontologyVersion,
        reply: `当前未配置大模型接口，已自动使用确定性 DDL 解析器从文本中识别出 ${ddl.tables.length} 张表、${ddl.foreign_keys.length} 条外键，并生成 ${validated.length} 条本体候选变更（已通过一致性门禁校验）。如需解析自然语言需求或执行深度语义优化，请在「大模型配置」中启用 LLM。`,
        summary: `DDL 规则解析完成：识别 ${ddl.tables.length} 张表，生成 ${validated.length} 条候选变更`,
        changes: validated,
        consistencySummary: {
          errors: consistency.summary.errors,
          warnings: consistency.summary.warnings,
          info: consistency.summary.info,
        },
        warnings: ['当前未启用大模型接口，仅支持 CREATE TABLE DDL 的确定性规则解析。'],
      };
    }

    const issuePreview =
      consistency.issues.length > 0
        ? `\n\n顺便为您执行了当前本体的一致性体检：共发现 ${consistency.summary.errors} 个错误、${consistency.summary.warnings} 个告警。`
        : '\n\n当前本体一致性体检已通过（无阻塞错误）。';
    return {
      mode: 'llm_not_configured',
      llmConfigured: false,
      ontologyVersion: params.ontologyVersion,
      reply: `当前尚未配置并启用大模型接口，无法基于自然语言或自由需求文档生成本体建议。\n\n您可以：\n1. 点击下方按钮前往「大模型配置」填入 OpenAI 兼容接口与 API Key；\n2. 或者直接粘贴/上传包含 CREATE TABLE 语句的 SQL DDL 文件，助手会使用内置规则引擎离线抽取术语、映射、关系与隐私约束。${issuePreview}`,
      summary: '尚未启用大模型接口（支持粘贴 SQL DDL 离线解析）',
      changes: [],
      consistencySummary: {
        errors: consistency.summary.errors,
        warnings: consistency.summary.warnings,
        info: consistency.summary.info,
      },
      warnings: ['尚未配置并启用大模型接口。'],
    };
  }

  const aiRes = await assistOntologyDesign({
    mode: params.mode,
    ontology: {
      version: params.ontologyVersion,
      terms: params.records.terms,
      mappings: params.records.mappings,
      relations: params.records.relations,
      constraints: params.records.constraints,
    },
    consistencyIssues: consistency.issues,
    messages: params.messages,
    documentName: params.documentName,
    documentText: docText || undefined,
  });

  const validated = validateAssistantChanges(aiRes.changes, params.records);
  const blockedCount = validated.filter((c) => !c.gate.passed).length;
  if (blockedCount > 0) {
    warnings.push(`有 ${blockedCount} 条建议未通过一致性门禁检查，请谨慎审核或调整后再提交。`);
  }

  return {
    mode: 'llm',
    llmConfigured: true,
    ontologyVersion: params.ontologyVersion,
    reply: aiRes.reply,
    summary: aiRes.summary,
    changes: validated,
    consistencySummary: {
      errors: consistency.summary.errors,
      warnings: consistency.summary.warnings,
      info: consistency.summary.info,
    },
    warnings,
  };
}
