import crypto from 'crypto';
import type {
  PolicyChangeRecord,
  PolicyVersionSnapshot,
  SemanticPolicies,
  TablePolicy,
} from '../src/types/governance.ts';
import type { PersistedState, ServerUserRecord } from './store.ts';

const SECRET_REDACT_RE =
  /(bearer\s+[A-Za-z0-9._\-]+|auto_ontology_[A-Za-z0-9._\-]+|ao_sess_[A-Za-z0-9._\-]+|sk-[A-Za-z0-9._\-]{8,}|password\s*[:=]\s*['"]?[^\s'"]+)/gi;
const PHONE_REDACT_RE = /\b(1[3-9]\d)\d{4}(\d{4})\b/g;
const IDCARD_REDACT_RE = /\b(\d{4})\d{10}(\d{3}[\dXx])\b/g;

export function redactSensitiveText(text: string, maxLen = 500): string {
  const clean = String(text || '').trim();
  if (!clean) return '';
  return clean
    .replace(SECRET_REDACT_RE, '[REDACTED_SECRET]')
    .replace(PHONE_REDACT_RE, '$1****$2')
    .replace(IDCARD_REDACT_RE, '$1**********$2')
    .slice(0, maxLen);
}

export function nextPolicyVersion(current: string | undefined): string {
  const m = String(current || 'p0').match(/^p(\d+)$/i);
  const num = m ? Number(m[1]) + 1 : 1;
  return `p${num}`;
}

export function capturePolicySnapshot(
  state: PersistedState,
  actorName: string,
  reason: string,
  label?: string
): PolicyVersionSnapshot {
  const userPolicies: Record<
    string,
    { policies: Record<string, TablePolicy>; semanticPolicies?: SemanticPolicies }
  > = {};
  for (const u of state.users) {
    userPolicies[u.id] = {
      policies: JSON.parse(JSON.stringify(u.policies || {})),
      semanticPolicies: u.semanticPolicies
        ? JSON.parse(JSON.stringify(u.semanticPolicies))
        : undefined,
    };
  }
  const versionId = state.policyVersion || 'p0';
  return {
    versionId,
    label: label || `快照 ${versionId}`,
    createdAt: new Date().toISOString(),
    createdBy: actorName,
    reason,
    userPolicies,
    options: {
      enforceRlsPredicates: state.simulatorOptions.enforceRlsPredicates ?? true,
      defaultUnconfiguredColumnPolicy:
        state.simulatorOptions.defaultUnconfiguredColumnPolicy ?? 'deny',
      blockSelectStar: state.simulatorOptions.blockSelectStar,
    },
  };
}

export function recordPolicyChange(
  state: PersistedState,
  actor: Pick<ServerUserRecord, 'id' | 'name'>,
  change: {
    targetType: PolicyChangeRecord['targetType'];
    targetId: string;
    summary: string;
    before?: unknown;
    after?: unknown;
    bumpVersion?: boolean;
  }
): string {
  const shouldBump = change.bumpVersion !== false;
  if (shouldBump) {
    // Save pre-change snapshot for rollback (cap history at 30)
    const snap = capturePolicySnapshot(state, actor.name, `变更前自动备份：${change.summary}`);
    const prevHistory = Array.isArray(state.policyHistory) ? state.policyHistory : [];
    const deduped = prevHistory.filter((s) => s.versionId !== snap.versionId);
    state.policyHistory = [snap, ...deduped].slice(0, 30);
    state.policyVersion = nextPolicyVersion(state.policyVersion);
  }
  const entry: PolicyChangeRecord = {
    id: `chg_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
    policyVersion: state.policyVersion || 'p0',
    timestamp: new Date().toISOString(),
    actorId: actor.id,
    actorName: actor.name,
    targetType: change.targetType,
    targetId: change.targetId,
    summary: redactSensitiveText(change.summary, 240),
    before: change.before,
    after: change.after,
  };
  const prevLogs = Array.isArray(state.policyChangeLogs) ? state.policyChangeLogs : [];
  state.policyChangeLogs = [entry, ...prevLogs].slice(0, 200);
  return state.policyVersion || 'p0';
}
