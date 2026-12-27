import type {
  SemanticAccess,
  SemanticPolicies,
  UserProfile,
} from '../src/types/governance.ts';
import { lookupTablePolicy } from './policyMatch.ts';

const VALID_SEMANTIC_ACCESS = new Set<SemanticAccess>(['inherit', 'allow', 'deny']);

function normalizePolicyMap(raw: unknown): Record<string, SemanticAccess> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out: Record<string, SemanticAccess> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    const key = String(k || '').trim();
    const val = String(v || '').trim().toLowerCase() as SemanticAccess;
    if (!key || key.length > 160) continue;
    if (!VALID_SEMANTIC_ACCESS.has(val) || val === 'inherit') continue;
    out[key] = val;
  }
  return out;
}

export function normalizeSemanticPolicies(raw: unknown): SemanticPolicies {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { domains: {}, entities: {}, relations: {} };
  }
  const obj = raw as Record<string, unknown>;
  return {
    domains: normalizePolicyMap(obj.domains),
    entities: normalizePolicyMap(obj.entities),
    relations: normalizePolicyMap(obj.relations),
  };
}

export function extractDomainFromTableName(fullTableName: string): string {
  const clean = String(fullTableName || '').trim().toLowerCase();
  if (!clean) return '';
  if (clean.includes('.')) {
    const parts = clean.split('.');
    return parts[parts.length - 2] || '';
  }
  return '';
}

function lookupPolicyCI(
  map: Record<string, SemanticAccess> | undefined,
  key: string
): SemanticAccess | undefined {
  if (!map || !key) return undefined;
  if (key in map) return map[key];
  const low = key.trim().toLowerCase();
  for (const [k, v] of Object.entries(map)) {
    if (k.trim().toLowerCase() === low) return v;
  }
  return undefined;
}

export function getDomainAccess(
  user: Pick<UserProfile, 'role' | 'semanticPolicies'>,
  ...domainCandidates: (string | undefined | null)[]
): SemanticAccess {
  if (user.role === 'admin') return 'allow';
  const map = user.semanticPolicies?.domains;
  if (!map) return 'inherit';
  let sawAllow = false;
  for (const cand of domainCandidates) {
    const clean = String(cand || '').trim();
    if (!clean) continue;
    const access = lookupPolicyCI(map, clean);
    if (access === 'deny') return 'deny';
    if (access === 'allow') sawAllow = true;
  }
  return sawAllow ? 'allow' : 'inherit';
}

export function isDomainDenied(
  user: Pick<UserProfile, 'role' | 'semanticPolicies'>,
  ...domainCandidates: (string | undefined | null)[]
): boolean {
  return getDomainAccess(user, ...domainCandidates) === 'deny';
}

export function getEntityAccess(
  user: Pick<UserProfile, 'role' | 'semanticPolicies'>,
  termId: string
): SemanticAccess {
  if (user.role === 'admin') return 'allow';
  return lookupPolicyCI(user.semanticPolicies?.entities, termId) || 'inherit';
}

export function isEntityDenied(
  user: Pick<UserProfile, 'role' | 'semanticPolicies'>,
  termId: string
): boolean {
  return getEntityAccess(user, termId) === 'deny';
}

export function getRelationAccess(
  user: Pick<UserProfile, 'role' | 'semanticPolicies'>,
  relationId: string
): SemanticAccess {
  if (user.role === 'admin') return 'allow';
  return lookupPolicyCI(user.semanticPolicies?.relations, relationId) || 'inherit';
}

export function isRelationDenied(
  user: Pick<UserProfile, 'role' | 'semanticPolicies'>,
  relationId: string
): boolean {
  return getRelationAccess(user, relationId) === 'deny';
}

export function isTableAllowedWithDomain(
  user: Pick<UserProfile, 'role' | 'policies' | 'semanticPolicies'>,
  fullTableName: string,
  tableId?: string,
  domain?: string
): { allowed: boolean; layer: 'admin' | 'domain' | 'table'; reason: string } {
  if (user.role === 'admin') {
    return { allowed: true, layer: 'admin', reason: '管理员角色豁免' };
  }
  const schemaDomain = extractDomainFromTableName(fullTableName);
  const effectiveDomain = domain || schemaDomain;
  if (isDomainDenied(user, effectiveDomain, schemaDomain)) {
    return {
      allowed: false,
      layer: 'domain',
      reason: `被 L1 业务域策略禁止（${effectiveDomain || schemaDomain}）`,
    };
  }
  const pol = lookupTablePolicy(user.policies, fullTableName, tableId);
  if (!pol || !pol.visible) {
    return {
      allowed: false,
      layer: 'table',
      reason: 'L5 物理表策略未授权可见（默认拒绝）',
    };
  }
  return {
    allowed: true,
    layer: 'table',
    reason: '业务域未禁止且 L5 物理表已授权可见',
  };
}
