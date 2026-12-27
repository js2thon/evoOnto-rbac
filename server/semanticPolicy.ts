import type {
  BusinessDomainDef,
  DomainConfig,
  SemanticAccess,
  SemanticPolicies,
  UserProfile,
} from '../src/types/governance.ts';
import { lookupTablePolicy } from './policyMatch.ts';

const VALID_SEMANTIC_ACCESS = new Set<SemanticAccess>(['inherit', 'allow', 'deny']);

export function normalizeDomainId(raw: unknown): string {
  const clean = String(raw || '').trim();
  if (!clean || clean.length > 64) return '';
  if (!/^[\p{L}\p{N}_-]+$/u.test(clean)) return '';
  return clean;
}

export function normalizeDomainConfig(raw: unknown): DomainConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { domains: [], tableBindings: {}, entityBindings: {} };
  }
  const obj = raw as Record<string, unknown>;
  const seen = new Set<string>();
  const domains: BusinessDomainDef[] = [];
  if (Array.isArray(obj.domains)) {
    for (const item of obj.domains) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const id = normalizeDomainId(rec.id);
      if (!id) continue;
      const low = id.toLowerCase();
      if (seen.has(low)) continue;
      seen.add(low);
      const label = String(rec.label || id).trim().slice(0, 80) || id;
      const description = String(rec.description || '').trim().slice(0, 240);
      domains.push(description ? { id, label, description } : { id, label });
    }
  }
  const tableBindings: Record<string, string> = {};
  if (obj.tableBindings && typeof obj.tableBindings === 'object' && !Array.isArray(obj.tableBindings)) {
    for (const [k, v] of Object.entries(obj.tableBindings as Record<string, unknown>)) {
      const key = String(k || '').trim().toLowerCase();
      const val = normalizeDomainId(v);
      if (key && key.length <= 200 && val) tableBindings[key] = val;
    }
  }
  const entityBindings: Record<string, string> = {};
  if (obj.entityBindings && typeof obj.entityBindings === 'object' && !Array.isArray(obj.entityBindings)) {
    for (const [k, v] of Object.entries(obj.entityBindings as Record<string, unknown>)) {
      const key = String(k || '').trim();
      const val = normalizeDomainId(v);
      if (key && key.length <= 160 && val) entityBindings[key] = val;
    }
  }
  return { domains, tableBindings, entityBindings };
}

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

function toTableIdKey(fullTableName: string): string {
  const clean = String(fullTableName || '').trim().toLowerCase();
  if (!clean) return '';
  return clean.replace(/[^a-z0-9_]+/g, '_');
}

export function resolveTableDomain(
  fullTableName: string,
  domainConfig?: DomainConfig | null,
  tableId?: string
): { domain: string; explicit: boolean } {
  const bindings = domainConfig?.tableBindings;
  if (bindings) {
    const lowFull = String(fullTableName || '').trim().toLowerCase();
    const lowId = String(tableId || '').trim().toLowerCase();
    const shortName = lowFull.includes('.') ? lowFull.split('.').pop() || '' : lowFull;
    const candidates = [lowFull, lowId, toTableIdKey(lowFull), shortName].filter(Boolean);
    for (const c of candidates) {
      if (c in bindings && bindings[c]) {
        return { domain: bindings[c], explicit: true };
      }
    }
    for (const [k, v] of Object.entries(bindings)) {
      const kl = k.trim().toLowerCase();
      if (v && candidates.includes(kl)) {
        return { domain: v, explicit: true };
      }
    }
  }
  return { domain: extractDomainFromTableName(fullTableName), explicit: false };
}

export function resolveEntityDomain(
  termId: string,
  fallbackDomain: string,
  domainConfig?: DomainConfig | null
): { domain: string; explicit: boolean } {
  const bindings = domainConfig?.entityBindings;
  if (bindings && termId) {
    if (termId in bindings && bindings[termId]) {
      return { domain: bindings[termId], explicit: true };
    }
    const low = termId.trim().toLowerCase();
    for (const [k, v] of Object.entries(bindings)) {
      if (k.trim().toLowerCase() === low && v) {
        return { domain: v, explicit: true };
      }
    }
  }
  return { domain: fallbackDomain, explicit: false };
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
  domain?: string,
  domainConfig?: DomainConfig | null
): { allowed: boolean; layer: 'admin' | 'domain' | 'table'; reason: string } {
  if (user.role === 'admin') {
    return { allowed: true, layer: 'admin', reason: '管理员角色豁免' };
  }
  const resolved = resolveTableDomain(fullTableName, domainConfig, tableId);
  const candidates = resolved.explicit
    ? [resolved.domain]
    : [domain || resolved.domain, resolved.domain];
  const effectiveDomain = resolved.explicit ? resolved.domain : domain || resolved.domain;
  if (isDomainDenied(user, ...candidates)) {
    return {
      allowed: false,
      layer: 'domain',
      reason: `被 L1 业务域策略禁止（${effectiveDomain}）`,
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
