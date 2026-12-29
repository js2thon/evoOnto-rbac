import crypto from 'node:crypto';

export interface QueryBudget {
  maxRows: number;
  maxJoins: number;
  maxExecutionMs: number;
  ttlMs: number;
}

export const DEFAULT_QUERY_BUDGET: QueryBudget = {
  maxRows: 100,
  maxJoins: 4,
  maxExecutionMs: 8000,
  ttlMs: 30_000,
};

export function clampQueryBudget(input?: Partial<QueryBudget>): QueryBudget {
  return {
    maxRows: Math.max(1, Math.min(Math.floor(Number(input?.maxRows ?? DEFAULT_QUERY_BUDGET.maxRows)), 200)),
    maxJoins: Math.max(0, Math.min(Math.floor(Number(input?.maxJoins ?? DEFAULT_QUERY_BUDGET.maxJoins)), 6)),
    maxExecutionMs: Math.max(500, Math.min(Math.floor(Number(input?.maxExecutionMs ?? DEFAULT_QUERY_BUDGET.maxExecutionMs)), 8000)),
    ttlMs: Math.max(1_000, Math.min(Math.floor(Number(input?.ttlMs ?? DEFAULT_QUERY_BUDGET.ttlMs)), 300_000)),
  };
}

export interface AboxCacheKeyParts {
  userId: string;
  role: string;
  policyVersion: string;
  ontologyVersion: string;
  requestPayload: unknown;
}

interface CacheEntry<T> {
  key: string;
  policyVersion: string;
  ontologyVersion: string;
  expiresAt: number;
  value: T;
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => stableJson(v)).join(',')}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(rec[k])}`).join(',')}}`;
}

export function buildPolicyBoundCacheKey(parts: AboxCacheKeyParts): { key: string; scope: string } {
  const reqHash = crypto
    .createHash('sha256')
    .update(stableJson(parts.requestPayload), 'utf8')
    .digest('hex')
    .slice(0, 16);
  const scope = `u=${parts.userId}|r=${parts.role}|p=${parts.policyVersion}|o=${parts.ontologyVersion}`;
  return { key: `${scope}|q=${reqHash}`, scope };
}

/**
 * Bounded LRU + TTL cache strictly keyed by (userId, role, policyVersion, ontologyVersion, requestHash).
 * Any RBAC policy version bump or ontology publish immediately prevents stale/cross-user hits.
 */
export class PolicyBoundAboxCache<T = unknown> {
  private readonly maxEntries: number;
  private readonly defaultTtlMs: number;
  private readonly map = new Map<string, CacheEntry<T>>();
  private hits = 0;
  private misses = 0;

  constructor(maxEntries = 256, defaultTtlMs = DEFAULT_QUERY_BUDGET.ttlMs) {
    this.maxEntries = Math.max(16, Math.min(maxEntries, 2048));
    this.defaultTtlMs = Math.max(1_000, Math.min(defaultTtlMs, 300_000));
  }

  get(key: string, now = Date.now()): T | undefined {
    const entry = this.map.get(key);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    if (entry.expiresAt <= now) {
      this.map.delete(key);
      this.misses += 1;
      return undefined;
    }
    // Refresh LRU position
    this.map.delete(key);
    this.map.set(key, entry);
    this.hits += 1;
    return entry.value;
  }

  set(
    key: string,
    value: T,
    meta: { policyVersion: string; ontologyVersion: string; ttlMs?: number },
    now = Date.now()
  ): void {
    const ttl = Math.max(1_000, Math.min(meta.ttlMs ?? this.defaultTtlMs, 300_000));
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, {
      key,
      policyVersion: meta.policyVersion,
      ontologyVersion: meta.ontologyVersion,
      expiresAt: now + ttl,
      value,
    });
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }

  invalidatePolicyVersion(policyVersion?: string): number {
    if (!policyVersion) {
      const n = this.map.size;
      this.map.clear();
      return n;
    }
    let removed = 0;
    for (const [k, v] of this.map.entries()) {
      if (v.policyVersion === policyVersion) {
        this.map.delete(k);
        removed += 1;
      }
    }
    return removed;
  }

  invalidateOntologyVersion(ontologyVersion?: string): number {
    if (!ontologyVersion) {
      const n = this.map.size;
      this.map.clear();
      return n;
    }
    let removed = 0;
    for (const [k, v] of this.map.entries()) {
      if (v.ontologyVersion === ontologyVersion) {
        this.map.delete(k);
        removed += 1;
      }
    }
    return removed;
  }

  clear(): void {
    this.map.clear();
  }

  stats() {
    return {
      entries: this.map.size,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      defaultTtlMs: this.defaultTtlMs,
    };
  }
}

export const sharedAboxCache = new PolicyBoundAboxCache();
