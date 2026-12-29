import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  AuditLogEntry,
  AutoOntologyRole,
  DataphinAccountType,
  DomainConfig,
  PolicyChangeRecord,
  PolicyVersionSnapshot,
  SimulatorOptions,
  UserProfile,
} from '../src/types/governance.ts';
import {
  DEFAULT_SIMULATOR_OPTIONS,
  INITIAL_USERS,
} from '../src/data/seed.ts';

export type ApiTokenScope =
  | 'semantics:read'
  | 'sql:execute'
  | 'metrics:read'
  | 'ontology:propose';

export const ALL_API_TOKEN_SCOPES: ApiTokenScope[] = [
  'semantics:read',
  'sql:execute',
  'metrics:read',
  'ontology:propose',
];

export const DEFAULT_API_TOKEN_SCOPES: ApiTokenScope[] = [
  'semantics:read',
  'sql:execute',
  'metrics:read',
];

export interface ServerUserRecord extends UserProfile {
  source: 'local' | 'sso';
  banned: boolean;
  passwordSalt?: string;
  passwordHash?: string;
  ssoSubject?: string;
  createdAt: string;
}

export interface ApiTokenRecord {
  id: string;
  name: string;
  prefix: string;
  tokenHash: string;
  ownerId: string;
  scopes?: ApiTokenScope[];
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt?: string | null;
  rotatedFromId?: string | null;
}

export interface SessionRecord {
  tokenHash: string;
  userId: string;
  authMethod: 'session_cookie' | 'sso_id_token';
  expiresAt: number;
  createdAt: string;
}

export interface SsoGroupRoleMapping {
  group: string;
  role: AutoOntologyRole;
}

export interface SsoProviderConfig {
  id: string;
  name: string;
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  redirectUri: string;
  scopes: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  accountType: DataphinAccountType;
  delegationClaim: string;
  emailClaim: string;
  nameClaim: string;
  groupsClaim: string;
  defaultRole: AutoOntologyRole;
  groupRoleMappings: SsoGroupRoleMapping[];
  updatedAt: string;
}

export interface LlmProviderConfig {
  enabled: boolean;
  baseUrl: string;
  model: string;
  apiKey: string;
  timeoutSec: number;
  temperature: number;
  updatedAt: string;
}

export interface PersistedState {
  adminClaimed: boolean;
  policyVersion: string;
  policyHistory: PolicyVersionSnapshot[];
  policyChangeLogs: PolicyChangeRecord[];
  users: ServerUserRecord[];
  apiTokens: ApiTokenRecord[];
  sessions: SessionRecord[];
  ssoConfig: SsoProviderConfig;
  llmConfig: LlmProviderConfig;
  simulatorOptions: SimulatorOptions;
  domainConfig: DomainConfig;
  auditLogs: AuditLogEntry[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.resolve(DATA_DIR, 'governance-state.json');

function ensureSafeDataPath(target: string): string {
  const resolved = path.resolve(target);
  if (!resolved.startsWith(DATA_DIR + path.sep)) {
    throw new Error('非法的数据存储路径');
  }
  return resolved;
}

export function hashPassword(password: string, existingSalt?: string): { salt: string; hash: string } {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

export function verifyPassword(password: string, salt: string, expectedHash: string): boolean {
  const computed = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHash, 'hex');
  if (computed.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(computed, expectedBuf);
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function nowIso(): string {
  return new Date().toISOString();
}

function createDefaultState(): PersistedState {
  const seededUsers: ServerUserRecord[] = INITIAL_USERS.map((u) => ({
    ...u,
    source: u.defaultAuthMethod === 'sso_id_token' ? 'sso' : 'local',
    banned: false,
    ssoSubject: u.delegationUid,
    createdAt: '2026-12-20T09:00:00.000Z',
  }));

  return {
    adminClaimed: false,
    policyVersion: 'p0',
    policyHistory: [],
    policyChangeLogs: [],
    users: seededUsers,
    apiTokens: [],
    sessions: [],
    ssoConfig: {
      id: 'corp-oidc',
      name: '企业统一单点登录 (OIDC)',
      enabled: false,
      issuerUrl: '',
      clientId: '',
      redirectUri: '/api/auth/sso/callback',
      scopes: 'openid profile email groups',
      authorizationEndpoint: '',
      tokenEndpoint: '',
      jwksUri: '',
      accountType: 'SOURCE_USER_ID',
      delegationClaim: 'employee_id',
      emailClaim: 'email',
      nameClaim: 'name',
      groupsClaim: 'groups',
      defaultRole: 'viewer',
      groupRoleMappings: [
        { group: 'data-platform-admins', role: 'admin' },
        { group: 'bi-analysts', role: 'editor' },
        { group: 'sales-users', role: 'viewer' },
      ],
      updatedAt: nowIso(),
    },
    llmConfig: {
      enabled: false,
      baseUrl: '',
      model: '',
      apiKey: '',
      timeoutSec: 30,
      temperature: 0.1,
      updatedAt: nowIso(),
    },
    simulatorOptions: { ...DEFAULT_SIMULATOR_OPTIONS },
    domainConfig: { domains: [], tableBindings: {}, entityBindings: {} },
    auditLogs: [],
  };
}

let memoryState: PersistedState | null = null;

export function loadState(): PersistedState {
  if (memoryState) return memoryState;
  try {
    const safeFile = ensureSafeDataPath(STATE_FILE);
    if (fs.existsSync(safeFile)) {
      const raw = fs.readFileSync(safeFile, 'utf-8');
      const parsed = JSON.parse(raw) as PersistedState;
      if (parsed && Array.isArray(parsed.users) && parsed.ssoConfig) {
        const defaults = createDefaultState();
        memoryState = {
          ...defaults,
          ...parsed,
          policyVersion: parsed.policyVersion || 'p0',
          policyHistory: Array.isArray(parsed.policyHistory) ? parsed.policyHistory : [],
          policyChangeLogs: Array.isArray(parsed.policyChangeLogs) ? parsed.policyChangeLogs : [],
          simulatorOptions: {
            ...defaults.simulatorOptions,
            ...(parsed.simulatorOptions || {}),
            enforceRlsPredicates: parsed.simulatorOptions?.enforceRlsPredicates ?? true,
            defaultUnconfiguredColumnPolicy:
              parsed.simulatorOptions?.defaultUnconfiguredColumnPolicy ?? 'deny',
          },
          llmConfig: {
            ...defaults.llmConfig,
            ...(parsed.llmConfig || {}),
          },
          domainConfig: {
            domains: Array.isArray(parsed.domainConfig?.domains) ? parsed.domainConfig.domains : [],
            tableBindings:
              parsed.domainConfig?.tableBindings && typeof parsed.domainConfig.tableBindings === 'object'
                ? parsed.domainConfig.tableBindings
                : {},
            entityBindings:
              parsed.domainConfig?.entityBindings && typeof parsed.domainConfig.entityBindings === 'object'
                ? parsed.domainConfig.entityBindings
                : {},
          },
        };
        return memoryState;
      }
    }
  } catch {
    // Fallback to clean seed state if file is unreadable
  }
  memoryState = createDefaultState();
  return memoryState;
}

export function saveState(next: PersistedState): void {
  memoryState = next;
  const safeFile = ensureSafeDataPath(STATE_FILE);
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const suffix = `${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  const tmpFile = ensureSafeDataPath(path.resolve(DATA_DIR, `governance-state.${suffix}.tmp`));
  fs.writeFileSync(tmpFile, JSON.stringify(next, null, 2), 'utf-8');
  fs.renameSync(tmpFile, safeFile);
  if (
    String(process.env.GOVERNANCE_STORAGE_BACKEND || '').trim().toLowerCase() === 'postgres' &&
    Boolean(String(process.env.GOVERNANCE_PG_URL || '').trim())
  ) {
    import('./pgGovernanceStore.ts')
      .then((m) => m.saveStateToPg(next))
      .catch(() => {
        // Non-blocking write-through fallback to atomic JSON
      });
  }
}

export function sanitizeUser(user: ServerUserRecord) {
  const { passwordHash: _ph, passwordSalt: _ps, ...safe } = user;
  return safe;
}

export function isEnvAdminConfigured(): boolean {
  return Boolean(
    process.env.AUTO_ONTOLOGY_ADMIN_PASSWORD &&
      process.env.AUTO_ONTOLOGY_ADMIN_PASSWORD.trim().length > 0
  );
}
