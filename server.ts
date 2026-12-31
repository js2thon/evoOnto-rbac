import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import net from 'net';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import {
  DEFAULT_SIMULATOR_OPTIONS,
  INITIAL_USERS,
  ONTOLOGY_TABLES,
} from './src/data/seed.ts';
import { evaluateMcpRequest } from './src/engine/policyEngine.ts';
import type {
  AuditLogEntry,
  AuthMethod,
  AutoOntologyRole,
  ColumnAccess,
  DataphinAccountType,
  SimulatorOptions,
  TablePolicy,
} from './src/types/governance.ts';
import {
  ALL_API_TOKEN_SCOPES,
  type ApiTokenScope,
  DEFAULT_API_TOKEN_SCOPES,
  type ServerUserRecord,
  type SsoProviderConfig,
  hashPassword,
  isEnvAdminConfigured,
  loadState,
  sanitizeUser,
  saveState,
  sha256Hex,
  verifyPassword,
} from './server/store.ts';
import {
  analyzeLocalImpact,
  browseLocalSemantics,
  buildLocalFromSchema,
  checkLocalConsistency,
  commitLocalBundle,
  createLocalEvalCase,
  diffLocalVersions,
  exportRawVersion,
  findLocalOntologyPaths,
  getLocalManifest,
  getLocalSynonyms,
  getLocalWorkspaceSnapshot,
  getPolicyOntologyMeta,
  listDynamicOntologyTables,
  listLocalEvalCases,
  listLocalProposals,
  proposeLocalFromTrajectories,
  publishLocalProposal,
  commitLocalChangesAtomic,
  reasonLocalOntology,
  rejectLocalProposal,
  removeLocalEvalCase,
  resolveLocalSemantics,
  runLocalEvalRegression,
  stageLocalProposal,
  switchLocalActiveVersion,
  updateLocalSynonyms,
} from './server/evoWorkspace.ts';
import type { ImpactFamily } from './server/ontologyImpact.ts';
import type { RawSchemaBundleInput } from './server/constructionEngine.ts';
import {
  introspectPostgresSchema,
  isPgEnvConfigured,
  type PgIntrospectInput,
} from './server/pgIntrospector.ts';
import {
  type ExternalOntologyFormat,
  parseExternalOntology,
} from './server/ontologyImporter.ts';
import { buildGuardedPgQueryPlan, executeGuardedPostgresQuery } from './server/pgQueryExecutor.ts';
import { lookupTablePolicy } from './server/policyMatch.ts';
import {
  isTableAllowedWithDomain,
  normalizeDomainConfig,
  normalizeDomainId,
  normalizeSemanticPolicies,
} from './server/semanticPolicy.ts';
import {
  enrichIntrospectedTerms,
  getActiveLlmModelLabel,
  getPublicLlmConfig,
  isLlmConfigured,
  planOntologySql,
  resolveEffectiveLlmConfig,
  summarizeQueryAnswer,
  testLlmConnection,
  validateLlmBaseUrl,
} from './server/llmService.ts';
import {
  clearTrajectories,
  computeTrajectoryStats,
  importExternalTrajectories,
  listEvolutionRuns,
  loadTrajectories,
  recordQueryTrajectory,
  runOfflineEvolutionLoop,
  syncTrajectoriesFromAuditLogs,
} from './server/evolutionEngine.ts';
import { handleAdminMcpRpc, handleUserMcpRpc } from './server/mcpHandlers.ts';
import {
  executeDeterministicMetricQuery,
  listAuthorizedMetrics,
  type MetricQueryInput,
} from './server/metricQuery.ts';
import {
  exchangeAndVerifyOidcCallback,
  mapOidcClaimsToRole,
  startOidcAuthorization,
} from './server/oidcService.ts';
import {
  capturePolicySnapshot,
  recordPolicyChange,
  redactSensitiveText,
} from './server/auditHelpers.ts';
import { isPgGovernanceEnabled } from './server/pgGovernanceStore.ts';
import {
  runOntologyAssistant,
  type OntologyAssistantMessage,
} from './server/ontologyAssistant.ts';
import {
  collectProtectedConstraintIds,
  validateEvolutionCandidate,
} from './server/evolutionRules.ts';
import {
  buildPolicyBoundCacheKey,
  clampQueryBudget,
  sharedAboxCache,
} from './server/aboxCache.ts';
import {
  compileObjectProjection,
  type AboxProjectRequest,
} from './server/aboxProjector.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const INTERNAL_SIGNING_SECRET =
  process.env.AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET ||
  crypto.randomBytes(32).toString('hex');

const INTERNAL_SIGNING_KEY_ID = (process.env.AUTO_ONTOLOGY_INTERNAL_SIGNING_KEY_ID || 'v1').trim();
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const LOGIN_RATE_LIMIT_MAX = 10;
const TOKEN_RATE_LIMIT_MAX = Number(process.env.API_TOKEN_RATE_LIMIT_PER_MIN || 60);

const rateBuckets = new Map<string, number[]>();

function checkRateLimit(bucketKey: string, maxPerMin: number): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const windowStart = now - 60_000;
  const recent = (rateBuckets.get(bucketKey) || []).filter((ts) => ts > windowStart);
  if (recent.length >= maxPerMin) {
    const oldest = recent[0] || now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - now) / 1000));
    rateBuckets.set(bucketKey, recent);
    return { allowed: false, retryAfterSec };
  }
  recent.push(now);
  rateBuckets.set(bucketKey, recent);
  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets.entries()) {
      if (v.every((t) => t <= windowStart)) rateBuckets.delete(k);
    }
  }
  return { allowed: true, retryAfterSec: 0 };
}

interface ResolvedCaller {
  user: ServerUserRecord;
  authMethod: AuthMethod;
  isApiToken: boolean;
  tokenId?: string;
  tokenScopes?: ApiTokenScope[];
  sessionTokenHash?: string;
}

declare global {
  namespace Express {
    interface Request {
      caller?: ResolvedCaller;
    }
  }
}

function nowTimestamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function isPrivateOrLocalHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().trim();
  if (
    lower === 'localhost' ||
    lower === 'ip6-localhost' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  const ipVersion = net.isIP(lower);
  if (ipVersion === 4) {
    const parts = lower.split('.').map(Number);
    if (parts[0] === 127) return true;
    if (parts[0] === 10) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 0) return true;
  }
  if (ipVersion === 6) {
    if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
      return true;
    }
  }
  return false;
}

function validateSafeExternalUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('URL 格式不合法');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('OIDC Issuer URL 必须使用 https:// 协议');
  }
  if (isPrivateOrLocalHost(parsed.hostname)) {
    throw new Error('禁止访问内网或本地回环地址（SSRF 防护）');
  }
  return parsed;
}

function buildTrustedProxyHeaders(
  user: ServerUserRecord,
  reqMeta?: { method?: string; path?: string; body?: string }
): Record<string, string> {
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomBytes(16).toString('hex');
  const method = (reqMeta?.method || 'POST').toUpperCase();
  const targetPath = reqMeta?.path || '/api/evo/sql';
  const bodyDigest = sha256Hex(reqMeta?.body || '');
  const payload = [
    method,
    targetPath,
    bodyDigest,
    user.id,
    user.role,
    user.accountType,
    user.delegationUid,
    timestamp,
    nonce,
  ].join('|');
  const signature = crypto
    .createHmac('sha256', INTERNAL_SIGNING_SECRET)
    .update(payload)
    .digest('hex');

  return {
    'X-Auth-User-Id': user.id,
    'X-Auth-Role': user.role,
    'X-Dataphin-Account-Type': user.accountType,
    'X-Dataphin-Delegation-Uid': user.delegationUid,
    'X-Proxy-Timestamp': timestamp,
    'X-Proxy-Nonce': nonce,
    'X-Proxy-Body-Sha256': bodyDigest,
    'X-Proxy-Key-Id': INTERNAL_SIGNING_KEY_ID,
    'X-Proxy-Signature': signature,
  };
}

function createSession(userId: string, authMethod: 'session_cookie' | 'sso_id_token'): string {
  const state = loadState();
  const rawToken = `ao_sess_${crypto.randomBytes(24).toString('base64url')}`;
  const tokenHash = sha256Hex(rawToken);
  const now = Date.now();
  const activeSessions = state.sessions.filter((s) => s.expiresAt > now);
  activeSessions.push({
    tokenHash,
    userId,
    authMethod,
    expiresAt: now + SESSION_TTL_MS,
    createdAt: new Date(now).toISOString(),
  });
  saveState({ ...state, sessions: activeSessions });
  return rawToken;
}

function resolveCallerFromRequest(req: Request): ResolvedCaller | null {
  const state = loadState();
  const authHeader = req.headers.authorization || '';
  const apiKeyHeader = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'].trim() : '';

  let bearer = '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    bearer = authHeader.slice(7).trim();
  }

  // 1) Interactive session token (Bearer ao_sess_...)
  if (bearer && bearer.startsWith('ao_sess_')) {
    const hash = sha256Hex(bearer);
    const now = Date.now();
    const session = state.sessions.find((s) => s.tokenHash === hash && s.expiresAt > now);
    if (!session) return null;
    const user = state.users.find((u) => u.id === session.userId);
    if (!user || user.banned) return null;
    return {
      user,
      authMethod: session.authMethod,
      isApiToken: false,
      sessionTokenHash: hash,
    };
  }

  // 2) Auto-Ontology API Token (x-api-key or Bearer auto_ontology_...)
  const rawApiToken = apiKeyHeader || (bearer.startsWith('auto_ontology_') ? bearer : '');
  if (rawApiToken) {
    const hash = sha256Hex(rawApiToken);
    const tokenRec = state.apiTokens.find((t) => t.tokenHash === hash);
    if (!tokenRec || tokenRec.revokedAt) return null;
    if (tokenRec.expiresAt && new Date(tokenRec.expiresAt).getTime() <= Date.now()) {
      return null;
    }
    const owner = state.users.find((u) => u.id === tokenRec.ownerId);
    if (!owner || owner.banned) return null;

    // Throttle synchronous disk writes for lastUsedAt to at most once per 60s
    const lastMs = tokenRec.lastUsedAt ? new Date(tokenRec.lastUsedAt).getTime() : 0;
    if (Date.now() - lastMs > 60_000) {
      tokenRec.lastUsedAt = new Date().toISOString();
      saveState(state);
    }

    const effectiveScopes =
      Array.isArray(tokenRec.scopes) && tokenRec.scopes.length > 0
        ? tokenRec.scopes
        : DEFAULT_API_TOKEN_SCOPES;

    return {
      user: owner,
      authMethod: 'api_token',
      isApiToken: true,
      tokenId: tokenRec.id,
      tokenScopes: effectiveScopes,
    };
  }

  return null;
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const caller = resolveCallerFromRequest(req);
  if (!caller) {
    res.status(401).json({ error: '未登录或凭证已失效，请重新认证。' });
    return;
  }
  if (caller.isApiToken && caller.tokenId) {
    const allowed = checkRateLimit(`tok:${caller.tokenId}`, TOKEN_RATE_LIMIT_MAX);
    if (!allowed) {
      res.status(429).json({ error: 'API Token 请求过于频繁，请稍后再试。' });
      return;
    }
  }
  req.caller = caller;
  next();
}

function requireTokenScope(...requiredScopes: ApiTokenScope[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const caller = req.caller;
    if (!caller) {
      res.status(401).json({ error: '未登录' });
      return;
    }
    if (!caller.isApiToken) {
      next();
      return;
    }
    const scopes = caller.tokenScopes || [];
    const hasAll = requiredScopes.every((s) => scopes.includes(s));
    if (!hasAll) {
      res.status(403).json({
        error: `当前 API Token 缺少所需权限范围：${requiredScopes.join(', ')}`,
      });
      return;
    }
    next();
  };
}

function requireRole(...roles: AutoOntologyRole[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.caller) {
      res.status(401).json({ error: '未登录' });
      return;
    }
    if (!roles.includes(req.caller.user.role)) {
      res.status(403).json({
        error: `当前角色 (${req.caller.user.role}) 无权执行该管理操作。`,
      });
      return;
    }
    // Least privilege: API tokens do not inherit admin mutation permissions.
    if (req.caller.isApiToken && roles.length === 1 && roles[0] === 'admin' && req.method !== 'GET') {
      res.status(403).json({
        error: 'API Token 不继承管理员写权限，请使用控制台交互会话执行管理变更。',
      });
      return;
    }
    next();
  };
}

function mapClaimsToUserRole(
  claims: Record<string, unknown>,
  sso: SsoProviderConfig
): AutoOntologyRole {
  const rawGroups = claims[sso.groupsClaim];
  const groups: string[] = Array.isArray(rawGroups)
    ? rawGroups.map((g) => String(g).trim().toLowerCase())
    : typeof rawGroups === 'string'
      ? rawGroups
          .split(',')
          .map((g) => g.trim().toLowerCase())
          .filter(Boolean)
      : [];

  for (const mapping of sso.groupRoleMappings) {
    if (groups.includes(mapping.group.trim().toLowerCase())) {
      return mapping.role;
    }
  }
  return sso.defaultRole;
}

function defaultTablePoliciesForRole(role: AutoOntologyRole): Record<string, TablePolicy> {
  let allTables = ONTOLOGY_TABLES;
  try {
    allTables = listDynamicOntologyTables(ONTOLOGY_TABLES);
  } catch {
    allTables = ONTOLOGY_TABLES;
  }
  const policies: Record<string, TablePolicy> = {};
  for (const t of allTables) {
    const columns: Record<string, ColumnAccess> = {};
    for (const c of t.columns) {
      if (role === 'admin') {
        columns[c.name] = c.name === 'id_card_no' ? 'mask' : 'allow';
      } else if (role === 'editor') {
        columns[c.name] = c.sensitive ? 'mask' : 'allow';
      } else {
        columns[c.name] = c.sensitive ? 'deny' : 'allow';
      }
    }
    const visible = role === 'admin';
    policies[t.id] = {
      visible,
      allowSampleValues: role !== 'viewer',
      rowRule:
        role === 'viewer' && t.columns.some((c) => c.name === 'region')
          ? { column: 'region', operator: '=', values: ['华东'] }
          : null,
      columns,
    };
  }
  return policies;
}

function ensureAdminBootstrapState(): boolean {
  const state = loadState();
  return state.adminClaimed || isEnvAdminConfigured();
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '1mb' }));

  // Public bootstrap / SSO status
  app.get('/api/auth/status', (_req, res) => {
    const state = loadState();
    res.json({
      adminInitialized: ensureAdminBootstrapState(),
      envAdminActive: isEnvAdminConfigured(),
      ssoEnabled: state.ssoConfig.enabled,
      ssoProviderName: state.ssoConfig.name,
      ssoConfigured: Boolean(
        state.ssoConfig.issuerUrl && state.ssoConfig.clientId
      ),
      ssoClientSecretSet: Boolean(process.env.SSO_CLIENT_SECRET),
      autoOntologyBackendConfigured: Boolean(
        process.env.AUTO_ONTOLOGY_BACKEND_URL
      ),
      dataphinJdbcEnvConfigured: Boolean(
        process.env.DATAPHIN_JDBC_HOST &&
          process.env.DATAPHIN_PLATFORM_AK &&
          process.env.DATAPHIN_PLATFORM_SK
      ),
    });
  });

  // Public SSO providers list (no secrets)
  app.get('/api/sso/providers', (_req, res) => {
    const state = loadState();
    const { ssoConfig } = state;
    if (!ssoConfig.enabled) {
      res.json({ providers: [] });
      return;
    }
    res.json({
      providers: [
        {
          id: ssoConfig.id,
          name: ssoConfig.name,
          issuerUrl: ssoConfig.issuerUrl,
          clientId: ssoConfig.clientId,
          redirectUri: ssoConfig.redirectUri,
          readyForRedirect: Boolean(
            ssoConfig.authorizationEndpoint &&
              ssoConfig.clientId &&
              process.env.SSO_CLIENT_SECRET
          ),
        },
      ],
    });
  });

  // First-run one-time admin claim route (locks permanently once claimed or env set)
  app.post('/api/auth/bootstrap', (req, res) => {
    if (ensureAdminBootstrapState()) {
      res.status(409).json({ error: '管理员账号已完成初始化，请直接登录。' });
      return;
    }
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const name = String(req.body?.name || '').trim() || '平台管理员';
    const delegationUid = String(req.body?.delegationUid || '').trim() || 'EMP_ADMIN';

    if (!email || !email.includes('@')) {
      res.status(400).json({ error: '请输入有效的管理员邮箱。' });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: '管理员密码长度至少 8 位。' });
      return;
    }

    const state = loadState();
    const { salt, hash } = hashPassword(password);

    // Attach credential to existing bootstrap admin profile if present, else create
    let adminUser = state.users.find((u) => u.id === 'wangwu' || u.role === 'admin');
    if (adminUser) {
      adminUser.email = email;
      adminUser.name = name;
      adminUser.delegationUid = delegationUid;
      adminUser.passwordSalt = salt;
      adminUser.passwordHash = hash;
      adminUser.banned = false;
      adminUser.role = 'admin';
    } else {
      adminUser = {
        id: 'admin_root',
        name,
        title: '数据平台超级管理员',
        department: '数据平台部',
        region: '全大区',
        email,
        role: 'admin',
        accountType: 'SOURCE_USER_ID',
        delegationUid,
        defaultAuthMethod: 'session_cookie',
        source: 'local',
        banned: false,
        passwordSalt: salt,
        passwordHash: hash,
        policies: defaultTablePoliciesForRole('admin'),
        createdAt: new Date().toISOString(),
      };
      state.users.unshift(adminUser);
    }

    state.adminClaimed = true;
    saveState(state);

    const token = createSession(adminUser.id, 'session_cookie');
    res.status(201).json({
      token,
      user: sanitizeUser(adminUser),
      authMethod: 'session_cookie',
    });
  });

  // Password login (env admin always overrides claimed hash) with brute-force rate limiting
  app.post('/api/auth/login', (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const rl = checkRateLimit(`login:${req.ip || 'ip'}:${email}`, LOGIN_RATE_LIMIT_MAX);
    if (!rl.allowed) {
      res.setHeader('Retry-After', String(rl.retryAfterSec));
      res.status(429).json({ error: `登录尝试过于频繁，请在 ${rl.retryAfterSec} 秒后重试。` });
      return;
    }

    if (!email || !password) {
      res.status(400).json({ error: '请输入邮箱和密码。' });
      return;
    }

    const state = loadState();

    // Check env bootstrap admin override first
    const envEmail = (process.env.AUTO_ONTOLOGY_ADMIN_EMAIL || '').trim().toLowerCase();
    const envPass = process.env.AUTO_ONTOLOGY_ADMIN_PASSWORD || '';
    if (envPass && (!envEmail || envEmail === email)) {
      const passBuf = Buffer.from(password);
      const envBuf = Buffer.from(envPass);
      const match =
        passBuf.length === envBuf.length && crypto.timingSafeEqual(passBuf, envBuf);
      if (match) {
        let adminUser = state.users.find((u) => u.role === 'admin');
        if (!adminUser) {
          adminUser = {
            id: 'admin_env',
            name: '环境变量管理员',
            title: '超级管理员',
            department: '数据平台部',
            region: '全大区',
            email: envEmail || email,
            role: 'admin',
            accountType: 'SOURCE_USER_ID',
            delegationUid: 'EMP_ADMIN',
            defaultAuthMethod: 'session_cookie',
            source: 'local',
            banned: false,
            policies: defaultTablePoliciesForRole('admin'),
            createdAt: new Date().toISOString(),
          };
          state.users.unshift(adminUser);
          saveState(state);
        }
        const token = createSession(adminUser.id, 'session_cookie');
        res.json({
          token,
          user: sanitizeUser(adminUser),
          authMethod: 'session_cookie',
        });
        return;
      }
    }

    const user = state.users.find((u) => u.email.toLowerCase() === email);
    if (!user || !user.passwordHash || !user.passwordSalt) {
      res.status(401).json({ error: '账号或密码错误，或该账号尚未设置本地密码。' });
      return;
    }
    if (user.banned) {
      res.status(403).json({ error: '该账号已被封禁，请联系管理员。' });
      return;
    }
    if (!verifyPassword(password, user.passwordSalt, user.passwordHash)) {
      res.status(401).json({ error: '账号或密码错误。' });
      return;
    }

    const token = createSession(user.id, 'session_cookie');
    res.json({
      token,
      user: sanitizeUser(user),
      authMethod: 'session_cookie',
    });
  });

  app.post('/api/auth/logout', requireAuth, (req, res) => {
    const state = loadState();
    if (req.caller?.sessionTokenHash) {
      state.sessions = state.sessions.filter(
        (s) => s.tokenHash !== req.caller?.sessionTokenHash
      );
      saveState(state);
    }
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req, res) => {
    res.json({
      user: sanitizeUser(req.caller!.user),
      authMethod: req.caller!.authMethod,
      isApiToken: req.caller!.isApiToken,
    });
  });

  // Real OIDC Authorization Code Flow + PKCE (S256) + state + nonce + JWKS verification
  app.get('/api/auth/sso/login', (req, res) => {
    const state = loadState();
    if (!state.ssoConfig.enabled || !process.env.SSO_CLIENT_SECRET) {
      res.status(501).json({
        error:
          'OIDC 尚未完成企业凭证配置：请在服务端环境变量中设置 SSO_CLIENT_SECRET，并在「SSO 与认证」启用 OIDC Provider。',
      });
      return;
    }
    try {
      const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
      const host = String(req.headers['x-forwarded-host'] || req.headers.host || `localhost:${PORT}`).split(',')[0].trim();
      const { authorizationUrl, state: oidcState } = startOidcAuthorization(
        state.ssoConfig,
        `${proto}://${host}`,
        validateSafeExternalUrl
      );
      if (String(req.query.redirect || '') === '1') {
        res.redirect(302, authorizationUrl);
        return;
      }
      res.json({ authorizationUrl, state: oidcState });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '发起 OIDC 登录失败。' });
    }
  });

  app.get('/api/auth/sso/callback', async (req, res) => {
    const state = loadState();
    const clientSecret = (process.env.SSO_CLIENT_SECRET || '').trim();
    if (!state.ssoConfig.enabled || !clientSecret) {
      res.status(501).json({
        error:
          'OIDC 回调尚未完成企业凭证配置：请在服务端环境变量中设置 SSO_CLIENT_SECRET，并在「SSO 与认证」启用 OIDC Provider。',
      });
      return;
    }
    const code = String(req.query.code || '').trim();
    const oidcState = String(req.query.state || '').trim();
    if (!code || !oidcState) {
      res.status(400).json({
        error: '缺少授权码交换参数 code / state，请从企业 SSO 登录入口（/api/auth/sso/login）发起授权。',
      });
      return;
    }
    try {
      const claims = await exchangeAndVerifyOidcCallback({
        code,
        state: oidcState,
        ssoConfig: state.ssoConfig,
        clientSecret,
        validateExternalUrl: validateSafeExternalUrl,
      });
      const cfg = state.ssoConfig;
      const delegationUid = String(claims[cfg.delegationClaim] || claims.sub || '').trim();
      const email = String(claims[cfg.emailClaim] || claims.email || '').trim().toLowerCase();
      const displayName = String(claims[cfg.nameClaim] || claims.name || delegationUid || email).trim();
      if (!delegationUid || !email) {
        res.status(403).json({ error: 'ID Token 缺少必需的 delegation_uid 或 email 声明。' });
        return;
      }
      const mappedRole = mapOidcClaimsToRole(claims, cfg);

      // Strict identity conflict check: never silently merge accounts with conflicting delegationUid
      const bySub = state.users.find((u) => u.ssoSubject && u.ssoSubject === String(claims.sub || delegationUid));
      const byEmail = state.users.find((u) => u.email.toLowerCase() === email);
      const user = bySub || byEmail;
      if (user) {
        if (
          user.delegationUid &&
          user.delegationUid.toLowerCase() !== delegationUid.toLowerCase()
        ) {
          res.status(403).json({
            error: '身份冲突拦截：当前 SSO 账号绑定邮箱已关联了不同的 delegation_uid，拒绝自动合并。',
          });
          return;
        }
        if (user.banned) {
          res.status(403).json({ error: '该 SSO 账号已被禁用，请联系管理员。' });
          return;
        }
        const prevRole = user.role;
        user.role = mappedRole;
        user.name = displayName;
        user.ssoSubject = String(claims.sub || delegationUid);
        if (prevRole !== mappedRole && mappedRole === 'viewer') {
          // Revoke older sessions on role downgrade
          state.sessions = state.sessions.filter((s) => s.userId !== user.id);
        }
        saveState(state);
        const token = createSession(user.id, 'sso_id_token');
        res.json({ token, user: sanitizeUser(user), authMethod: 'sso_id_token' });
        return;
      }

      const created: ServerUserRecord = {
        id: `sso_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
        name: displayName,
        title: 'SSO 同步用户',
        department: '企业目录',
        region: '待分配',
        email,
        role: mappedRole,
        accountType: cfg.accountType,
        delegationUid,
        defaultAuthMethod: 'sso_id_token',
        source: 'sso',
        banned: false,
        ssoSubject: String(claims.sub || delegationUid),
        policies: defaultTablePoliciesForRole(mappedRole),
        createdAt: new Date().toISOString(),
      };
      state.users.push(created);
      saveState(state);
      const token = createSession(created.id, 'sso_id_token');
      res.json({ token, user: sanitizeUser(created), authMethod: 'sso_id_token' });
    } catch (err) {
      res.status(401).json({ error: (err as Error).message || 'OIDC 登录校验失败。' });
    }
  });

  // SSO Configuration (admin only)
  app.get('/api/sso/config', requireAuth, requireRole('admin'), (_req, res) => {
    const state = loadState();
    res.json({
      config: state.ssoConfig,
      clientSecretConfigured: Boolean(process.env.SSO_CLIENT_SECRET),
    });
  });

  app.put('/api/sso/config', requireAuth, requireRole('admin'), (req, res) => {
    const body = req.body || {};
    const issuerUrl = String(body.issuerUrl || '').trim();
    if (issuerUrl) {
      try {
        validateSafeExternalUrl(issuerUrl);
      } catch (err) {
        res.status(400).json({ error: (err as Error).message });
        return;
      }
    }

    const state = loadState();
    const mappings = Array.isArray(body.groupRoleMappings)
      ? body.groupRoleMappings
          .filter(
            (m: unknown): m is { group: string; role: AutoOntologyRole } =>
              typeof m === 'object' &&
              m !== null &&
              typeof (m as { group?: unknown }).group === 'string' &&
              ['admin', 'editor', 'viewer'].includes(
                String((m as { role?: unknown }).role)
              )
          )
          .map((m: { group: string; role: AutoOntologyRole }) => ({
            group: m.group.trim(),
            role: m.role,
          }))
          .filter((m: { group: string; role: AutoOntologyRole }) => m.group.length > 0)
      : state.ssoConfig.groupRoleMappings;

    const accountType: DataphinAccountType = [
      'SOURCE_USER_ID',
      'ACCOUNT_NAME',
      'USER_ID',
    ].includes(String(body.accountType))
      ? body.accountType
      : state.ssoConfig.accountType;

    const defaultRole: AutoOntologyRole = ['admin', 'editor', 'viewer'].includes(
      String(body.defaultRole)
    )
      ? body.defaultRole
      : state.ssoConfig.defaultRole;

    state.ssoConfig = {
      ...state.ssoConfig,
      name: String(body.name || state.ssoConfig.name).trim(),
      enabled: Boolean(body.enabled),
      issuerUrl,
      clientId: String(body.clientId || '').trim(),
      redirectUri: String(body.redirectUri || '/api/auth/sso/callback').trim(),
      scopes: String(body.scopes || 'openid profile email groups').trim(),
      authorizationEndpoint: String(body.authorizationEndpoint || '').trim(),
      tokenEndpoint: String(body.tokenEndpoint || '').trim(),
      jwksUri: String(body.jwksUri || '').trim(),
      accountType,
      delegationClaim: String(body.delegationClaim || 'employee_id').trim(),
      emailClaim: String(body.emailClaim || 'email').trim(),
      nameClaim: String(body.nameClaim || 'name').trim(),
      groupsClaim: String(body.groupsClaim || 'groups').trim(),
      defaultRole,
      groupRoleMappings: mappings,
      updatedAt: new Date().toISOString(),
    };
    saveState(state);

    res.json({
      config: state.ssoConfig,
      clientSecretConfigured: Boolean(process.env.SSO_CLIENT_SECRET),
    });
  });

  // SSRF-safe OIDC discovery helper
  app.post('/api/sso/discover', requireAuth, requireRole('admin'), async (req, res) => {
    const rawIssuer = String(req.body?.issuerUrl || '').trim();
    if (!rawIssuer) {
      res.status(400).json({ error: '请填写 OIDC Issuer URL。' });
      return;
    }

    let safeBase: URL;
    try {
      safeBase = validateSafeExternalUrl(rawIssuer);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
      return;
    }

    const discoveryUrl = `${safeBase.toString().replace(/\/+$/, '')}/.well-known/openid-configuration`;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const response = await fetch(discoveryUrl, {
        signal: controller.signal,
        redirect: 'manual',
      });
      clearTimeout(timer);

      if (!response.ok) {
        res.status(502).json({
          error: `拉取 OIDC Discovery 元数据失败（HTTP ${response.status}）。`,
        });
        return;
      }

      const data = (await response.json()) as Record<string, unknown>;
      res.json({
        issuer: String(data.issuer || safeBase.toString()),
        authorizationEndpoint: String(data.authorization_endpoint || ''),
        tokenEndpoint: String(data.token_endpoint || ''),
        jwksUri: String(data.jwks_uri || ''),
      });
    } catch {
      res.status(502).json({
        error: '无法连接目标 OIDC Discovery 地址（请检查网络连通性或手动填写端点）。',
      });
    }
  });

  // Test SSO claims mapping -> role + delegation_uid (admin only, optional auto-provision)
  app.post('/api/sso/test-claims', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const sso = state.ssoConfig;
    const claims = (req.body?.claims && typeof req.body.claims === 'object'
      ? req.body.claims
      : {}) as Record<string, unknown>;
    const provision = Boolean(req.body?.provisionUser);

    const email = String(claims[sso.emailClaim] || '').trim().toLowerCase();
    const name = String(claims[sso.nameClaim] || email || 'SSO 用户').trim();
    const delegationUid = String(
      claims[sso.delegationClaim] || claims.sub || email
    ).trim();

    if (!email || !delegationUid) {
      res.status(400).json({
        error: `Claims 中缺少映射字段 ${sso.emailClaim} 或 ${sso.delegationClaim}。`,
      });
      return;
    }

    const mappedRole = mapClaimsToUserRole(claims, sso);
    let provisionedUser: ReturnType<typeof sanitizeUser> | null = null;

    if (provision) {
      let existing = state.users.find(
        (u) =>
          u.email.toLowerCase() === email ||
          (u.ssoSubject && u.ssoSubject === delegationUid)
      );
      if (existing) {
        existing.role = mappedRole;
        existing.name = name;
        existing.accountType = sso.accountType;
        existing.delegationUid = delegationUid;
        existing.source = 'sso';
      } else {
        existing = {
          id: `sso_${Date.now().toString(36)}`,
          name,
          title: 'SSO 同步用户',
          department: '企业 SSO',
          region: '华东',
          email,
          role: mappedRole,
          accountType: sso.accountType,
          delegationUid,
          ssoSubject: delegationUid,
          defaultAuthMethod: 'sso_id_token',
          source: 'sso',
          banned: false,
          policies: defaultTablePoliciesForRole(mappedRole),
          createdAt: new Date().toISOString(),
        };
        state.users.push(existing);
      }
      saveState(state);
      provisionedUser = sanitizeUser(existing);
    }

    res.json({
      mappedRole,
      accountType: sso.accountType,
      delegationUid,
      email,
      name,
      provisionedUser,
    });
  });

  // API Token Management (interactive session ONLY — API tokens cannot mint/revoke/rotate tokens)
  app.get('/api/tokens', requireAuth, (req, res) => {
    if (req.caller!.isApiToken) {
      res.status(403).json({ error: 'API Token 不允许管理其他 Token。' });
      return;
    }
    const state = loadState();
    const visibleTokens = state.apiTokens
      .filter(
        (t) =>
          !t.revokedAt &&
          (req.caller!.user.role === 'admin' || t.ownerId === req.caller!.user.id)
      )
      .map((t) => {
        const owner = state.users.find((u) => u.id === t.ownerId);
        return {
          id: t.id,
          name: t.name,
          prefix: t.prefix,
          ownerId: t.ownerId,
          ownerName: owner?.name || t.ownerId,
          ownerRole: owner?.role || 'viewer',
          scopes: t.scopes && t.scopes.length > 0 ? t.scopes : DEFAULT_API_TOKEN_SCOPES,
          expiresAt: t.expiresAt,
          createdAt: t.createdAt,
          lastUsedAt: t.lastUsedAt,
          rotatedFromId: t.rotatedFromId || null,
        };
      });
    res.json({ tokens: visibleTokens, availableScopes: ALL_API_TOKEN_SCOPES });
  });

  app.post('/api/tokens', requireAuth, (req, res) => {
    if (req.caller!.isApiToken) {
      res.status(403).json({ error: '安全策略禁止使用 API Token 签发新 Token。' });
      return;
    }
    const name = String(req.body?.name || '').trim();
    const expiresDays = Number(req.body?.expiresDays || 0);
    if (!name) {
      res.status(400).json({ error: '请填写 Token 名称。' });
      return;
    }
    const rawScopes = Array.isArray(req.body?.scopes) ? req.body.scopes : DEFAULT_API_TOKEN_SCOPES;
    const scopes = Array.from(
      new Set(
        rawScopes
          .map((s: unknown) => String(s || '').trim() as ApiTokenScope)
          .filter((s: ApiTokenScope) => ALL_API_TOKEN_SCOPES.includes(s))
      )
    ) as ApiTokenScope[];
    if (scopes.length === 0) {
      res.status(400).json({ error: `请至少选择一个合法作用域：${ALL_API_TOKEN_SCOPES.join(', ')}` });
      return;
    }

    const rawToken = `auto_ontology_${crypto.randomBytes(24).toString('base64url')}`;
    const tokenHash = sha256Hex(rawToken);
    const record = {
      id: `tok_${Date.now().toString(36)}`,
      name,
      prefix: `${rawToken.slice(0, 20)}…`,
      tokenHash,
      ownerId: req.caller!.user.id,
      scopes,
      expiresAt:
        expiresDays > 0
          ? new Date(Date.now() + expiresDays * 86400_000).toISOString()
          : null,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
      revokedAt: null,
      rotatedFromId: null,
    };

    const state = loadState();
    state.apiTokens.unshift(record);
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'token',
      targetId: record.id,
      summary: `签发 API Token「${name}」（作用域：${scopes.join(', ')}）`,
      bumpVersion: false,
    });
    saveState(state);

    res.status(201).json({
      token: rawToken, // Returned once only
      meta: {
        id: record.id,
        name: record.name,
        prefix: record.prefix,
        ownerId: record.ownerId,
        ownerName: req.caller!.user.name,
        ownerRole: req.caller!.user.role,
        scopes: record.scopes,
        expiresAt: record.expiresAt,
        createdAt: record.createdAt,
        lastUsedAt: record.lastUsedAt,
        rotatedFromId: null,
      },
    });
  });

  app.post('/api/tokens/:id/rotate', requireAuth, (req, res) => {
    if (req.caller!.isApiToken) {
      res.status(403).json({ error: '安全策略禁止使用 API Token 轮换自身。' });
      return;
    }
    const state = loadState();
    const oldTok = state.apiTokens.find((t) => t.id === req.params.id && !t.revokedAt);
    if (!oldTok) {
      res.status(404).json({ error: 'Token 不存在或已吊销。' });
      return;
    }
    if (req.caller!.user.role !== 'admin' && oldTok.ownerId !== req.caller!.user.id) {
      res.status(403).json({ error: '无权轮换他人的 API Token。' });
      return;
    }
    const rawToken = `auto_ontology_${crypto.randomBytes(24).toString('base64url')}`;
    const newRec = {
      id: `tok_${Date.now().toString(36)}_${crypto.randomBytes(2).toString('hex')}`,
      name: oldTok.name,
      prefix: `${rawToken.slice(0, 20)}…`,
      tokenHash: sha256Hex(rawToken),
      ownerId: oldTok.ownerId,
      scopes: oldTok.scopes && oldTok.scopes.length > 0 ? oldTok.scopes : DEFAULT_API_TOKEN_SCOPES,
      expiresAt: oldTok.expiresAt,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
      revokedAt: null,
      rotatedFromId: oldTok.id,
    };
    oldTok.revokedAt = new Date().toISOString();
    state.apiTokens.unshift(newRec);
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'token',
      targetId: newRec.id,
      summary: `轮换 API Token「${oldTok.name}」（旧 ID ${oldTok.id} 已吊销）`,
      bumpVersion: false,
    });
    saveState(state);
    const owner = state.users.find((u) => u.id === newRec.ownerId);
    res.status(201).json({
      token: rawToken,
      meta: {
        id: newRec.id,
        name: newRec.name,
        prefix: newRec.prefix,
        ownerId: newRec.ownerId,
        ownerName: owner?.name || newRec.ownerId,
        ownerRole: owner?.role || 'viewer',
        scopes: newRec.scopes,
        expiresAt: newRec.expiresAt,
        createdAt: newRec.createdAt,
        lastUsedAt: null,
        rotatedFromId: oldTok.id,
      },
    });
  });

  app.delete('/api/tokens/:id', requireAuth, (req, res) => {
    if (req.caller!.isApiToken) {
      res.status(403).json({ error: '安全策略禁止使用 API Token 吊销 Token。' });
      return;
    }
    const state = loadState();
    const target = state.apiTokens.find((t) => t.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: 'Token 不存在。' });
      return;
    }
    if (req.caller!.user.role !== 'admin' && target.ownerId !== req.caller!.user.id) {
      res.status(403).json({ error: '无权吊销他人的 API Token。' });
      return;
    }
    target.revokedAt = new Date().toISOString();
    state.apiTokens = state.apiTokens.filter((t) => t.id !== req.params.id);
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'token',
      targetId: target.id,
      summary: `吊销 API Token「${target.name}」`,
      bumpVersion: false,
    });
    saveState(state);
    res.json({ ok: true });
  });

  // Users & RBAC (read own profile for non-admin; admin manages all)
  app.get('/api/users', requireAuth, (req, res) => {
    const state = loadState();
    if (req.caller!.user.role === 'admin' || req.caller!.user.role === 'editor') {
      res.json({ users: state.users.map(sanitizeUser) });
      return;
    }
    res.json({ users: [sanitizeUser(req.caller!.user)] });
  });

  app.post('/api/users', requireAuth, requireRole('admin'), (req, res) => {
    const body = req.body || {};
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const delegationUid = String(body.delegationUid || '').trim();
    const password = String(body.password || '');

    if (!name || !delegationUid) {
      res.status(400).json({ error: '姓名与 delegation_uid 为必填项。' });
      return;
    }
    const finalEmail = email || `${delegationUid.toLowerCase()}@example.com`;
    const state = loadState();
    if (state.users.some((u) => u.email.toLowerCase() === finalEmail)) {
      res.status(409).json({ error: '该邮箱已存在。' });
      return;
    }

    const role: AutoOntologyRole = ['admin', 'editor', 'viewer'].includes(String(body.role))
      ? body.role
      : 'viewer';
    const accountType: DataphinAccountType = [
      'SOURCE_USER_ID',
      'ACCOUNT_NAME',
      'USER_ID',
    ].includes(String(body.accountType))
      ? body.accountType
      : 'SOURCE_USER_ID';

    const policies = defaultTablePoliciesForRole(role);
    const region = String(body.region || '华南').trim();
    if (region && region !== '全大区' && role !== 'admin') {
      const regionRule = {
        column: 'region',
        operator: (region.includes(',') ? 'IN' : '=') as 'IN' | '=',
        values: region.split(',').map((s) => s.trim()).filter(Boolean),
      };
      for (const pol of Object.values(policies)) {
        if (pol.columns && 'region' in pol.columns) {
          pol.rowRule = regionRule;
        }
      }
    }

    const newUser: ServerUserRecord = {
      id: `u_${Date.now().toString(36)}`,
      name,
      title: String(body.title || '业务用户').trim(),
      department: String(body.department || '业务部门').trim(),
      region: region || '全大区',
      email: finalEmail,
      role,
      accountType,
      delegationUid,
      defaultAuthMethod: body.source === 'sso' ? 'sso_id_token' : 'mcp_oauth_bearer',
      source: body.source === 'sso' ? 'sso' : 'local',
      banned: false,
      policies,
      createdAt: new Date().toISOString(),
    };

    if (password) {
      if (password.length < 8) {
        res.status(400).json({ error: '密码长度至少 8 位。' });
        return;
      }
      const { salt, hash } = hashPassword(password);
      newUser.passwordSalt = salt;
      newUser.passwordHash = hash;
    }

    state.users.push(newUser);
    saveState(state);
    res.status(201).json({ user: sanitizeUser(newUser) });
  });

  app.patch('/api/users/:id', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const user = state.users.find((u) => u.id === req.params.id);
    if (!user) {
      res.status(404).json({ error: '用户不存在。' });
      return;
    }

    const body = req.body || {};
    if (typeof body.name === 'string' && body.name.trim()) {
      user.name = body.name.trim();
    }
    if (typeof body.title === 'string') {
      user.title = body.title.trim();
    }
    if (typeof body.region === 'string') {
      user.region = body.region.trim();
    }
    if (['admin', 'editor', 'viewer'].includes(String(body.role))) {
      user.role = body.role;
    }
    if (
      ['SOURCE_USER_ID', 'ACCOUNT_NAME', 'USER_ID'].includes(String(body.accountType))
    ) {
      user.accountType = body.accountType;
    }
    if (typeof body.delegationUid === 'string' && body.delegationUid.trim()) {
      user.delegationUid = body.delegationUid.trim();
    }
    if (typeof body.banned === 'boolean') {
      if (user.id === req.caller!.user.id && body.banned) {
        res.status(400).json({ error: '不能封禁当前正在使用的管理员账号。' });
        return;
      }
      user.banned = body.banned;
      if (body.banned) {
        // Immediate session revocation on ban
        state.sessions = state.sessions.filter((s) => s.userId !== user.id);
      }
    }
    const prevRole = user.role;
    const prevBanned = user.banned;
    const prevDelegation = user.delegationUid;
    if (typeof body.password === 'string' && body.password.length > 0) {
      if (body.password.length < 8) {
        res.status(400).json({ error: '新密码长度至少 8 位。' });
        return;
      }
      const { salt, hash } = hashPassword(body.password);
      user.passwordSalt = salt;
      user.passwordHash = hash;
    }

    const identityChanged =
      user.role !== prevRole || user.banned !== prevBanned || user.delegationUid !== prevDelegation;
    if (identityChanged) {
      recordPolicyChange(state, req.caller!.user, {
        targetType: 'table_policy',
        targetId: user.id,
        summary: `变更用户 ${user.name} 身份或访问状态（role=${user.role}, banned=${Boolean(user.banned)}）`,
        before: { role: prevRole, banned: prevBanned, delegationUid: prevDelegation },
        after: { role: user.role, banned: user.banned, delegationUid: user.delegationUid },
      });
    }
    saveState(state);
    if (identityChanged) {
      sharedAboxCache.clear();
    }
    res.json({ user: sanitizeUser(user) });
  });

  app.put('/api/users/:id/policy', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const user = state.users.find((u) => u.id === req.params.id);
    if (!user) {
      res.status(404).json({ error: '用户不存在。' });
      return;
    }
    const tableId = String(req.body?.tableId || '');
    const policy = req.body?.policy as TablePolicy | undefined;
    if (!tableId || !policy || typeof policy !== 'object') {
      res.status(400).json({ error: '缺少 tableId 或 policy 参数。' });
      return;
    }
    const validTables = listDynamicOntologyTables(ONTOLOGY_TABLES);
    if (!validTables.some((t) => t.id === tableId)) {
      res.status(400).json({ error: '未知的本体表 ID。' });
      return;
    }
    const beforePolicy = user.policies[tableId] ? JSON.parse(JSON.stringify(user.policies[tableId])) : null;
    user.policies[tableId] = policy;
    const policyVersion = recordPolicyChange(state, req.caller!.user, {
      targetType: 'table_policy',
      targetId: `${user.id}:${tableId}`,
      summary: `更新用户 ${user.name} 在表 ${tableId} 的数据权限`,
      before: beforePolicy,
      after: policy,
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({ user: sanitizeUser(user), policyVersion });
  });

  app.put('/api/users/:id/semantic-policy', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const user = state.users.find((u) => u.id === req.params.id);
    if (!user) {
      res.status(404).json({ error: '用户不存在。' });
      return;
    }
    const raw = req.body?.semanticPolicies;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      res.status(400).json({ error: '缺少 semanticPolicies 对象参数。' });
      return;
    }
    const beforeSem = user.semanticPolicies ? JSON.parse(JSON.stringify(user.semanticPolicies)) : null;
    const normalized = normalizeSemanticPolicies(raw);
    if (raw.properties && typeof raw.properties === 'object' && !Array.isArray(raw.properties)) {
      const props: Record<string, ColumnAccess> = {};
      for (const [k, v] of Object.entries(raw.properties as Record<string, unknown>)) {
        const mode = String(v || '').trim().toLowerCase();
        if (k.trim() && (mode === 'allow' || mode === 'mask' || mode === 'deny')) {
          props[k.trim()] = mode;
        }
      }
      normalized.properties = props;
    }
    user.semanticPolicies = normalized;
    const policyVersion = recordPolicyChange(state, req.caller!.user, {
      targetType: 'semantic_policy',
      targetId: user.id,
      summary: `更新用户 ${user.name} 的本体语义权限（含域/实体/关系/属性）`,
      before: beforeSem,
      after: normalized,
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({ user: sanitizeUser(user), policyVersion });
  });

  // Policy Version Management, Snapshot, Rollback & Change Diffs
  app.get('/api/policies/versions', requireAuth, requireRole('admin'), (_req, res) => {
    const state = loadState();
    res.json({
      activeVersion: state.policyVersion || 'p0',
      storageBackend: isPgGovernanceEnabled() ? 'json_atomic+pg_write_through' : 'json_atomic',
      history: (state.policyHistory || []).map((s) => ({
        versionId: s.versionId,
        label: s.label,
        createdAt: s.createdAt,
        createdBy: s.createdBy,
        reason: s.reason,
        userCount: Object.keys(s.userPolicies || {}).length,
      })),
      changeLogs: (state.policyChangeLogs || []).slice(0, 100),
    });
  });

  app.post('/api/policies/versions/snapshot', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const label = String(req.body?.label || '').trim().slice(0, 80);
    const reason = String(req.body?.reason || '管理员手动创建策略快照').trim().slice(0, 200);
    const snap = capturePolicySnapshot(state, req.caller!.user.name, reason, label || undefined);
    const prev = Array.isArray(state.policyHistory) ? state.policyHistory : [];
    state.policyHistory = [snap, ...prev.filter((s) => s.versionId !== snap.versionId)].slice(0, 30);
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'snapshot',
      targetId: snap.versionId,
      summary: `创建策略快照 ${snap.versionId}：${snap.label}`,
      bumpVersion: false,
    });
    saveState(state);
    res.status(201).json({ snapshot: snap, activeVersion: state.policyVersion });
  });

  app.post('/api/policies/versions/:versionId/rollback', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const targetVersion = String(req.params.versionId || '').trim();
    const snap = (state.policyHistory || []).find((s) => s.versionId === targetVersion);
    if (!snap) {
      res.status(404).json({ error: `未找到策略版本快照：${targetVersion}` });
      return;
    }
    const prevVersion = state.policyVersion || 'p0';
    for (const u of state.users) {
      const saved = snap.userPolicies[u.id];
      if (!saved) continue;
      u.policies = JSON.parse(JSON.stringify(saved.policies || {}));
      u.semanticPolicies = saved.semanticPolicies
        ? JSON.parse(JSON.stringify(saved.semanticPolicies))
        : undefined;
    }
    if (snap.options) {
      state.simulatorOptions = {
        ...state.simulatorOptions,
        enforceRlsPredicates: snap.options.enforceRlsPredicates ?? true,
        defaultUnconfiguredColumnPolicy:
          snap.options.defaultUnconfiguredColumnPolicy ?? 'deny',
        blockSelectStar: snap.options.blockSelectStar,
      };
    }
    const newVersion = recordPolicyChange(state, req.caller!.user, {
      targetType: 'rollback',
      targetId: targetVersion,
      summary: `回滚策略至历史快照 ${targetVersion}（原版本 ${prevVersion}）`,
      before: { policyVersion: prevVersion },
      after: { rolledBackTo: targetVersion },
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({ ok: true, activeVersion: newVersion, rolledBackTo: targetVersion });
  });

  // Authoritative Unified Policy Preview API (forwards to Python gateway when EVO_GATEWAY_URL is set)
  app.post('/api/policies/preview', requireAuth, async (req, res) => {
    const state = loadState();
    const sql = String(req.body?.sql || '').trim();
    const question = String(req.body?.question || '').trim();
    if (!sql) {
      res.status(400).json({ error: '请提供待预览校验的 SQL。' });
      return;
    }
    const targetUserId =
      req.caller!.user.role === 'admin' && typeof req.body?.userId === 'string'
        ? req.body.userId
        : req.caller!.user.id;
    const effectiveUser =
      state.users.find((u) => u.id === targetUserId) || req.caller!.user;

    if (EVO_GATEWAY_URL) {
      const bodyStr = JSON.stringify({ sql, question });
      try {
        const signedHeaders = buildTrustedProxyHeaders(effectiveUser, {
          method: 'POST',
          path: '/api/evo/preview',
          body: bodyStr,
        });
        const upstream = await fetch(`${EVO_GATEWAY_URL}/api/evo/preview`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...signedHeaders },
          body: bodyStr,
        });
        const data = await upstream.json();
        res.status(upstream.status).json(data);
        return;
      } catch {
        // Fallback to Node authoritative guard below
      }
    }

    try {
      const plan = buildGuardedPgQueryPlan(sql, effectiveUser, {
        blockSelectStar: state.simulatorOptions.blockSelectStar,
        enforceRlsPredicates: state.simulatorOptions.enforceRlsPredicates ?? true,
        defaultUnconfiguredColumnPolicy:
          state.simulatorOptions.defaultUnconfiguredColumnPolicy ?? 'deny',
        domainConfig: state.domainConfig,
      });
      res.json({
        decision:
          plan.projectionMaskMap.size > 0 || plan.appliedRowFilters.length > 0
            ? 'filtered'
            : 'allow',
        reason_code: 'OK',
        policy_version: state.policyVersion || 'p0',
        engine: 'node_pdp',
        effective_sql: plan.displaySql,
        referenced_tables: plan.referencedTables,
        masked_columns: Array.from(plan.maskedColumns),
        projection_masks: Array.from(plan.projectionMaskMap.values()),
        applied_row_filters: plan.appliedRowFilters,
        enforce_rls: state.simulatorOptions.enforceRlsPredicates ?? true,
        default_column_policy: state.simulatorOptions.defaultUnconfiguredColumnPolicy ?? 'deny',
      });
    } catch (err) {
      const guardErr = err as Error & { status?: number };
      res.status(200).json({
        decision: 'deny',
        reason_code: guardErr.status === 400 ? 'INVALID_SQL' : 'ACCESS_DENIED',
        error: guardErr.message,
        policy_version: state.policyVersion || 'p0',
        engine: 'node_pdp',
        enforce_rls: state.simulatorOptions.enforceRlsPredicates ?? true,
        default_column_policy: state.simulatorOptions.defaultUnconfiguredColumnPolicy ?? 'deny',
      });
    }
  });

  app.get('/api/policies/ontology-meta', requireAuth, (req, res) => {
    try {
      const state = loadState();
      res.json(getPolicyOntologyMeta(req.caller!.user, getEvoOptions(), state.domainConfig));
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || '读取本体权限元数据失败。' });
    }
  });

  app.get('/api/domains', requireAuth, (_req, res) => {
    const state = loadState();
    res.json({ domainConfig: normalizeDomainConfig(state.domainConfig) });
  });

  app.post('/api/domains', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const cfg = normalizeDomainConfig(state.domainConfig);
    const id = normalizeDomainId(req.body?.id);
    if (!id) {
      res.status(400).json({ error: '业务域标识仅支持字母、数字、中文、下划线或连字符，且长度不超过 64 位。' });
      return;
    }
    if (cfg.domains.some((d) => d.id.toLowerCase() === id.toLowerCase())) {
      res.status(409).json({ error: `业务域「${id}」已存在。` });
      return;
    }
    const label = String(req.body?.label || id).trim().slice(0, 80) || id;
    const description = String(req.body?.description || '').trim().slice(0, 240);
    cfg.domains.push(description ? { id, label, description } : { id, label });
    state.domainConfig = cfg;
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'semantic_policy',
      targetId: `domain:${id}`,
      summary: `新增业务域 ${id}（${label}）`,
      after: { id, label, description },
    });
    saveState(state);
    sharedAboxCache.clear();
    res.status(201).json({
      domainConfig: cfg,
      meta: getPolicyOntologyMeta(req.caller!.user, getEvoOptions(), cfg),
    });
  });

  app.put('/api/domains/bindings', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const cfg = normalizeDomainConfig(state.domainConfig);
    const rawTableBindings = req.body?.tableBindings;
    const rawEntityBindings = req.body?.entityBindings;

    if (rawTableBindings && typeof rawTableBindings === 'object' && !Array.isArray(rawTableBindings)) {
      for (const [k, v] of Object.entries(rawTableBindings as Record<string, unknown>)) {
        const key = String(k || '').trim().toLowerCase();
        if (!key || key.length > 200) continue;
        const val = String(v || '').trim();
        if (!val) {
          delete cfg.tableBindings[key];
        } else {
          const domId = normalizeDomainId(val);
          if (!domId) {
            res.status(400).json({ error: `无效的业务域标识：${val}` });
            return;
          }
          cfg.tableBindings[key] = domId;
        }
      }
    }

    if (rawEntityBindings && typeof rawEntityBindings === 'object' && !Array.isArray(rawEntityBindings)) {
      for (const [k, v] of Object.entries(rawEntityBindings as Record<string, unknown>)) {
        const key = String(k || '').trim();
        if (!key || key.length > 160) continue;
        const val = String(v || '').trim();
        if (!val) {
          delete cfg.entityBindings[key];
        } else {
          const domId = normalizeDomainId(val);
          if (!domId) {
            res.status(400).json({ error: `无效的业务域标识：${val}` });
            return;
          }
          cfg.entityBindings[key] = domId;
        }
      }
    }

    state.domainConfig = cfg;
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'semantic_policy',
      targetId: 'domain:bindings',
      summary: '更新业务域表/实体绑定关系',
      after: {
        tableBindings: Object.keys(cfg.tableBindings).length,
        entityBindings: Object.keys(cfg.entityBindings).length,
      },
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({
      domainConfig: cfg,
      meta: getPolicyOntologyMeta(req.caller!.user, getEvoOptions(), cfg),
      tables: listDynamicOntologyTables(ONTOLOGY_TABLES, cfg),
    });
  });

  app.put('/api/domains/:id', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const cfg = normalizeDomainConfig(state.domainConfig);
    const targetLow = String(req.params.id || '').trim().toLowerCase();
    const target = cfg.domains.find((d) => d.id.toLowerCase() === targetLow);
    if (!target) {
      res.status(404).json({ error: '未找到该自定义业务域。' });
      return;
    }
    const label = String(req.body?.label ?? target.label).trim().slice(0, 80) || target.id;
    const description = String(req.body?.description ?? target.description ?? '').trim().slice(0, 240);
    target.label = label;
    if (description) target.description = description;
    else delete target.description;
    state.domainConfig = cfg;
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'semantic_policy',
      targetId: `domain:${target.id}`,
      summary: `更新业务域 ${target.id} 配置`,
      after: { label, description },
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({
      domainConfig: cfg,
      meta: getPolicyOntologyMeta(req.caller!.user, getEvoOptions(), cfg),
    });
  });

  app.delete('/api/domains/:id', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const cfg = normalizeDomainConfig(state.domainConfig);
    const targetLow = String(req.params.id || '').trim().toLowerCase();
    const nextDomains = cfg.domains.filter((d) => d.id.toLowerCase() !== targetLow);
    if (nextDomains.length === cfg.domains.length) {
      res.status(404).json({ error: '未找到该自定义业务域。' });
      return;
    }
    cfg.domains = nextDomains;
    for (const [k, v] of Object.entries(cfg.tableBindings)) {
      if (v.toLowerCase() === targetLow) delete cfg.tableBindings[k];
    }
    for (const [k, v] of Object.entries(cfg.entityBindings)) {
      if (v.toLowerCase() === targetLow) delete cfg.entityBindings[k];
    }
    for (const u of state.users) {
      const dm = u.semanticPolicies?.domains;
      if (!dm) continue;
      for (const k of Object.keys(dm)) {
        if (k.toLowerCase() === targetLow) delete dm[k];
      }
    }
    state.domainConfig = cfg;
    recordPolicyChange(state, req.caller!.user, {
      targetType: 'semantic_policy',
      targetId: `domain:${targetLow}`,
      summary: `删除业务域 ${targetLow} 并清理关联绑定与授权`,
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({
      domainConfig: cfg,
      meta: getPolicyOntologyMeta(req.caller!.user, getEvoOptions(), cfg),
      tables: listDynamicOntologyTables(ONTOLOGY_TABLES, cfg),
    });
  });

  app.get('/api/ontology/tables', requireAuth, (_req, res) => {
    try {
      const state = loadState();
      res.json({ tables: listDynamicOntologyTables(ONTOLOGY_TABLES, state.domainConfig) });
    } catch {
      res.json({ tables: ONTOLOGY_TABLES });
    }
  });

  app.post('/api/policies/reset', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    for (const seedUser of INITIAL_USERS) {
      const existing = state.users.find((u) => u.id === seedUser.id);
      if (existing) {
        existing.policies = seedUser.policies;
        existing.semanticPolicies = { domains: {}, entities: {}, relations: {} };
        existing.accountType = seedUser.accountType;
        existing.delegationUid = seedUser.delegationUid;
      }
    }
    state.simulatorOptions = { ...DEFAULT_SIMULATOR_OPTIONS };
    const policyVersion = recordPolicyChange(state, req.caller!.user, {
      targetType: 'rollback',
      targetId: 'policies_reset',
      summary: '重置所有示例用户权限与安全守卫选项至默认值',
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({
      users: state.users.map(sanitizeUser),
      options: state.simulatorOptions,
      policyVersion,
    });
  });

  app.get('/api/options', requireAuth, (_req, res) => {
    const state = loadState();
    res.json({ options: state.simulatorOptions });
  });

  app.put('/api/options', requireAuth, requireRole('admin'), (req, res) => {
    const state = loadState();
    const body = req.body || {};
    const prevOpts = { ...state.simulatorOptions };
    const rawDefCol = String(
      body.defaultUnconfiguredColumnPolicy ??
        state.simulatorOptions.defaultUnconfiguredColumnPolicy ??
        'deny'
    )
      .trim()
      .toLowerCase();
    const defaultUnconfiguredColumnPolicy =
      rawDefCol === 'allow' || rawDefCol === 'mask' || rawDefCol === 'deny'
        ? rawDefCol
        : 'deny';
    const next: SimulatorOptions = {
      enableMetadataPrefilter: Boolean(
        body.enableMetadataPrefilter ?? state.simulatorOptions.enableMetadataPrefilter
      ),
      blockSelectStar: Boolean(
        body.blockSelectStar ?? state.simulatorOptions.blockSelectStar
      ),
      disableSensitiveSamples: Boolean(
        body.disableSensitiveSamples ?? state.simulatorOptions.disableSensitiveSamples
      ),
      enableJdbcDelegation: Boolean(
        body.enableJdbcDelegation ?? state.simulatorOptions.enableJdbcDelegation
      ),
      enforceRlsPredicates: Boolean(
        body.enforceRlsPredicates ?? state.simulatorOptions.enforceRlsPredicates ?? true
      ),
      defaultUnconfiguredColumnPolicy,
      dataphinHost: String(body.dataphinHost || state.simulatorOptions.dataphinHost).trim(),
      tenantId: String(body.tenantId || state.simulatorOptions.tenantId).trim(),
      computeProject: String(
        body.computeProject || state.simulatorOptions.computeProject
      ).trim(),
    };
    state.simulatorOptions = next;
    const policyVersion = recordPolicyChange(state, req.caller!.user, {
      targetType: 'options',
      targetId: 'simulatorOptions',
      summary: `更新安全守卫开关（RLS=${next.enforceRlsPredicates}, 未配置字段=${next.defaultUnconfiguredColumnPolicy}, JDBC代理=${next.enableJdbcDelegation}）`,
      before: prevOpts,
      after: next,
    });
    saveState(state);
    sharedAboxCache.clear();
    res.json({ options: next, policyVersion });
  });

  // Ontology Catalog API — physically filters tables, columns, and sample values server-side
  app.get('/api/ontology/catalog', requireAuth, (req, res) => {
    const state = loadState();
    const targetUserId =
      req.caller!.user.role === 'admin' && typeof req.query.userId === 'string'
        ? req.query.userId
        : req.caller!.user.id;
    const targetUser =
      state.users.find((u) => u.id === targetUserId) || req.caller!.user;

    let allTables = ONTOLOGY_TABLES;
    try {
      allTables = listDynamicOntologyTables(ONTOLOGY_TABLES);
    } catch {
      allTables = ONTOLOGY_TABLES;
    }

    const catalog = allTables.filter((t) => {
      return isTableAllowedWithDomain(targetUser, t.fullName, t.id, t.domain, state.domainConfig).allowed;
    }).map((t) => {
      const policy = lookupTablePolicy(targetUser.policies, t.fullName, t.id);
      const visibleColumns = t.columns
        .filter((c) => targetUser.role === 'admin' || (policy?.columns[c.name] ?? 'allow') !== 'deny')
        .map((c) => {
          const access = targetUser.role === 'admin' ? 'allow' : policy?.columns[c.name] ?? 'allow';
          const stripSample =
            (state.simulatorOptions.disableSensitiveSamples && c.sensitive) ||
            !policy?.allowSampleValues ||
            access === 'mask';
          return {
            name: c.name,
            label: c.label,
            type: c.type,
            sensitive: c.sensitive,
            access,
            description: c.description,
            sampleValues: stripSample ? [] : c.sampleValues,
          };
        });

      const hiddenColumns =
        targetUser.role === 'admin'
          ? []
          : t.columns
              .filter((c) => (policy?.columns[c.name] ?? 'allow') === 'deny')
              .map((c) => c.name);

      return {
        id: t.id,
        fullName: t.fullName,
        displayName: t.displayName,
        domain: t.domain,
        description: t.description,
        terms: t.terms,
        columns: visibleColumns,
        hiddenColumnCount: hiddenColumns.length,
        rowRule: policy?.rowRule || null,
      };
    });

    res.json({
      effectiveUser: {
        id: targetUser.id,
        name: targetUser.name,
        delegationUid: targetUser.delegationUid,
        accountType: targetUser.accountType,
        role: targetUser.role,
      },
      tables: catalog,
    });
  });

  // Real MCP Q&A execution endpoint (server-enforced SSO/RBAC + SQL guard + HMAC proxy headers)
  app.post('/api/mcp/query', requireAuth, requireTokenScope('sql:execute'), (req, res) => {
    const state = loadState();
    const caller = req.caller!;

    // Only admin can simulate queries as another user; non-admin is strictly locked to self
    const requestedUserId =
      caller.user.role === 'admin' && typeof req.body?.simulateUserId === 'string'
        ? req.body.simulateUserId
        : caller.user.id;
    const effectiveUser =
      state.users.find((u) => u.id === requestedUserId) || caller.user;

    const question = String(req.body?.question || '').trim();
    const sql = String(req.body?.sql || '').trim();
    if (!sql) {
      res.status(400).json({ error: '缺少 SQL 查询语句。' });
      return;
    }

    const effectiveOptions: SimulatorOptions =
      caller.user.role === 'admin' && req.body?.options && typeof req.body.options === 'object'
        ? {
            ...state.simulatorOptions,
            enableMetadataPrefilter: Boolean(req.body.options.enableMetadataPrefilter),
            blockSelectStar: Boolean(req.body.options.blockSelectStar),
            disableSensitiveSamples: Boolean(req.body.options.disableSensitiveSamples),
            enableJdbcDelegation: Boolean(req.body.options.enableJdbcDelegation),
            dataphinHost: String(
              req.body.options.dataphinHost || state.simulatorOptions.dataphinHost
            ),
            tenantId: String(req.body.options.tenantId || state.simulatorOptions.tenantId),
            computeProject: String(
              req.body.options.computeProject || state.simulatorOptions.computeProject
            ),
          }
        : state.simulatorOptions;

    let queryTables = ONTOLOGY_TABLES;
    try {
      queryTables = listDynamicOntologyTables(ONTOLOGY_TABLES);
    } catch {
      queryTables = ONTOLOGY_TABLES;
    }

    const proxyHeaders = buildTrustedProxyHeaders(effectiveUser, {
      method: 'POST',
      path: '/api/evo/sql',
      body: JSON.stringify({ sql, question }),
    });
    const trace = evaluateMcpRequest({
      user: effectiveUser,
      authMethod: caller.authMethod,
      question: question || 'API / MCP 即席本体问答',
      sql,
      tables: queryTables,
      options: effectiveOptions,
    });
    trace.policyVersion = state.policyVersion || 'p0';

    const auditEntry: AuditLogEntry = {
      id: trace.id,
      timestamp: trace.timestamp || nowTimestamp(),
      userName: effectiveUser.name,
      delegationUid: effectiveUser.delegationUid,
      role: effectiveUser.role,
      authMethod: caller.authMethod,
      targetTables: trace.referencedTables,
      question: redactSensitiveText(trace.question, 500),
      sql: redactSensitiveText(trace.inputSql, 1000),
      delegationEnabled: trace.delegationEnabled,
      policyVersion: state.policyVersion || 'p0',
      decision: trace.decision,
      httpStatus: trace.httpStatus,
      returnedRows: trace.resultRows.length,
      summary: redactSensitiveText(trace.decisionReason, 500),
      isBaseline: false,
      trace,
    };
    state.auditLogs = [auditEntry, ...state.auditLogs].slice(0, 200);
    saveState(state);

    recordQueryTrajectory({
      sourceId: `mcp:${auditEntry.id}`,
      origin: 'mcp_query',
      role: effectiveUser.role,
      question: trace.question,
      sql: trace.inputSql,
      targetTables: trace.referencedTables,
      executionMode: process.env.AUTO_ONTOLOGY_BACKEND_URL ? 'external_proxy_ready' : 'local_policy_engine',
      decision: trace.decision,
      httpStatus: trace.httpStatus,
      returnedRows: trace.resultRows.length,
      maskedColumns: trace.maskedColumns,
      summary: trace.decisionReason,
    });

    res.status(trace.httpStatus).json({
      trace,
      signedProxyHeadersMasked: {
        ...proxyHeaders,
        'X-Proxy-Signature': `${proxyHeaders['X-Proxy-Signature'].slice(0, 12)}…（HMAC-SHA256 已签名）`,
      },
      executionMode: process.env.AUTO_ONTOLOGY_BACKEND_URL
        ? 'external_proxy_ready'
        : 'local_policy_engine',
    });
  });

  // Audit logs (admin sees all, others see own)
  app.get('/api/audit', requireAuth, (req, res) => {
    const state = loadState();
    const logs =
      req.caller!.user.role === 'admin'
        ? state.auditLogs
        : state.auditLogs.filter(
            (l) => l.delegationUid === req.caller!.user.delegationUid
          );
    res.json({ logs });
  });

  app.delete('/api/audit', requireAuth, requireRole('admin'), (_req, res) => {
    const state = loadState();
    state.auditLogs = [];
    saveState(state);
    res.json({ ok: true });
  });

  // --- EvoOntology HTTP MCP Gateway proxy (falls back to local workspace JSON when EVO_GATEWAY_URL is unset) ---
  const EVO_GATEWAY_URL = (process.env.EVO_GATEWAY_URL || '').trim().replace(/\/+$/, '');
  const getEvoOptions = () => {
    const state = loadState();
    return {
      hideDeniedColumns: state.simulatorOptions.enableMetadataPrefilter,
      disableSensitiveSamples: state.simulatorOptions.disableSensitiveSamples,
    };
  };

  const forwardToEvo = async (req: Request, res: Response, targetPath: string) => {
    if (!EVO_GATEWAY_URL) {
      res.status(503).json({
        error: 'EVO_GATEWAY_URL 未配置。请通过 evo-ontology-lite/docker-compose.yml 单容器启动或设置 EVO_GATEWAY_URL。',
      });
      return;
    }
    try {
      const bodyStr =
        req.method === 'GET' || req.method === 'HEAD' ? '' : JSON.stringify(req.body ?? {});
      const signedHeaders = buildTrustedProxyHeaders(req.caller!.user, {
        method: req.method,
        path: targetPath.split('?')[0],
        body: bodyStr,
      });
      const upstream = await fetch(`${EVO_GATEWAY_URL}${targetPath}`, {
        method: req.method,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          ...signedHeaders,
        },
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : bodyStr,
      });
      const text = await upstream.text();
      res.status(upstream.status).type(upstream.headers.get('content-type') || 'application/json').send(text);
    } catch {
      res.status(502).json({ error: '无法连接内部 EvoOntology 权限网关服务' });
    }
  };

  // User Q&A MCP (read-only ontology browsing/resolution + guarded SQL + permissions)
  app.post('/mcp', requireAuth, requireTokenScope('semantics:read'), async (req, res) => {
    if (EVO_GATEWAY_URL) {
      await forwardToEvo(req, res, '/mcp');
      return;
    }
    try {
      const state = loadState();
      const rpcRes = await handleUserMcpRpc(req.body, req.caller!.user, {
        hideDeniedColumns: state.simulatorOptions.enableMetadataPrefilter,
        disableSensitiveSamples: state.simulatorOptions.disableSensitiveSamples,
        blockSelectStar: state.simulatorOptions.blockSelectStar,
        authMethod: req.caller!.authMethod,
        enableJdbcDelegation: state.simulatorOptions.enableJdbcDelegation,
      });
      res.json(rpcRes);
    } catch (err) {
      res.status(500).json({
        jsonrpc: '2.0',
        id: req.body?.id ?? null,
        error: { code: -32603, message: (err as Error).message || 'MCP 服务异常' },
      });
    }
  });

  // Admin Ontology Governance & Self-Evolution MCP (strictly admin role only)
  app.post('/mcp/admin', requireAuth, requireRole('admin'), async (req, res) => {
    try {
      const rpcRes = await handleAdminMcpRpc(req.body, req.caller!.user);
      res.json(rpcRes);
    } catch (err) {
      res.status(500).json({
        jsonrpc: '2.0',
        id: req.body?.id ?? null,
        error: { code: -32603, message: (err as Error).message || '管理员 MCP 服务异常' },
      });
    }
  });

  app.get('/api/evo/manifest', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      res.json(getLocalManifest(req.caller!.user, getEvoOptions()));
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get('/api/evo/workspace', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const version = typeof req.query.version === 'string' ? req.query.version : undefined;
      res.json(getLocalWorkspaceSnapshot(req.caller!.user, getEvoOptions(), version));
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/browse', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        query?: string;
        kind?: string;
        limit?: number;
        version?: string;
      };
      res.json(
        browseLocalSemantics(String(body.query || ''), req.caller!.user, getEvoOptions(), {
          kind: body.kind,
          limit: body.limit,
          version: body.version,
        })
      );
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/resolve', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        mentions?: string[];
        context?: string;
        version?: string;
      };
      const mentions = Array.isArray(body.mentions) ? body.mentions.map(String) : [];
      res.json(
        resolveLocalSemantics(mentions, req.caller!.user, getEvoOptions(), {
          context: body.context,
          version: body.version,
        })
      );
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/consistency', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as { version?: string };
      res.json(
        checkLocalConsistency(
          req.caller!.user,
          getEvoOptions(),
          typeof body.version === 'string' && body.version.trim()
            ? body.version.trim()
            : undefined
        )
      );
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/paths', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        source?: string;
        target?: string;
        max_hops?: number;
        maxHops?: number;
        version?: string;
      };
      const source = String(body.source || '').trim();
      const target = String(body.target || '').trim();
      if (!source || !target) {
        res.status(400).json({ error: 'source 与 target 参数不能为空' });
        return;
      }
      const maxHops = Number(body.maxHops ?? body.max_hops ?? 4);
      res.json(
        findLocalOntologyPaths(
          source,
          target,
          req.caller!.user,
          getEvoOptions(),
          maxHops,
          typeof body.version === 'string' && body.version.trim()
            ? body.version.trim()
            : undefined
        )
      );
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/reason', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        query?: string;
        source?: string;
        target?: string;
        facts?: string[] | Record<string, unknown>;
        includeConsistency?: boolean;
        include_consistency?: boolean;
        maxHops?: number;
        max_hops?: number;
        version?: string;
      };
      res.json(
        reasonLocalOntology(String(body.query || ''), req.caller!.user, getEvoOptions(), {
          source: typeof body.source === 'string' && body.source.trim() ? body.source.trim() : undefined,
          target: typeof body.target === 'string' && body.target.trim() ? body.target.trim() : undefined,
          facts:
            Array.isArray(body.facts) || (body.facts && typeof body.facts === 'object')
              ? body.facts
              : undefined,
          includeConsistency:
            body.includeConsistency !== undefined
              ? body.includeConsistency
              : body.include_consistency !== false,
          maxHops: Number(body.maxHops ?? body.max_hops ?? 4),
          version:
            typeof body.version === 'string' && body.version.trim()
              ? body.version.trim()
              : undefined,
        })
      );
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/construct', requireAuth, (req, res) => {
    const body = (req.body || {}) as {
      schema_bundle?: RawSchemaBundleInput;
      mode?: 'dry_run' | 'propose' | 'commit';
      source_name?: string;
      min_confidence?: number;
    };
    const mode = body.mode === 'commit' || body.mode === 'dry_run' ? body.mode : 'propose';
    if (mode === 'commit' && (req.caller!.user.role !== 'admin' || req.caller!.isApiToken)) {
      res.status(403).json({ error: '仅管理员登录会话允许直接 commit 本体构建结果（v0）。' });
      return;
    }
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    if (!body.schema_bundle || typeof body.schema_bundle !== 'object') {
      res.status(400).json({ error: 'schema_bundle 参数不能为空' });
      return;
    }
    try {
      const built = buildLocalFromSchema(body.schema_bundle, req.caller!.user, {
        mode,
        sourceName:
          typeof body.source_name === 'string' && body.source_name.trim()
            ? body.source_name.trim()
            : undefined,
        minConfidence:
          body.min_confidence !== undefined ? Number(body.min_confidence) : undefined,
      });
      if (mode === 'commit') {
        sharedAboxCache.clear();
      }
      res.json(built);
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 400;
      res.status(status).json({ error: (err as Error).message });
    }
  });

  app.post('/api/evo/assistant', requireAuth, requireTokenScope('semantics:read'), async (req, res) => {
    try {
      const body = (req.body || {}) as {
        mode?: 'auto' | 'build' | 'optimize';
        version?: string;
        documentName?: string;
        documentText?: string;
        messages?: { role?: string; content?: string }[];
      };

      const mode =
        body.mode === 'build' || body.mode === 'optimize' ? body.mode : 'auto';
      const documentText =
        typeof body.documentText === 'string'
          ? body.documentText.slice(0, 120_000)
          : undefined;
      const documentName =
        typeof body.documentName === 'string'
          ? body.documentName.replace(/[\r\n]/g, '').slice(0, 120)
          : undefined;

      const rawMessages = Array.isArray(body.messages) ? body.messages : [];
      const messages: OntologyAssistantMessage[] = rawMessages
        .filter(
          (m) =>
            m &&
            (m.role === 'user' || m.role === 'assistant') &&
            typeof m.content === 'string' &&
            m.content.trim().length > 0
        )
        .slice(-12)
        .map((m) => ({
          role: m.role as 'user' | 'assistant',
          content: String(m.content).slice(0, 6000),
        }));

      if (messages.length === 0 && !documentText?.trim()) {
        res.status(400).json({ error: '请输入对话内容或上传/粘贴需求文档。' });
        return;
      }

      if (messages.length === 0 && documentText?.trim()) {
        messages.push({
          role: 'user',
          content: `请基于附带的需求文档「${documentName || '未命名文档'}」分析并构建本体（术语、映射、关系、约束）。`,
        });
      }

      const snap = getLocalWorkspaceSnapshot(
        req.caller!.user,
        getEvoOptions(),
        typeof body.version === 'string' && body.version.trim()
          ? body.version.trim()
          : undefined
      );

      const result = await runOntologyAssistant({
        mode,
        ontologyVersion: snap.version,
        records: {
          terms: snap.terms,
          mappings: snap.mappings,
          relations: snap.relations,
          constraints: snap.constraints,
        },
        messages,
        documentName,
        documentText,
        isFilteredView: req.caller!.user.role !== 'admin',
        hiddenItemsCount: snap.hidden_items_for_caller || 0,
      });

      res.json(result);
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 500;
      res.status(status).json({ error: (err as Error).message || '本体 AI 助手执行失败。' });
    }
  });

  app.post('/api/evo/assistant/apply', requireAuth, (req, res) => {
    const appendAssistantAudit = (entry: {
      mode: 'propose' | 'publish';
      decision: 'allow' | 'deny' | 'filtered';
      httpStatus: 200 | 403;
      summary: string;
      count: number;
      baseVersion?: string;
    }) => {
      try {
        const state = loadState();
        state.auditLogs = [
          {
            id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
            userName: req.caller!.user.name,
            delegationUid: req.caller!.user.delegationUid,
            role: req.caller!.user.role,
            authMethod: req.caller!.authMethod,
            targetTables: ['ontology_workspace'],
            question: `本体 AI 助手 ${entry.mode === 'publish' ? '直接发布' : '提交提案'}（${entry.count} 条${entry.baseVersion ? ` · 基线 ${entry.baseVersion}` : ''}）`,
            sql: '',
            delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
            policyVersion: state.policyVersion || 'p0',
            decision: entry.decision,
            httpStatus: entry.httpStatus,
            returnedRows: entry.count,
            summary: entry.summary,
            isBaseline: false,
          },
          ...state.auditLogs,
        ].slice(0, 200);
        saveState(state);
      } catch {
        // Do not fail assistant apply if audit write fails
      }
    };

    try {
      const body = (req.body || {}) as {
        mode?: 'propose' | 'publish';
        baseVersion?: string;
        changes?: {
          family?: string;
          operation?: string;
          record?: Record<string, unknown>;
          reason?: string;
        }[];
      };
      const mode = body.mode === 'publish' ? 'publish' : 'propose';
      const baseVersion =
        typeof body.baseVersion === 'string' && body.baseVersion.trim()
          ? body.baseVersion.trim()
          : undefined;
      if (mode === 'publish' && (req.caller!.user.role !== 'admin' || req.caller!.isApiToken)) {
        appendAssistantAudit({
          mode,
          decision: 'deny',
          httpStatus: 403,
          count: 0,
          baseVersion,
          summary: '非管理员会话尝试直接发布 AI 助手本体变更，已拦截',
        });
        res.status(403).json({ error: '仅管理员登录会话允许直接发布新版本。' });
        return;
      }
      if (req.caller!.isApiToken && mode === 'propose') {
        const scopes = req.caller!.tokenScopes || [];
        if (!scopes.includes('ontology:propose')) {
          appendAssistantAudit({
            mode,
            decision: 'deny',
            httpStatus: 403,
            count: 0,
            baseVersion,
            summary: 'API Token 缺少 ontology:propose 权限范围',
          });
          res.status(403).json({ error: '当前 API Token 缺少 ontology:propose 权限范围。' });
          return;
        }
      }

      const rawChanges = Array.isArray(body.changes) ? body.changes.slice(0, 60) : [];
      if (rawChanges.length === 0) {
        res.status(400).json({ error: '请至少选择一条本体变更。' });
        return;
      }

      const validFamilies = new Set(['terms', 'mappings', 'relations', 'constraints']);
      const normalized = rawChanges.map((item) => {
        const family = String(item?.family || '') as
          | 'terms'
          | 'mappings'
          | 'relations'
          | 'constraints';
        const operation: 'upsert' | 'delete' =
          item?.operation === 'delete' ? 'delete' : 'upsert';
        const record =
          item?.record && typeof item.record === 'object' && !Array.isArray(item.record)
            ? item.record
            : null;
        if (!validFamilies.has(family) || !record || !String(record.id || '').trim()) {
          throw new Error('存在非法的本体变更项（family 或 record.id 无效）。');
        }
        return {
          family,
          operation,
          record,
          reason: String(item?.reason || '本体 AI 助手建议').slice(0, 400),
        };
      });

      // Enforce hard privacy/security constraint anti-weakening gate for both propose & publish
      const currentRaw = exportRawVersion();
      const protectedIds = collectProtectedConstraintIds(currentRaw);
      const running = {
        terms: [...currentRaw.terms],
        mappings: [...currentRaw.mappings],
        relations: [...currentRaw.relations],
        constraints: [...currentRaw.constraints],
      };
      for (const c of normalized) {
        const gate = validateEvolutionCandidate(
          { family: c.family, operation: c.operation, record: c.record },
          running,
          protectedIds
        );
        if (!gate.passed) {
          const msg = `验证/安全门未通过（${c.family}:${String(c.record.id)}）：${gate.blockers.join('；')}`;
          appendAssistantAudit({
            mode,
            decision: 'deny',
            httpStatus: 403,
            count: normalized.length,
            baseVersion,
            summary: msg,
          });
          res.status(400).json({ error: msg });
          return;
        }
        const rid = String(c.record.id || '');
        const list = running[c.family].filter((x) => String(x.id || '') !== rid);
        if (c.operation === 'upsert') list.push(c.record);
        running[c.family] = list;
      }

      if (mode === 'propose') {
        const proposals = normalized.map((c) => stageLocalProposal(req.caller!.user, c));
        appendAssistantAudit({
          mode: 'propose',
          decision: 'filtered',
          httpStatus: 200,
          count: proposals.length,
          baseVersion,
          summary: `AI 助手提交 ${proposals.length} 条演进提案至待审队列`,
        });
        res.json({ mode: 'propose', proposals, published_version: null });
        return;
      }

      // Single atomic version commit covering both upserts and deletes with optimistic baseVersion check
      const committed = commitLocalChangesAtomic(
        normalized,
        req.caller!.user.delegationUid,
        { baseVersion }
      );
      sharedAboxCache.clear();
      appendAssistantAudit({
        mode: 'publish',
        decision: 'allow',
        httpStatus: 200,
        count: committed.applied_count,
        baseVersion: committed.base_version,
        summary: `AI 助手原子发布新版本 ${committed.published_version}（共应用 ${committed.applied_count} 条变更）`,
      });

      res.json({
        mode: 'publish',
        applied_count: committed.applied_count,
        published_version: committed.published_version,
      });
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 400;
      const errMsg = (err as Error).message || '应用本体变更失败。';
      appendAssistantAudit({
        mode: (req.body as { mode?: string })?.mode === 'publish' ? 'publish' : 'propose',
        decision: 'deny',
        httpStatus: status === 403 ? 403 : 200,
        count: 0,
        summary: errMsg,
      });
      res.status(status).json({ error: errMsg });
    }
  });

  app.get('/api/evo/metrics', requireAuth, requireTokenScope('metrics:read'), (req, res) => {
    try {
      res.json(listAuthorizedMetrics(req.caller!.user, getEvoOptions()));
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '读取指标列表失败。' });
    }
  });

  app.post('/api/evo/metrics/query', requireAuth, requireTokenScope('metrics:read'), async (req, res) => {
    try {
      const state = loadState();
      const opts = getEvoOptions();
      const result = await executeDeterministicMetricQuery(
        (req.body || {}) as MetricQueryInput,
        req.caller!.user,
        {
          hideDeniedColumns: opts.hideDeniedColumns,
          disableSensitiveSamples: opts.disableSensitiveSamples,
          blockSelectStar: state.simulatorOptions.blockSelectStar,
          authMethod: req.caller!.authMethod,
          enableJdbcDelegation: state.simulatorOptions.enableJdbcDelegation,
        }
      );
      res.json(result);
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 500;
      res.status(status).json({ error: (err as Error).message || '指标查询失败。' });
    }
  });

  app.get('/api/evo/evolution/proposals', requireAuth, requireRole('admin'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    res.json({ data: listLocalProposals() });
  });

  app.post('/api/evo/evolution/propose', requireAuth, requireTokenScope('ontology:propose'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        family: string;
        operation: string;
        record: Record<string, unknown>;
        reason?: string;
      };
      const proposal = stageLocalProposal(req.caller!.user, body);
      res.json({ data: proposal });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  app.post(
    '/api/evo/evolution/publish/:proposalId',
    requireAuth,
    requireRole('admin'),
    (req, res) => {
      if (EVO_GATEWAY_URL) {
        void forwardToEvo(req, res, req.originalUrl);
        return;
      }
      try {
        const body = (req.body || {}) as { enforceEvalGate?: boolean };
        const proposal = publishLocalProposal(
          req.params.proposalId,
          req.caller!.user.delegationUid,
          { enforceEvalGate: Boolean(body.enforceEvalGate) }
        );
        sharedAboxCache.clear();
        res.json({ data: proposal });
      } catch (err) {
        const status = (err as Error & { status?: number }).status || 400;
        res.status(status).json({ error: (err as Error).message });
      }
    }
  );

  app.post(
    '/api/evo/evolution/reject/:proposalId',
    requireAuth,
    requireRole('admin'),
    (req, res) => {
      if (EVO_GATEWAY_URL) {
        void forwardToEvo(req, res, req.originalUrl);
        return;
      }
      try {
        const proposal = rejectLocalProposal(
          req.params.proposalId,
          req.caller!.user.delegationUid
        );
        res.json({ data: proposal });
      } catch (err) {
        const status = (err as Error & { status?: number }).status || 400;
        res.status(status).json({ error: (err as Error).message });
      }
    }
  );

  // --- Offline Trajectory-Driven Multi-Round Self-Evolution (admin only) ---
  app.get('/api/evo/trajectories', requireAuth, requireRole('admin'), (_req, res) => {
    try {
      res.json(computeTrajectoryStats());
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || '读取查询轨迹失败。' });
    }
  });

  app.post('/api/evo/trajectories/sync-audit', requireAuth, requireRole('admin'), (_req, res) => {
    try {
      const state = loadState();
      const result = syncTrajectoriesFromAuditLogs(state.auditLogs);
      res.json({ ...result, stats: computeTrajectoryStats() });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || '同步审计轨迹失败。' });
    }
  });

  app.post('/api/evo/trajectories/import', requireAuth, requireRole('admin'), (req, res) => {
    try {
      const content = String(req.body?.content || '');
      const result = importExternalTrajectories(content);
      res.json({ ...result, stats: computeTrajectoryStats() });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '导入轨迹文件失败。' });
    }
  });

  app.delete('/api/evo/trajectories', requireAuth, requireRole('admin'), (_req, res) => {
    try {
      clearTrajectories();
      res.json({ ok: true, stats: computeTrajectoryStats() });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || '清空轨迹失败。' });
    }
  });

  app.get('/api/evo/evolution/runs', requireAuth, requireRole('admin'), (_req, res) => {
    try {
      res.json({ runs: listEvolutionRuns() });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message || '读取自进化历史失败。' });
    }
  });

  app.post('/api/evo/evolution/run', requireAuth, requireRole('admin'), async (req, res) => {
    try {
      const body = (req.body || {}) as {
        rounds?: number;
        minConfidence?: number;
        maxTrajectories?: number;
        mode?: 'stage_proposals' | 'auto_publish';
      };
      const run = await runOfflineEvolutionLoop({
        adminUser: req.caller!.user,
        rounds: Number(body.rounds || 2),
        minConfidence: Number(body.minConfidence ?? 0.7),
        maxTrajectories: Number(body.maxTrajectories || 40),
        mode: body.mode === 'auto_publish' ? 'auto_publish' : 'stage_proposals',
      });
      res.json({ run });
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 500;
      res.status(status).json({ error: (err as Error).message || '离线自进化执行失败。' });
    }
  });

  app.post(
    '/api/evo/evolution/propose-from-trajectories',
    requireAuth,
    requireRole('admin'),
    (req, res) => {
      if (EVO_GATEWAY_URL) {
        void forwardToEvo(req, res, req.originalUrl);
        return;
      }
      try {
        const body = (req.body || {}) as {
          minOccurrences?: number;
          min_occurrences?: number;
          stage?: boolean;
        };
        const minOcc = Number(body.minOccurrences ?? body.min_occurrences ?? 2);
        const result = proposeLocalFromTrajectories(
          req.caller!.user,
          loadTrajectories(),
          minOcc,
          body.stage !== false
        );
        res.json(result);
      } catch (err) {
        const status = (err as Error & { status?: number }).status || 400;
        res.status(status).json({ error: (err as Error).message || '轨迹规则挖掘失败。' });
      }
    }
  );

  app.post(
    '/api/evo/versions/:version/activate',
    requireAuth,
    requireRole('admin'),
    (req, res) => {
      if (EVO_GATEWAY_URL) {
        void forwardToEvo(req, res, req.originalUrl);
        return;
      }
      try {
        const result = switchLocalActiveVersion(
          req.params.version,
          req.caller!.user.delegationUid
        );
        sharedAboxCache.clear();
        sharedAboxCache.clear();
        try {
          const state = loadState();
          const auditEntry: AuditLogEntry = {
            id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
            userName: req.caller!.user.name,
            delegationUid: req.caller!.user.delegationUid,
            role: req.caller!.user.role,
            authMethod: req.caller!.authMethod,
            targetTables: [],
            question: `切换/回滚本体版本：${result.previous_version} → ${result.active_version}`,
            sql: '',
            delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
            decision: 'allow',
            httpStatus: 200,
            returnedRows: 0,
            summary: `VERSION_ROLLBACK ${result.previous_version} -> ${result.active_version}`,
            isBaseline: false,
          };
          state.auditLogs = [auditEntry, ...state.auditLogs].slice(0, 200);
          saveState(state);
        } catch {
          // keep version switch result if audit append fails
        }
        res.json(result);
      } catch (err) {
        const status = (err as Error & { status?: number }).status || 400;
        res.status(status).json({ error: (err as Error).message || '切换本体版本失败。' });
      }
    }
  );

  app.get('/api/evo/versions/diff', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    const base = typeof req.query.base === 'string' ? req.query.base.trim() : '';
    const target = typeof req.query.target === 'string' ? req.query.target.trim() : '';
    if (!base || !target) {
      res.status(400).json({ error: '请提供 base 和 target 版本号。' });
      return;
    }
    try {
      const diff = diffLocalVersions(base, target, req.caller!.user, getEvoOptions());
      res.json(diff);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '版本对比失败。' });
    }
  });

  app.get('/api/evo/impact', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    const allowedFamilies = new Set<ImpactFamily>(['terms', 'mappings', 'relations', 'constraints']);
    const family = String(req.query.family || 'terms').trim() as ImpactFamily;
    const id = String(req.query.id || '').trim();
    const version = typeof req.query.version === 'string' ? req.query.version.trim() : undefined;
    if (!allowedFamilies.has(family)) {
      res.status(400).json({ error: '非法的本体家族参数 family。' });
      return;
    }
    if (!id) {
      res.status(400).json({ error: '请提供要分析的本体节点 id。' });
      return;
    }
    try {
      const report = analyzeLocalImpact(
        family,
        id,
        req.caller!.user,
        getEvoOptions(),
        version || undefined
      );
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '影响面分析失败。' });
    }
  });

  app.get('/api/evo/synonyms', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    res.json(getLocalSynonyms());
  });

  app.put('/api/evo/synonyms', requireAuth, requireRole('admin'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    const body = (req.body || {}) as { custom?: unknown };
    if (!Array.isArray(body.custom)) {
      res.status(400).json({ error: 'custom 必须为同义词数组列表。' });
      return;
    }
    const groups = body.custom
      .filter((g): g is unknown[] => Array.isArray(g))
      .map((g) => g.map(String));
    res.json(updateLocalSynonyms(groups));
  });

  // Lightweight OBDA: mapping-driven object-level ABox on-demand projection + policy-bound cache
  app.post('/api/evo/abox/project', requireAuth, requireTokenScope('semantics:read'), async (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as AboxProjectRequest & { execute?: boolean; version?: string };
      if (!body.objectId || typeof body.objectId !== 'string') {
        res.status(400).json({ error: '请提供目标业务对象 objectId。' });
        return;
      }
      const user = req.caller!.user;
      const state = loadState();
      const policyVersion = state.policyVersion || 'p0';
      const snap = getLocalWorkspaceSnapshot(user, getEvoOptions(), body.version);
      const rawVersion = exportRawVersion(snap.version);
      const budget = clampQueryBudget(body.budget);
      const compiled = compileObjectProjection(
        {
          terms: snap.terms,
          mappings: snap.mappings,
          relations: snap.relations,
          constraints: snap.constraints,
        },
        {
          objectId: body.objectId,
          properties: body.properties,
          filters: body.filters,
          traverse: body.traverse,
          aggregates: body.aggregates,
          groupBy: body.groupBy,
          orderBy: body.orderBy,
          limit: body.limit,
          budget,
          dialect: body.dialect || 'postgres',
        },
        { rawConstraints: rawVersion.constraints }
      );

      const { key: cacheKey, scope: cacheScope } = buildPolicyBoundCacheKey({
        userId: user.id,
        role: user.role,
        policyVersion,
        ontologyVersion: snap.version,
        requestPayload: {
          objectId: body.objectId,
          properties: body.properties || [],
          filters: body.filters || [],
          traverse: body.traverse || [],
          aggregates: body.aggregates || [],
          groupBy: body.groupBy || [],
          orderBy: body.orderBy || [],
          limit: compiled.limit,
          dialect: compiled.dialect,
        },
      });

      const shouldExecute = Boolean(body.execute);
      if (shouldExecute && isPgEnvConfigured()) {
        const cached = sharedAboxCache.get(cacheKey);
        if (cached) {
          res.json({
            ...(cached as Record<string, unknown>),
            cache: { hit: true, scope: cacheScope, policy_version: policyVersion, ontology_version: snap.version },
          });
          return;
        }
        const execResult = await executeGuardedPostgresQuery(compiled.guardSql, user, {
          blockSelectStar: state.simulatorOptions.blockSelectStar,
          maxRows: compiled.limit,
          enforceRlsPredicates: state.simulatorOptions.enforceRlsPredicates ?? true,
          defaultUnconfiguredColumnPolicy: state.simulatorOptions.defaultUnconfiguredColumnPolicy ?? 'deny',
          baseParams: compiled.guardParams,
          trustedConstraints: compiled.appliedConstraints,
        });
        const payload = {
          mode: 'execute',
          dry_run: false,
          version: snap.version,
          policy_version: policyVersion,
          projection: compiled,
          result: execResult,
        };
        sharedAboxCache.set(cacheKey, payload, {
          policyVersion,
          ontologyVersion: snap.version,
          ttlMs: budget.ttlMs,
        });
        res.json({
          ...payload,
          cache: { hit: false, scope: cacheScope, policy_version: policyVersion, ontology_version: snap.version },
        });
        return;
      }

      res.json({
        mode: 'compile',
        dry_run: true,
        version: snap.version,
        policy_version: policyVersion,
        projection: compiled,
        cache: {
          hit: false,
          scope: cacheScope,
          policy_version: policyVersion,
          ontology_version: snap.version,
          stats: sharedAboxCache.stats(),
        },
        note: shouldExecute && !isPgEnvConfigured()
          ? '未配置 PG_ONTOLOGY_URL，已返回参数化只读投影计划（dry_run）。'
          : undefined,
      });
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 400;
      res.status(status).json({ error: (err as Error).message || 'ABox 投影编译失败。' });
    }
  });

  app.get('/api/evo/abox/cache/stats', requireAuth, requireRole('admin'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    const state = loadState();
    res.json({
      policy_version: state.policyVersion || 'p0',
      stats: sharedAboxCache.stats(),
    });
  });

  app.get('/api/evo/eval/cases', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    res.json({ cases: listLocalEvalCases() });
  });

  app.post('/api/evo/eval/cases', requireAuth, requireRole('admin'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        question?: string;
        expectedTerms?: string[];
        expectedConstraints?: string[];
        pathSource?: string;
        pathTarget?: string;
        expectMetricFilter?: string;
        expectMaskedColumn?: string;
        expectDerivedFormula?: string;
      };
      const created = createLocalEvalCase({
        question: String(body.question || ''),
        expectedTerms: Array.isArray(body.expectedTerms) ? body.expectedTerms.map(String) : [],
        expectedConstraints: Array.isArray(body.expectedConstraints)
          ? body.expectedConstraints.map(String)
          : undefined,
        pathSource: typeof body.pathSource === 'string' ? body.pathSource : undefined,
        pathTarget: typeof body.pathTarget === 'string' ? body.pathTarget : undefined,
        expectMetricFilter: typeof body.expectMetricFilter === 'string' ? body.expectMetricFilter : undefined,
        expectMaskedColumn: typeof body.expectMaskedColumn === 'string' ? body.expectMaskedColumn : undefined,
        expectDerivedFormula: typeof body.expectDerivedFormula === 'string' ? body.expectDerivedFormula : undefined,
      });
      res.status(201).json({ case: created });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '新增评估用例失败。' });
    }
  });

  app.delete('/api/evo/eval/cases/:id', requireAuth, requireRole('admin'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    const ok = removeLocalEvalCase(String(req.params.id || ''));
    if (!ok) {
      res.status(404).json({ error: '未找到指定评估用例。' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/evo/eval/run', requireAuth, requireTokenScope('semantics:read'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as { targetVersion?: string; baseVersion?: string };
      const report = runLocalEvalRegression(
        req.caller!.user,
        getEvoOptions(),
        typeof body.targetVersion === 'string' && body.targetVersion.trim()
          ? body.targetVersion.trim()
          : undefined,
        typeof body.baseVersion === 'string' && body.baseVersion.trim()
          ? body.baseVersion.trim()
          : undefined
      );
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '回归评估执行失败。' });
    }
  });

  app.get('/api/evo/introspect/postgres/status', requireAuth, requireRole('admin'), (_req, res) => {
    res.json({
      envConfigured: isPgEnvConfigured(),
      mode: EVO_GATEWAY_URL ? 'evo_gateway_node_pg' : 'local_workspace',
    });
  });

  app.post('/api/evo/introspect/postgres', requireAuth, requireRole('admin'), async (req, res) => {
    try {
      const body = (req.body || {}) as PgIntrospectInput & {
        commit?: boolean;
        enrichWithAi?: boolean;
      };
      const bundle = await introspectPostgresSchema(body);
      let aiEnriched = false;
      let aiWarning: string | undefined;
      if (body.enrichWithAi && bundle.terms.length > 0) {
        if (!isLlmConfigured()) {
          aiWarning = '尚未配置并启用大模型接口，已跳过 AI 语义补全并按数据库原结构处理。';
        } else {
          try {
            bundle.terms = await enrichIntrospectedTerms(bundle.terms);
            aiEnriched = true;
          } catch (aiErr) {
            aiWarning = `AI 语义补全未完成，已按数据库原结构处理：${(aiErr as Error).message}`;
          }
        }
      }
      const committed =
        body.commit && bundle.tables_scanned > 0
          ? commitLocalBundle(bundle, req.caller!.user.delegationUid)
          : null;
      if (committed) sharedAboxCache.clear();
      res.json({ bundle, committed, aiEnriched, aiWarning });
    } catch (err) {
      const message = (err as Error).message || 'PostgreSQL 探查失败。';
      const status = (err as Error & { status?: number }).status;
      const isUserError =
        message.includes('请填写') ||
        message.includes('非法') ||
        message.includes('端口') ||
        message.includes('不允许连接') ||
        message.includes('PG_ONTOLOGY_URL');
      res.status(status || (isUserError ? 400 : 502)).json({ error: message });
    }
  });

  // External ontology import (EvoOntology JSON / JSON-LD / OWL Turtle / YAML / dbt / OpenAPI / CSV)
  app.post('/api/evo/import', requireAuth, requireRole('admin'), (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const body = (req.body || {}) as {
        content?: string;
        format?: ExternalOntologyFormat;
        commit?: boolean;
      };
      const parsed = parseExternalOntology(String(body.content || ''), body.format || 'auto');
      const totalItems =
        parsed.terms.length +
        parsed.mappings.length +
        parsed.relations.length +
        parsed.constraints.length;
      const committed =
        body.commit && totalItems > 0
          ? commitLocalBundle(parsed, req.caller!.user.delegationUid)
          : null;
      if (committed) sharedAboxCache.clear();
      res.json({ bundle: parsed, committed });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '外部本体解析失败。' });
    }
  });

  // Export active or specified ontology version as downloadable JSON
  app.get('/api/evo/export', requireAuth, (req, res) => {
    if (EVO_GATEWAY_URL) {
      void forwardToEvo(req, res, req.originalUrl);
      return;
    }
    try {
      const version = typeof req.query.version === 'string' ? req.query.version : undefined;
      const exported = exportRawVersion(version);
      if (req.caller!.user.role !== 'admin') {
        // Non-admin callers only export their RBAC-filtered view
        const filtered = getLocalWorkspaceSnapshot(req.caller!.user, getEvoOptions(), version);
        res.json({
          version: filtered.version,
          terms: filtered.terms,
          mappings: filtered.mappings,
          relations: filtered.relations,
          constraints: filtered.constraints,
          evidence: filtered.evidence,
        });
        return;
      }
      res.json(exported);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '导出失败。' });
    }
  });

  // --- OpenAI-compatible LLM configuration & connectivity test (admin only) ---
  app.get('/api/llm/config', requireAuth, requireRole('admin'), (_req, res) => {
    res.json(getPublicLlmConfig());
  });

  app.put('/api/llm/config', requireAuth, requireRole('admin'), (req, res) => {
    try {
      const body = (req.body || {}) as {
        enabled?: boolean;
        baseUrl?: string;
        model?: string;
        apiKey?: string;
        clearApiKey?: boolean;
        timeoutSec?: number;
        temperature?: number;
      };
      const state = loadState();
      const rawBaseUrl = typeof body.baseUrl === 'string' ? body.baseUrl.trim() : state.llmConfig.baseUrl;
      const model = typeof body.model === 'string' ? body.model.trim() : state.llmConfig.model;
      const enabled = typeof body.enabled === 'boolean' ? body.enabled : state.llmConfig.enabled;
      const timeoutSec = Math.max(5, Math.min(Number(body.timeoutSec ?? state.llmConfig.timeoutSec ?? 30) || 30, 300));
      const temperature = Math.max(0, Math.min(Number(body.temperature ?? state.llmConfig.temperature ?? 0.1), 2));

      const validatedBaseUrl = rawBaseUrl ? validateLlmBaseUrl(rawBaseUrl) : '';
      if (enabled && (!validatedBaseUrl || !model)) {
        res.status(400).json({ error: '启用大模型前请同时填写 Base URL 和模型名称。' });
        return;
      }

      let nextApiKey = state.llmConfig.apiKey;
      if (body.clearApiKey) {
        nextApiKey = '';
      } else if (typeof body.apiKey === 'string' && body.apiKey.trim()) {
        nextApiKey = body.apiKey.trim();
      }

      state.llmConfig = {
        enabled,
        baseUrl: validatedBaseUrl,
        model,
        apiKey: nextApiKey,
        timeoutSec,
        temperature: Number.isFinite(temperature) ? temperature : 0.1,
        updatedAt: new Date().toISOString(),
      };
      saveState(state);
      res.json(getPublicLlmConfig());
    } catch (err) {
      res.status(400).json({ error: (err as Error).message || '大模型配置校验失败。' });
    }
  });

  app.post('/api/llm/test', requireAuth, requireRole('admin'), async (req, res) => {
    try {
      const body = (req.body || {}) as {
        baseUrl?: string;
        model?: string;
        apiKey?: string;
        timeoutSec?: number;
      };
      const result = await testLlmConnection(body);
      res.json(result);
    } catch (err) {
      const status = (err as Error & { status?: number }).status;
      const msg = (err as Error).message || '大模型连通性测试失败。';
      const isInputErr =
        msg.includes('请填写') ||
        msg.includes('格式非法') ||
        msg.includes('仅支持') ||
        msg.includes('不允许');
      res.status(status || (isInputErr ? 400 : 502)).json({ ok: false, error: msg });
    }
  });

  // Ontology-grounded AI Q&A status & execution
  app.get('/api/ai/status', requireAuth, (_req, res) => {
    const eff = resolveEffectiveLlmConfig();
    res.json({
      llmConfigured: isLlmConfigured(),
      pgConfigured: isPgEnvConfigured(),
      model: getActiveLlmModelLabel(),
      source: eff.source,
    });
  });

  // Bounded in-memory exact cache for /api/ai/ask so identical questions under the same
  // user, RBAC policy, ontology snapshot, and LLM model return consistent replies.
  const AI_ASK_CACHE_TTL_MS = 10 * 60 * 1000;
  const AI_ASK_CACHE_MAX = 200;
  const aiAskCache = new Map<string, { expiresAt: number; payload: Record<string, unknown> }>();

  const setAiAskCache = (key: string, payload: Record<string, unknown>) => {
    if (aiAskCache.has(key)) {
      aiAskCache.delete(key);
    } else if (aiAskCache.size >= AI_ASK_CACHE_MAX) {
      const oldestKey = aiAskCache.keys().next().value;
      if (oldestKey) aiAskCache.delete(oldestKey);
    }
    aiAskCache.set(key, { expiresAt: Date.now() + AI_ASK_CACHE_TTL_MS, payload });
  };

  app.post('/api/ai/ask', requireAuth, requireTokenScope('semantics:read', 'sql:execute'), async (req, res) => {
    const question = String(req.body?.question || '').trim();
    if (!question) {
      res.status(400).json({ error: '请输入要查询的业务问题。' });
      return;
    }

    const caller = req.caller!.user;
    const state = loadState();
    const evoOpts = getEvoOptions();

    try {
      // 1. Load RBAC-filtered ontology snapshot so unauthorized items never reach the LLM
      const snap = getLocalWorkspaceSnapshot(caller, evoOpts);
      const dynamicTables = listDynamicOntologyTables(ONTOLOGY_TABLES, state.domainConfig);
      const extraTables = dynamicTables
        .filter((t) => {
          return isTableAllowedWithDomain(caller, t.fullName, t.id, t.domain, state.domainConfig).allowed;
        })
        .map((t) => {
          const pol = lookupTablePolicy(caller.policies, t.fullName, t.id);
          return {
            fullName: t.fullName,
            displayName: t.displayName,
            columns: t.columns
              .filter(
                (c) =>
                  caller.role === 'admin' ||
                  (pol?.columns?.[c.name] || 'allow') !== 'deny'
              )
              .map((c) => ({
                name: c.name,
                label: c.label,
                type: c.type,
                access:
                  caller.role === 'admin'
                    ? 'allow'
                    : pol?.columns?.[c.name] || 'allow',
              })),
          };
        });

      const effLlm = resolveEffectiveLlmConfig();
      const cacheKey = crypto
        .createHash('sha256')
        .update(
          JSON.stringify({
            userId: caller.id,
            role: caller.role,
            delegationUid: caller.delegationUid,
            policies: caller.policies,
            semanticPolicies: caller.semanticPolicies || {},
            domainConfig: state.domainConfig || {},
            simOpts: state.simulatorOptions,
            evoOpts,
            pgLive: isPgEnvConfigured(),
            llmBaseUrl: effLlm.baseUrl,
            llmModel: effLlm.model,
            version: snap.version,
            ontology: {
              terms: snap.terms,
              mappings: snap.mappings,
              relations: snap.relations,
              constraints: snap.constraints,
            },
            extraTables,
            q: question.replace(/\s+/g, ' ').trim().toLowerCase(),
          })
        )
        .digest('hex');

      const cachedEntry = aiAskCache.get(cacheKey);
      if (cachedEntry) {
        if (cachedEntry.expiresAt > Date.now()) {
          // Refresh LRU order
          aiAskCache.delete(cacheKey);
          aiAskCache.set(cacheKey, cachedEntry);
          const cachedPayload = cachedEntry.payload as {
            sql?: string;
            executionMode?: string;
            decision?: 'allow' | 'filtered' | 'deny';
            httpStatus?: 200 | 403;
            rows?: unknown[];
          };
          state.auditLogs = [
            {
              id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
              timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
              userName: caller.name,
              delegationUid: caller.delegationUid,
              role: caller.role,
              authMethod: req.caller!.authMethod,
              targetTables: [],
              question,
              sql: String(cachedPayload.sql || ''),
              delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
              decision: cachedPayload.decision || 'allow',
              httpStatus: cachedPayload.httpStatus || 200,
              returnedRows: Array.isArray(cachedPayload.rows) ? cachedPayload.rows.length : 0,
              summary: `AI 智能问答 (${cachedPayload.executionMode || 'cache'} · 缓存命中) · 返回 ${Array.isArray(cachedPayload.rows) ? cachedPayload.rows.length : 0} 行`,
              isBaseline: false,
            },
            ...state.auditLogs,
          ].slice(0, 200);
          saveState(state);
          res.json({ ...cachedEntry.payload, cached: true });
          return;
        }
        aiAskCache.delete(cacheKey);
      }

      // 2. Ask configured LLM to plan a read-only SQL query grounded ONLY in authorized ontology
      const plan = await planOntologySql({
        question,
        authorizedOntology: {
          version: snap.version,
          terms: snap.terms,
          mappings: snap.mappings,
          relations: snap.relations,
          constraints: snap.constraints,
        },
        extraTables,
      });

      if (plan.needs_clarification || !plan.sql.trim()) {
        const clarSummary =
          plan.clarification_question || plan.reasoning || '授权本体不足以生成 SQL';
        state.auditLogs = [
          {
            id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
            userName: caller.name,
            delegationUid: caller.delegationUid,
            role: caller.role,
            authMethod: req.caller!.authMethod,
            targetTables: [],
            question,
            sql: '',
            delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
            decision: 'filtered' as const,
            httpStatus: 200 as const,
            returnedRows: 0,
            summary: `AI 智能问答 (clarification) · ${clarSummary}`,
            isBaseline: false,
          },
          ...state.auditLogs,
        ].slice(0, 200);
        saveState(state);
        recordQueryTrajectory({
          origin: 'ai_ask',
          role: caller.role,
          question,
          sql: '',
          usedTerms: plan.used_terms || [],
          executionMode: 'clarification',
          decision: 'clarification',
          httpStatus: 200,
          returnedRows: 0,
          summary: clarSummary,
        });
        const clarificationPayload = {
          answer:
            plan.clarification_question ||
            '当前授权本体范围不足以回答该问题，请补充信息或联系管理员授权。',
          sql: '',
          executionMode: 'clarification',
          usedTerms: plan.used_terms || [],
          reasoning: plan.reasoning || '',
          columns: [],
          rows: [],
          maskedColumns: [],
          appliedFilters: [],
          decision: 'filtered' as const,
          httpStatus: 200 as const,
          ontologyVersion: snap.version,
          hiddenItemsForCaller: snap.hidden_items_for_caller,
        };
        setAiAskCache(cacheKey, clarificationPayload);
        res.json(clarificationPayload);
        return;
      }

      const sql = plan.sql.trim();
      const sqlLow = sql.toLowerCase();
      const isBaselineTableQuery = ONTOLOGY_TABLES.some(
        (t) => sqlLow.includes(t.tableName.toLowerCase()) || sqlLow.includes(t.fullName.toLowerCase())
      );

      let columns: string[] = [];
      let rows: Record<string, unknown>[] = [];
      let maskedColumns: string[] = [];
      let appliedFilters: string[] = [];
      let targetTables: string[] = [];
      let executionMode: 'postgres_live' | 'local_policy_engine' | 'sql_only' = 'sql_only';
      let executedSql = sql;
      let decision: 'allow' | 'filtered' | 'deny' = 'allow';
      let httpStatus: 200 | 403 = 200;
      let truncated = false;

      // 3. Execute against real PostgreSQL (if configured and targeting non-demo table) or local policy engine
      if (isPgEnvConfigured() && !isBaselineTableQuery) {
        try {
          const pgRes = await executeGuardedPostgresQuery(sql, caller, {
            blockSelectStar: state.simulatorOptions.blockSelectStar,
            maxRows: 100,
          });
          executionMode = 'postgres_live';
          executedSql = pgRes.executed_sql;
          targetTables = pgRes.referenced_tables;
          columns = pgRes.columns;
          rows = pgRes.rows;
          maskedColumns = pgRes.masked_columns;
          appliedFilters = pgRes.applied_row_filters;
          truncated = Boolean(pgRes.truncated);
          decision = maskedColumns.length > 0 || appliedFilters.length > 0 ? 'filtered' : 'allow';
        } catch (pgErr) {
          const errStatus = (pgErr as Error & { status?: number }).status || 502;
          const errMsg = (pgErr as Error).message || 'PostgreSQL 查询执行失败。';
          state.auditLogs.unshift({
            id: `aud_${Date.now().toString(36)}`,
            timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
            userName: caller.name,
            delegationUid: caller.delegationUid,
            role: caller.role,
            authMethod: req.caller!.authMethod,
            targetTables: [],
            question,
            sql,
            delegationEnabled: false,
            decision: errStatus === 403 ? 'deny' : 'filtered',
            httpStatus: errStatus === 403 ? 403 : 200,
            returnedRows: 0,
            summary: errMsg,
            isBaseline: false,
          });
          saveState(state);
          recordQueryTrajectory({
            origin: 'ai_ask',
            role: caller.role,
            question,
            sql,
            usedTerms: plan.used_terms || [],
            executionMode: 'postgres_live',
            decision: errStatus === 403 ? 'deny' : 'error',
            httpStatus: errStatus,
            returnedRows: 0,
            summary: errMsg,
          });
          res.status(errStatus).json({ error: errMsg, sql, usedTerms: plan.used_terms });
          return;
        }
      } else if (isBaselineTableQuery) {
        const trace = evaluateMcpRequest({
          user: caller,
          authMethod: req.caller!.authMethod,
          question,
          sql,
          tables: ONTOLOGY_TABLES,
          options: state.simulatorOptions,
        });
        executionMode = 'local_policy_engine';
        executedSql = trace.effectiveSql;
        targetTables = trace.referencedTables;
        columns = trace.resultColumns;
        rows = trace.resultRows;
        maskedColumns = trace.maskedColumns;
        appliedFilters = trace.appliedRowFilters;
        decision = trace.decision;
        httpStatus = trace.httpStatus;

        if (trace.decision === 'deny') {
          state.auditLogs.unshift({
            id: `aud_${Date.now().toString(36)}`,
            timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
            userName: caller.name,
            delegationUid: caller.delegationUid,
            role: caller.role,
            authMethod: req.caller!.authMethod,
            targetTables: trace.referencedTables,
            question,
            sql: executedSql,
            delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
            decision: 'deny',
            httpStatus: 403,
            returnedRows: 0,
            summary: trace.decisionReason,
            isBaseline: false,
            trace,
          });
          saveState(state);
          recordQueryTrajectory({
            origin: 'ai_ask',
            role: caller.role,
            question,
            sql: executedSql,
            targetTables: trace.referencedTables,
            usedTerms: plan.used_terms || [],
            executionMode,
            decision: 'deny',
            httpStatus: 403,
            returnedRows: 0,
            maskedColumns,
            summary: trace.decisionReason,
          });
          res.json({
            answer: `权限策略已拦截该查询：${trace.decisionReason}`,
            sql: executedSql,
            executionMode,
            usedTerms: plan.used_terms || [],
            reasoning: plan.reasoning || '',
            columns: [],
            rows: [],
            maskedColumns,
            appliedFilters,
            decision,
            httpStatus,
            ontologyVersion: snap.version,
            hiddenItemsForCaller: snap.hidden_items_for_caller,
          });
          return;
        }
      }

      // 4. Summarize authorized & masked rows into a crisp Chinese answer
      const answer =
        executionMode === 'sql_only'
          ? '已根据当前授权本体生成只读 SQL。配置服务端环境变量 PG_ONTOLOGY_URL 后即可直接回源 PostgreSQL 执行并返回数据结果。'
          : await summarizeQueryAnswer({
              question,
              sql: executedSql,
              rows,
              maskedColumns,
              appliedFilters,
              truncated,
              ontologyVersion: snap.version,
            });

      state.auditLogs = [
        {
          id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
          userName: caller.name,
          delegationUid: caller.delegationUid,
          role: caller.role,
          authMethod: req.caller!.authMethod,
          targetTables,
          question,
          sql: executedSql,
          delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
          decision,
          httpStatus,
          returnedRows: rows.length,
          summary: `AI 智能问答 (${executionMode}) · 返回 ${rows.length} 行`,
          isBaseline: false,
        },
        ...state.auditLogs,
      ].slice(0, 200);
      saveState(state);

      recordQueryTrajectory({
        origin: 'ai_ask',
        role: caller.role,
        question,
        sql: executedSql,
        usedTerms: plan.used_terms || [],
        executionMode,
        decision,
        httpStatus,
        returnedRows: rows.length,
        maskedColumns,
        summary: `AI 智能问答 (${executionMode}) · 返回 ${rows.length} 行`,
      });

      const responsePayload = {
        answer,
        sql: executedSql,
        executionMode,
        usedTerms: plan.used_terms || [],
        reasoning: plan.reasoning || '',
        semanticHints: plan.semantic_hints || [],
        columns,
        rows,
        maskedColumns,
        appliedFilters,
        decision,
        httpStatus,
        truncated,
        ontologyVersion: snap.version,
        hiddenItemsForCaller: snap.hidden_items_for_caller,
        provenance: {
          ontology_version: snap.version,
          execution_backend: executionMode,
          row_count: rows.length,
          truncated,
          masked_columns: maskedColumns,
          applied_row_filters: appliedFilters,
          referenced_tables: targetTables,
        },
      };
      setAiAskCache(cacheKey, responsePayload);
      res.json(responsePayload);
    } catch (err) {
      const status = (err as Error & { status?: number }).status || 500;
      const errMsg = (err as Error).message || '智能问答执行失败。';
      state.auditLogs = [
        {
          id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19),
          userName: caller.name,
          delegationUid: caller.delegationUid,
          role: caller.role,
          authMethod: req.caller!.authMethod,
          targetTables: [],
          question,
          sql: '',
          delegationEnabled: state.simulatorOptions.enableJdbcDelegation,
          decision: (status === 403 ? 'deny' : 'filtered') as AuditLogEntry['decision'],
          httpStatus: (status === 403 ? 403 : 200) as AuditLogEntry['httpStatus'],
          returnedRows: 0,
          summary: `AI 智能问答异常 (${status}) · ${errMsg}`,
          isBaseline: false,
        },
        ...state.auditLogs,
      ].slice(0, 200);
      saveState(state);
      res.status(status).json({ error: errMsg });
    }
  });

  app.all('/api/evo/*', requireAuth, (req, res) => {
    void forwardToEvo(req, res, req.originalUrl);
  });

  // Vite dev middleware vs static dist serving
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[auto-ontology-rbac] server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
