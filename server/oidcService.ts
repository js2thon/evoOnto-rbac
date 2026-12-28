import crypto from 'crypto';
import type { AutoOntologyRole } from '../src/types/governance.ts';
import type { SsoProviderConfig } from './store.ts';

interface PendingOidcTx {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  createdAt: number;
}

interface JwkKey {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [key: string]: unknown;
}

const TX_TTL_MS = 10 * 60_000;
const MAX_PENDING_TX = 2000;
const JWKS_CACHE_TTL_MS = 5 * 60_000;

const pendingTransactions = new Map<string, PendingOidcTx>();
const jwksCache = new Map<string, { fetchedAt: number; keys: JwkKey[] }>();

function prunePendingTx(now: number): void {
  for (const [key, tx] of pendingTransactions.entries()) {
    if (now - tx.createdAt > TX_TTL_MS || pendingTransactions.size > MAX_PENDING_TX) {
      pendingTransactions.delete(key);
    }
  }
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str: string): Buffer {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
  return Buffer.from(b64, 'base64');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf-8');
  const bb = Buffer.from(b, 'utf-8');
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export function startOidcAuthorization(
  ssoConfig: SsoProviderConfig,
  redirectBaseOrigin: string,
  validateExternalUrl: (raw: string) => URL
): { authorizationUrl: string; state: string } {
  if (!ssoConfig.enabled) {
    throw new Error('企业 OIDC SSO 尚未启用。');
  }
  if (!ssoConfig.authorizationEndpoint || !ssoConfig.clientId) {
    throw new Error('请先配置 OIDC authorization_endpoint 与 client_id。');
  }
  const authUrl = validateExternalUrl(ssoConfig.authorizationEndpoint);
  const now = Date.now();
  prunePendingTx(now);

  const state = base64UrlEncode(crypto.randomBytes(24));
  const nonce = base64UrlEncode(crypto.randomBytes(24));
  const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
  const codeChallenge = base64UrlEncode(
    crypto.createHash('sha256').update(codeVerifier).digest()
  );

  const redirectUri = ssoConfig.redirectUri.startsWith('http')
    ? ssoConfig.redirectUri
    : `${redirectBaseOrigin.replace(/\/$/, '')}${ssoConfig.redirectUri.startsWith('/') ? '' : '/'}${ssoConfig.redirectUri}`;

  pendingTransactions.set(state, {
    state,
    nonce,
    codeVerifier,
    redirectUri,
    createdAt: now,
  });

  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', ssoConfig.clientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('scope', ssoConfig.scopes || 'openid profile email groups');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', nonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  return { authorizationUrl: authUrl.toString(), state };
}

export function consumeOidcState(state: string): PendingOidcTx {
  const tx = pendingTransactions.get(state);
  if (!tx) {
    throw new Error('无效或已过期的 OIDC state 参数（防 CSRF / 防重放拦截）。');
  }
  pendingTransactions.delete(state);
  if (Date.now() - tx.createdAt > TX_TTL_MS) {
    throw new Error('OIDC 授权会话已过期，请重新发起登录。');
  }
  return tx;
}

export interface VerifiedIdTokenClaims {
  sub?: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  nonce?: string;
  email?: string;
  name?: string;
  groups?: string[];
  [key: string]: unknown;
}

/**
 * Pure, testable RS/PS/ES JWT verifier using Node built-in `crypto.verify` + JWKS.
 */
export function verifyJwtWithJwks(
  idToken: string,
  jwks: JwkKey[],
  expected: {
    issuer?: string;
    audience: string;
    nonce?: string;
    clockSkewSec?: number;
    nowSec?: number;
  }
): VerifiedIdTokenClaims {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) {
    throw new Error('ID Token JWT 格式非法。');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(base64UrlDecode(headerB64).toString('utf-8')) as {
    alg?: string;
    kid?: string;
  };
  const payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf-8')) as VerifiedIdTokenClaims;
  const sigBuf = base64UrlDecode(sigB64);

  const alg = String(header.alg || '').toUpperCase();
  const algMap: Record<string, { hash: string; padding?: number; dsaEncoding?: 'ieee-p1363' }> = {
    RS256: { hash: 'RSA-SHA256' },
    RS384: { hash: 'RSA-SHA384' },
    RS512: { hash: 'RSA-SHA512' },
    PS256: { hash: 'RSA-SHA256', padding: crypto.constants.RSA_PKCS1_PSS_PADDING },
    ES256: { hash: 'SHA256', dsaEncoding: 'ieee-p1363' },
    ES384: { hash: 'SHA384', dsaEncoding: 'ieee-p1363' },
  };
  const spec = algMap[alg];
  if (!spec) {
    throw new Error(`不支持的 ID Token 签名算法：${alg || 'none'}`);
  }

  const candidates = header.kid
    ? jwks.filter((k) => k.kid === header.kid)
    : jwks.filter((k) => !k.use || k.use === 'sig');
  if (candidates.length === 0) {
    throw new Error('JWKS 中未找到匹配 kid 的签名公钥。');
  }

  const signedInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf-8');
  let sigValid = false;
  for (const jwk of candidates) {
    try {
      const pubKey = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
      const ok = spec.dsaEncoding
        ? crypto.verify(spec.hash, signedInput, { key: pubKey, dsaEncoding: spec.dsaEncoding }, sigBuf)
        : spec.padding
          ? crypto.verify(
              spec.hash,
              signedInput,
              {
                key: pubKey,
                padding: spec.padding,
                saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
              },
              sigBuf
            )
          : crypto.verify(spec.hash, signedInput, pubKey, sigBuf);
      if (ok) {
        sigValid = true;
        break;
      }
    } catch {
      // try next JWK candidate
    }
  }
  if (!sigValid) {
    throw new Error('ID Token JWT 签名校验失败。');
  }

  const nowSec = expected.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = expected.clockSkewSec ?? 60;

  if (expected.issuer) {
    const normExp = expected.issuer.replace(/\/$/, '');
    const normAct = String(payload.iss || '').replace(/\/$/, '');
    if (normAct !== normExp) {
      throw new Error(`OIDC Issuer 不匹配：期望 ${normExp}，实际 ${normAct || '空'}`);
    }
  }

  const audList = Array.isArray(payload.aud)
    ? payload.aud.map(String)
    : payload.aud
      ? [String(payload.aud)]
      : [];
  if (!audList.includes(expected.audience)) {
    throw new Error(`OIDC Audience 不匹配：缺少 ${expected.audience}`);
  }

  if (typeof payload.exp !== 'number' || payload.exp + skew < nowSec) {
    throw new Error('OIDC ID Token 已过期。');
  }
  if (typeof payload.nbf === 'number' && payload.nbf - skew > nowSec) {
    throw new Error('OIDC ID Token 尚未生效。');
  }
  if (expected.nonce) {
    if (!payload.nonce || !timingSafeEqualStr(String(payload.nonce), expected.nonce)) {
      throw new Error('OIDC nonce 校验失败（防重放拦截）。');
    }
  }

  return payload;
}

async function fetchJwks(jwksUri: string, validateExternalUrl: (raw: string) => URL): Promise<JwkKey[]> {
  const safeUrl = validateExternalUrl(jwksUri).toString();
  const cached = jwksCache.get(safeUrl);
  if (cached && Date.now() - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }
  const resp = await fetch(safeUrl, { headers: { Accept: 'application/json' } });
  if (!resp.ok) {
    throw new Error(`拉取 JWKS 失败（HTTP ${resp.status}）。`);
  }
  const data = (await resp.json()) as { keys?: JwkKey[] };
  if (!Array.isArray(data.keys) || data.keys.length === 0) {
    throw new Error('JWKS 响应中没有可用的公钥。');
  }
  jwksCache.set(safeUrl, { fetchedAt: Date.now(), keys: data.keys });
  return data.keys;
}

export async function exchangeAndVerifyOidcCallback(params: {
  code: string;
  state: string;
  ssoConfig: SsoProviderConfig;
  clientSecret: string;
  validateExternalUrl: (raw: string) => URL;
}): Promise<VerifiedIdTokenClaims> {
  const { code, state, ssoConfig, clientSecret, validateExternalUrl } = params;
  if (!code || !state) {
    throw new Error('缺少授权码参数 code 或 state。');
  }
  if (!ssoConfig.tokenEndpoint || !ssoConfig.jwksUri || !ssoConfig.clientId) {
    throw new Error('SSO 配置不完整：缺少 tokenEndpoint、jwksUri 或 clientId。');
  }

  const tx = consumeOidcState(state);
  const tokenUrl = validateExternalUrl(ssoConfig.tokenEndpoint).toString();

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: tx.redirectUri,
    client_id: ssoConfig.clientId,
    client_secret: clientSecret,
    code_verifier: tx.codeVerifier,
  });

  const tokenResp = await fetch(tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
  });
  const tokenData = (await tokenResp.json().catch(() => ({}))) as {
    id_token?: string;
    error?: string;
    error_description?: string;
  };
  if (!tokenResp.ok || !tokenData.id_token) {
    throw new Error(
      `OIDC Token 交换失败：${tokenData.error_description || tokenData.error || `HTTP ${tokenResp.status}`}`
    );
  }

  const jwks = await fetchJwks(ssoConfig.jwksUri, validateExternalUrl);
  return verifyJwtWithJwks(tokenData.id_token, jwks, {
    issuer: ssoConfig.issuerUrl || undefined,
    audience: ssoConfig.clientId,
    nonce: tx.nonce,
  });
}

export function mapOidcClaimsToRole(
  claims: VerifiedIdTokenClaims,
  ssoConfig: SsoProviderConfig
): AutoOntologyRole {
  const roleRank: Record<AutoOntologyRole, number> = { viewer: 1, editor: 2, admin: 3 };
  const rawGroups = claims[ssoConfig.groupsClaim || 'groups'];
  const groups = Array.isArray(rawGroups)
    ? rawGroups.map((g) => String(g).trim().toLowerCase())
    : typeof rawGroups === 'string'
      ? rawGroups.split(',').map((g) => g.trim().toLowerCase()).filter(Boolean)
      : [];

  let resolved: AutoOntologyRole = ssoConfig.defaultRole || 'viewer';
  for (const mapping of ssoConfig.groupRoleMappings || []) {
    if (groups.includes(mapping.group.trim().toLowerCase())) {
      if (roleRank[mapping.role] > roleRank[resolved]) {
        resolved = mapping.role;
      }
    }
  }
  return resolved;
}
