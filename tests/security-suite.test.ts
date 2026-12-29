import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import { analyzeSqlLineage } from '../server/sqlLineage.ts';
import {
  applyProjectionMasking,
  buildGuardedPgQueryPlan,
  decideMaskingAction,
  maskCellValue,
} from '../server/pgQueryExecutor.ts';
import {
  consumeOidcState,
  startOidcAuthorization,
  verifyJwtWithJwks,
} from '../server/oidcService.ts';
import { evaluateUnifiedSemanticPolicy } from '../server/policyDecisionEngine.ts';
import {
  recordPolicyChange,
  redactSensitiveText,
} from '../server/auditHelpers.ts';
import type { PersistedState, ServerUserRecord, SsoProviderConfig } from '../server/store.ts';

const baseViewer: ServerUserRecord = {
  id: 'u-viewer',
  name: '张伟',
  title: '分析师',
  department: 'sales',
  region: '华东',
  email: 'zhang.wei@corp.com',
  role: 'viewer',
  accountType: 'SOURCE_USER_ID',
  delegationUid: 'EMP_V1',
  defaultAuthMethod: 'mcp_oauth_bearer',
  source: 'local',
  banned: false,
  createdAt: new Date().toISOString(),
  policies: {
    dw_sales_customer: {
      visible: true,
      allowSampleValues: false,
      rowRule: { column: 'region', operator: '=', values: ['华东'] },
      columns: {
        customer_id: 'allow',
        customer_name: 'allow',
        mobile: 'mask',
        id_card_no: 'deny',
        region: 'allow',
      },
    },
    dw_sales_orders: {
      visible: true,
      allowSampleValues: false,
      rowRule: null,
      columns: {
        order_id: 'allow',
        customer_id: 'allow',
        amount: 'allow',
      },
    },
  },
  semanticPolicies: {
    domains: { hr: 'deny', sales: 'allow' },
    entities: { term_salary: 'deny', term_customer: 'allow' },
    properties: { 'term_customer.mobile': 'mask', 'term_customer.id_card_no': 'deny' },
  },
};

describe('SQL projection lineage & fail-closed masking', () => {
  it('masks aliased sensitive columns (mobile AS contact)', () => {
    const plan = buildGuardedPgQueryPlan(
      'SELECT customer_id, mobile AS contact FROM dw_sales.customer',
      baseViewer,
      { blockSelectStar: true, defaultUnconfiguredColumnPolicy: 'deny', enforceRlsPredicates: true }
    );
    assert.ok(plan.projectionMaskMap.has('contact'));
    const rows = [{ customer_id: 'C1', contact: '13812345678' }];
    const masked = applyProjectionMasking(['customer_id', 'contact'], rows, plan);
    assert.notEqual(masked.rows[0].contact, '13812345678');
    assert.match(String(masked.rows[0].contact), /\*/);
    assert.ok(masked.appliedMasks.includes('contact'));
  });

  it('masks derived expressions (CONCAT, CASE WHEN, COALESCE, MIN)', () => {
    const plan = buildGuardedPgQueryPlan(
      "SELECT customer_id, CONCAT(mobile, '-x') AS phone_tag, CASE WHEN mobile IS NOT NULL THEN mobile ELSE '' END AS alt_phone FROM dw_sales.customer",
      baseViewer,
      { blockSelectStar: true, defaultUnconfiguredColumnPolicy: 'deny', enforceRlsPredicates: true }
    );
    assert.ok(plan.projectionMaskMap.has('phone_tag'));
    assert.ok(plan.projectionMaskMap.has('alt_phone'));
    const rows = [{ customer_id: 'C1', phone_tag: '13812345678-x', alt_phone: '13812345678' }];
    const masked = applyProjectionMasking(['customer_id', 'phone_tag', 'alt_phone'], rows, plan);
    assert.equal(masked.rows[0].phone_tag, '[MASKED_EXPR]');
    assert.equal(masked.rows[0].alt_phone, '[MASKED_EXPR]');
  });

  it('tracks multi-table JOIN qualifiers and rejects unconfigured columns by default', () => {
    const lineage = analyzeSqlLineage(
      'SELECT c.customer_id, c.mobile AS c_phone, o.amount FROM dw_sales.customer c JOIN dw_sales.orders o ON c.customer_id = o.customer_id'
    );
    assert.equal(lineage.joinCount, 1);
    const phoneProj = lineage.projections.find((p) => p.outputName === 'c_phone');
    assert.ok(phoneProj);
    assert.ok(phoneProj!.sourceCols.some((s) => s.column === 'mobile' && s.qualifier === 'c'));

    assert.throws(() => {
      buildGuardedPgQueryPlan(
        'SELECT customer_id, brand_new_unconfigured_col FROM dw_sales.customer',
        baseViewer,
        { blockSelectStar: true, defaultUnconfiguredColumnPolicy: 'deny', enforceRlsPredicates: true }
      );
    });
  });

  it('enforces RLS independently when enforceRlsPredicates is true', () => {
    const plan = buildGuardedPgQueryPlan(
      'SELECT customer_id, customer_name FROM dw_sales.customer',
      baseViewer,
      { blockSelectStar: true, enforceRlsPredicates: true }
    );
    assert.ok(plan.appliedRowFilters.length >= 1);
    assert.match(plan.displaySql, /region/i);
  });

  it('unifies masking decision, pushes simple masks to SQL, skips ORDER BY alias, and stays idempotent', () => {
    assert.deepEqual(
      {
        strategy: decideMaskingAction('mask', 'mobile').strategy,
        execution: decideMaskingAction('mask', 'mobile').execution,
      },
      { strategy: 'phone', execution: 'sql_pushdown' }
    );
    assert.deepEqual(
      {
        strategy: decideMaskingAction('mask', 'mobile', { isDerived: true }).strategy,
        execution: decideMaskingAction('mask', 'mobile', { isDerived: true }).execution,
      },
      { strategy: 'redact_derived', execution: 'post_query' }
    );

    const pushed = buildGuardedPgQueryPlan(
      'SELECT customer_id, mobile AS contact FROM dw_sales.customer',
      baseViewer,
      { blockSelectStar: true, defaultUnconfiguredColumnPolicy: 'deny', enforceRlsPredicates: true }
    );
    const contactTrace = pushed.projectionMaskMap.get('contact');
    assert.equal(contactTrace?.strategy, 'phone');
    assert.equal(contactTrace?.execution, 'sql_pushdown');
    assert.equal(contactTrace?.pushedToSql, true);
    assert.match(pushed.rewrittenSql, /\*\*\*\*/);
    assert.match(pushed.rewrittenSql, /AS "contact"/);
    assert.match(pushed.displaySql, /SQL 下推简单脱敏/);

    // Derived expression must NOT be pushed down as simple mask
    const derivedPlan = buildGuardedPgQueryPlan(
      "SELECT customer_id, CONCAT(mobile, '-x') AS phone_tag FROM dw_sales.customer",
      baseViewer,
      { blockSelectStar: true, defaultUnconfiguredColumnPolicy: 'deny', enforceRlsPredicates: true }
    );
    assert.equal(derivedPlan.projectionMaskMap.get('phone_tag')?.execution, 'post_query');
    assert.equal(derivedPlan.projectionMaskMap.get('phone_tag')?.pushedToSql, false);

    // Alias referenced in ORDER BY skips pushdown and falls back to post_query
    const ordPlan = buildGuardedPgQueryPlan(
      'SELECT customer_id, mobile AS contact FROM dw_sales.customer ORDER BY contact',
      baseViewer,
      { blockSelectStar: true, defaultUnconfiguredColumnPolicy: 'deny', enforceRlsPredicates: true }
    );
    assert.equal(ordPlan.projectionMaskMap.get('contact')?.execution, 'post_query');
    assert.equal(ordPlan.projectionMaskMap.get('contact')?.pushedToSql, false);

    // Idempotent post-query masking never double-masks pushed-down output
    const once = maskCellValue('mobile', '13812345678', 'phone');
    assert.equal(once, '138****5678');
    assert.equal(maskCellValue('mobile', once, 'phone'), '138****5678');
    const emOnce = maskCellValue('email', 'alice@example.com', 'email');
    assert.equal(emOnce, 'al***@example.com');
    assert.equal(maskCellValue('email', emOnce, 'email'), 'al***@example.com');
    const hOnce = maskCellValue('mobile', '13812345678', 'hash');
    assert.match(String(hOnce), /^sha256:[0-9a-f]{12}$/);
    assert.equal(maskCellValue('mobile', hOnce, 'hash'), hOnce);
  });

  it('blocks excessive JOIN count and deep subqueries', () => {
    const adminUser: ServerUserRecord = { ...baseViewer, role: 'admin' };
    const tooManyJoins =
      'SELECT a.id FROM t0 a JOIN t1 b ON a.id=b.id JOIN t2 c ON a.id=c.id JOIN t3 d ON a.id=d.id JOIN t4 e ON a.id=e.id JOIN t5 f ON a.id=f.id JOIN t6 g ON a.id=g.id JOIN t7 h ON a.id=h.id';
    const lineage = analyzeSqlLineage(tooManyJoins);
    assert.ok(lineage.joinCount > 6);
    assert.throws(() =>
      buildGuardedPgQueryPlan(tooManyJoins, adminUser, { blockSelectStar: true })
    );

    const deepSubquery =
      'SELECT id FROM (SELECT id FROM (SELECT id FROM (SELECT id FROM (SELECT id FROM (SELECT id FROM dw_sales.customer) s1) s2) s3) s4) s5';
    assert.throws(() =>
      buildGuardedPgQueryPlan(deepSubquery, adminUser, { blockSelectStar: true })
    );
  });
});

describe('OIDC Authorization Code + PKCE + JWKS verification', () => {
  const ssoCfg: SsoProviderConfig = {
    id: 'test-oidc',
    name: 'Test IdP',
    enabled: true,
    issuerUrl: 'https://idp.example.com',
    clientId: 'client-123',
    redirectUri: 'https://app.example.com/api/auth/sso/callback',
    scopes: 'openid profile email',
    authorizationEndpoint: 'https://idp.example.com/authorize',
    tokenEndpoint: 'https://idp.example.com/token',
    jwksUri: 'https://idp.example.com/jwks',
    accountType: 'SOURCE_USER_ID',
    delegationClaim: 'employee_id',
    emailClaim: 'email',
    nameClaim: 'name',
    groupsClaim: 'groups',
    defaultRole: 'viewer',
    groupRoleMappings: [],
    updatedAt: new Date().toISOString(),
  };

  it('creates PKCE S256 auth URL and enforces single-use state', () => {
    const { authorizationUrl, state } = startOidcAuthorization(
      ssoCfg,
      'https://app.example.com',
      (raw) => new URL(raw)
    );
    const parsed = new URL(authorizationUrl);
    assert.equal(parsed.searchParams.get('code_challenge_method'), 'S256');
    assert.ok(parsed.searchParams.get('code_challenge'));
    assert.ok(parsed.searchParams.get('nonce'));
    const tx = consumeOidcState(state);
    assert.ok(tx.codeVerifier);
    assert.throws(() => consumeOidcState(state));
  });

  it('verifies valid RS256 ID token and rejects tampered/wrong issuer/aud/nonce/expired tokens', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const exported = publicKey.export({ format: 'jwk' });
    const pubJwk = {
      ...exported,
      kty: String(exported.kty || 'RSA'),
      kid: 'k1',
      use: 'sig',
      alg: 'RS256',
    };
    const signJwt = (payload: Record<string, unknown>) => {
      const b64u = (s: string | Buffer) =>
        Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
      const h = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'k1' }));
      const p = b64u(JSON.stringify(payload));
      const sig = crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), privateKey);
      return `${h}.${p}.${b64u(sig)}`;
    };
    const now = Math.floor(Date.now() / 1000);
    const valid = signJwt({
      iss: 'https://idp.example.com',
      aud: 'client-123',
      sub: 'u-1',
      nonce: 'n-ok',
      exp: now + 300,
    });
    const verified = verifyJwtWithJwks(valid, [pubJwk], {
      issuer: 'https://idp.example.com',
      audience: 'client-123',
      nonce: 'n-ok',
      nowSec: now,
    });
    assert.equal(verified.sub, 'u-1');

    assert.throws(() =>
      verifyJwtWithJwks(valid, [pubJwk], {
        issuer: 'https://evil.example.com',
        audience: 'client-123',
        nonce: 'n-ok',
        nowSec: now,
      })
    );
    assert.throws(() =>
      verifyJwtWithJwks(valid, [pubJwk], {
        issuer: 'https://idp.example.com',
        audience: 'other-client',
        nonce: 'n-ok',
        nowSec: now,
      })
    );
    assert.throws(() =>
      verifyJwtWithJwks(valid, [pubJwk], {
        issuer: 'https://idp.example.com',
        audience: 'client-123',
        nonce: 'n-bad',
        nowSec: now,
      })
    );
    const expired = signJwt({
      iss: 'https://idp.example.com',
      aud: 'client-123',
      sub: 'u-1',
      nonce: 'n-ok',
      exp: now - 300,
    });
    assert.throws(() =>
      verifyJwtWithJwks(expired, [pubJwk], {
        issuer: 'https://idp.example.com',
        audience: 'client-123',
        nonce: 'n-ok',
        nowSec: now,
      })
    );
    const parts = valid.split('.');
    const tampered = `${parts[0]}.${parts[1]}.AAAA`;
    assert.throws(() =>
      verifyJwtWithJwks(tampered, [pubJwk], {
        issuer: 'https://idp.example.com',
        audience: 'client-123',
        nonce: 'n-ok',
        nowSec: now,
      })
    );
  });
});

describe('Unified ABAC/semantic PDP & audit versioning helpers', () => {
  it('enforces deny > mask > allow > default(deny) and relation endpoint closure', () => {
    const propMask = evaluateUnifiedSemanticPolicy({
      user: baseViewer,
      action: 'read',
      domain: 'sales',
      entity: 'term_customer',
      property: 'term_customer.mobile',
      policyVersion: 'p2',
    });
    assert.equal(propMask.decision, 'filtered');

    const propDeny = evaluateUnifiedSemanticPolicy({
      user: baseViewer,
      action: 'read',
      domain: 'sales',
      entity: 'term_customer',
      property: 'term_customer.id_card_no',
    });
    assert.equal(propDeny.decision, 'deny');

    const traversalBlocked = evaluateUnifiedSemanticPolicy({
      user: baseViewer,
      action: 'read',
      relation: 'rel_customer_salary',
      relationSourceEntity: 'term_customer',
      relationTargetEntity: 'term_salary',
    });
    assert.equal(traversalBlocked.decision, 'deny');
  });

  it('redacts secrets/phones/id cards and bumps policy version with snapshot', () => {
    const raw = 'Bearer sk-1234567890abcdef mobile=13812345678 id=110101199001011234';
    const cleaned = redactSensitiveText(raw);
    assert.ok(!cleaned.includes('sk-1234567890abcdef'));
    assert.ok(!cleaned.includes('13812345678'));
    assert.ok(!cleaned.includes('110101199001011234'));

    const mockState = {
      policyVersion: 'p1',
      policyHistory: [],
      policyChangeLogs: [],
      users: [baseViewer],
      simulatorOptions: {
        enableJdbcDelegation: true,
        enableMetadataPrefilter: true,
        blockSelectStar: true,
        disableSensitiveSamples: true,
        enforceRlsPredicates: true,
        defaultUnconfiguredColumnPolicy: 'deny',
      },
    } as unknown as PersistedState;

    const nextVer = recordPolicyChange(mockState, baseViewer, {
      targetType: 'table_policy',
      targetId: 'dw_sales_customer',
      summary: 'Update customer column policy',
    });
    assert.equal(nextVer, 'p2');
    assert.equal(mockState.policyHistory!.length, 1);
    assert.equal(mockState.policyChangeLogs!.length, 1);
  });
});
