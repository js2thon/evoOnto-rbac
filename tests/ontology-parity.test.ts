import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  hybridSimilarity,
  saveCustomSynonyms,
  selectOntologySubgraph,
} from '../server/ontologyRag.ts';
import { diffOntologyVersions } from '../server/ontologyDiff.ts';
import { analyzeOntologyImpact } from '../server/ontologyImpact.ts';
import { addGoldenEvalCase, runEvalRegression } from '../server/evalSuite.ts';
import { parseExternalOntology } from '../server/ontologyImporter.ts';
import { checkConsistency, findOntologyPaths, inferAxioms, reasonOverOntology } from '../server/reasoningEngine.ts';
import { buildOntologyFromSchema } from '../server/constructionEngine.ts';
import {
  browseLocalSemantics,
  commitLocalBundle,
  getLocalWorkspaceSnapshot,
  loadLocalDisambiguationCandidates,
  publishLocalProposal,
  resolveLocalSemantics,
  stageLocalProposal,
} from '../server/evoWorkspace.ts';
import {
  compileMetricProjection,
  evaluateLocalMetricOnBaseline,
  listAuthorizedMetrics,
} from '../server/metricQuery.ts';
import {
  buildPolicyBoundCacheKey,
  clampQueryBudget,
  PolicyBoundAboxCache,
} from '../server/aboxCache.ts';
import { compileObjectProjection } from '../server/aboxProjector.ts';
import { compileOntologyGraph } from '../server/ontologyKernel.ts';
import { buildGuardedPgQueryPlan } from '../server/pgQueryExecutor.ts';
import { handleUserMcpRpc, USER_MCP_TOOLS } from '../server/mcpHandlers.ts';
import type { ServerUserRecord } from '../server/store.ts';

const goldenPath = path.resolve('tests/fixtures/ontology_golden.json');
const golden = JSON.parse(fs.readFileSync(goldenPath, 'utf-8'));

test('golden fixture: consistency, ambiguity warning, cardinality, and default-first path ranking', () => {
  const rep = checkConsistency(golden.records);
  assert.equal(rep.consistent, golden.expectations.consistent);
  assert.equal(rep.summary.errors, golden.expectations.errors);

  const pathRes = findOntologyPaths(
    golden.records,
    golden.expectations.path_source,
    golden.expectations.path_target,
    3
  );
  assert.equal(pathRes.join_path_found, true);
  assert.ok(pathRes.paths.length >= golden.expectations.min_paths);
  assert.equal(pathRes.paths[0].edges[0].id, golden.expectations.default_first_edge_id);
  assert.equal(pathRes.paths[0].edges[0].cardinality, '1:N');
  assert.equal(pathRes.paths[0].edges[0].is_default, true);
  assert.equal(pathRes.ambiguity_warning, undefined);

  const ambiguous = structuredClone(golden.records);
  for (const r of ambiguous.relations) r.is_default = false;
  const ambRes = findOntologyPaths(
    ambiguous,
    golden.expectations.path_source,
    golden.expectations.path_target,
    3
  );
  assert.ok(Boolean(ambRes.ambiguity_warning));
});

test('hybridSimilarity matches bilingual business synonyms', () => {
  assert.ok(hybridSimilarity('GMV', '销售额') >= 0.4);
  assert.ok(hybridSimilarity('客户', 'customer') >= 0.4);
  assert.ok(hybridSimilarity('订单金额', 'salary') < 0.25);
});

test('selectOntologySubgraph preserves relevant tail term beyond fixed slice limit', () => {
  const terms: Record<string, unknown>[] = [];
  const mappings: Record<string, unknown>[] = [];
  for (let i = 0; i < 120; i++) {
    terms.push({ id: `t_noise_${i}`, name: `噪声指标_${i}`, scope: 'misc' });
  }
  terms.push({
    id: 't_target_margin',
    name: '渠道净毛利率',
    aliases: ['channel_net_margin'],
    scope: 'finance',
  });
  mappings.push({
    id: 'm_target_margin',
    term_id: 't_target_margin',
    table: 'fin.margin',
    column: 'net_margin',
  });
  const sub = selectOntologySubgraph(
    { terms, mappings, relations: [], constraints: [] },
    { queryText: '查询渠道净毛利率', maxTerms: 20, maxMappings: 20 }
  );
  assert.ok(sub.terms.some((t) => t.id === 't_target_margin'));
  assert.ok(sub.mappings.some((m) => m.id === 'm_target_margin'));
});

test('diffOntologyVersions and analyzeOntologyImpact compute accurate deltas and blast radius', () => {
  const base = structuredClone(golden.records);
  const target = structuredClone(golden.records);
  target.terms[2] = { ...target.terms[2], definition: '成交总额（含补贴前）' };
  target.terms.push({ id: 't_region', name: '大区', type: 'dimension', scope: 'sales' });
  target.relations.push({
    id: 'r_bad_dangling',
    source: 't_customer',
    target: 't_ghost',
    relation_type: 'broken',
  });

  const diff = diffOntologyVersions('v1', base, 'v2', target);
  assert.equal(diff.summary.added, 2);
  assert.equal(diff.summary.modified, 1);
  assert.equal(diff.summary.removed, 0);
  assert.equal(diff.consistencyDelta.errorDelta, 1);

  const mockUser = {
    id: 'u1',
    name: 'Alice',
    role: 'analyst',
    email: 'a@x.com',
    delegationUid: 'alice',
    accountType: 'personal',
    policies: {
      'sales.orders': { visible: true, columns: { order_amount: 'allow' }, rowFilter: '' },
    },
  } as unknown as ServerUserRecord;

  const impact = analyzeOntologyImpact(golden.records, 'terms', 't_gmv', [mockUser]);
  assert.equal(impact.affectedMappings.length, 1);
  assert.equal(impact.affectedConstraints.length, 1);
  assert.ok(impact.affectedTables.includes('sales.orders'));
  assert.equal(impact.affectedUsersCount, 1);
});

test('golden eval suite detects regression when a term is removed', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-eval-'));
  try {
    addGoldenEvalCase(tmpDir, {
      question: '查询客户GMV',
      expectedTerms: ['客户', 'GMV'],
      expectedConstraints: ['c_valid_order'],
      pathSource: '客户',
      pathTarget: '订单',
    });
    const degraded = structuredClone(golden.records);
    degraded.terms = degraded.terms.filter((t: { id: string }) => t.id !== 't_gmv');

    const reg = runEvalRegression(tmpDir, 'v2', degraded, 'v1', golden.records);
    assert.equal(reg.base?.passedCases, 1);
    assert.equal(reg.target.passedCases, 0);
    assert.ok((reg.deltaPassRate ?? 0) < 0);
    assert.equal(reg.regressions.length, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('external importers parse dbt schema YAML, OpenAPI JSON, and CSV dictionary', () => {
  const dbtYaml = `
version: 2
models:
  - name: dim_customer
    description: 客户维表
    columns:
      - name: customer_id
        description: 客户ID
        tests:
          - not_null
          - unique
      - name: mobile
        description: 客户手机号
`;
  const dbtRes = parseExternalOntology(dbtYaml, 'auto');
  assert.equal(dbtRes.detected_format, 'dbt_yaml');
  assert.ok(dbtRes.terms.length >= 2);
  assert.ok(dbtRes.mappings.some((m) => m.column === 'mobile'));
  assert.ok(dbtRes.constraints.some((c) => c.constraint_type === 'privacy'));

  const openApi = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'Order API' },
    components: {
      schemas: {
        Order: {
          type: 'object',
          required: ['order_id'],
          properties: {
            order_id: { type: 'string', description: '订单号' },
            amount: { type: 'number', description: '订单金额' },
          },
        },
      },
    },
  });
  const oaRes = parseExternalOntology(openApi, 'auto');
  assert.equal(oaRes.detected_format, 'openapi_json');
  assert.ok(oaRes.terms.some((t) => String(t.name || '').includes('Order')));
  assert.ok(oaRes.mappings.some((m) => m.column === 'order_id'));

  const csvDict = `table,column,term_name,aliases,definition,aggregation,sensitive
sales.orders,order_amount,GMV,销售额|成交额,成交金额,SUM(order_amount),false
crm.customer,phone,手机号,mobile,客户联系电话,,true`;
  const csvRes = parseExternalOntology(csvDict, 'auto');
  assert.equal(csvRes.detected_format, 'csv_dict');
  assert.equal(csvRes.terms.length, 2);
  assert.ok(csvRes.constraints.some((c) => c.constraint_type === 'privacy'));
});

test('commitLocalBundle enforces unified consistency validation gate', () => {
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-gate-'));
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    const first = commitLocalBundle(golden.records, 'admin');
    assert.ok(first.published_version);
    assert.throws(() => {
      commitLocalBundle(
        {
          terms: [],
          mappings: [],
          relations: [
            {
              id: 'r_bad_gate',
              source: 't_customer',
              target: 't_missing_entity',
              relation_type: 'broken',
            },
          ],
          constraints: [],
          evidence: [],
        },
        'admin'
      );
    }, /一致性|错误|门禁|Validation|error/i);
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('OBDA 3-Step: projection compiler (1:N + N:M + parameterized IN + raw constraints + budget + RLS baseParams), profile_summary, and policy-bound cache', () => {
  // Step 2: profile_summary emitted without raw sample_values by default (and no plaintext PII)
  const built = buildOntologyFromSchema(
    {
      schema: 'public',
      tables: [
        {
          name: 'customer',
          comment: '客户',
          columns: [
            { name: 'customer_id', type: 'bigint', is_pk: true, sample_values: ['C1', 'C2', 'C3'] },
            { name: 'phone', type: 'varchar', sample_values: ['13800138000', '13900139000'] },
            { name: 'segment', type: 'varchar', sample_values: ['VIP', 'VIP', 'SMB'] },
          ],
        },
        {
          name: 'orders',
          comment: '订单',
          columns: [
            { name: 'order_id', type: 'bigint', is_pk: true },
            { name: 'customer_id', type: 'bigint', sample_values: ['C1', 'C2'] },
            { name: 'amount', type: 'numeric' },
            { name: 'status', type: 'varchar', sample_values: ['paid', 'pending'] },
            { name: 'is_deleted', type: 'int' },
          ],
        },
        {
          name: 'tag',
          comment: '标签',
          columns: [
            { name: 'tag_id', type: 'bigint', is_pk: true },
            { name: 'tag_name', type: 'varchar', sample_values: ['VIP', 'NEW'] },
          ],
        },
        {
          name: 'rel_order_tag',
          comment: '订单标签关联',
          columns: [
            { name: 'order_id', type: 'bigint', is_pk: true },
            { name: 'tag_id', type: 'bigint', is_pk: true },
          ],
        },
      ],
      foreign_keys: [
        { source_table: 'orders', source_column: 'customer_id', target_table: 'customer', target_column: 'customer_id' },
        { source_table: 'rel_order_tag', source_column: 'order_id', target_table: 'orders', target_column: 'order_id' },
        { source_table: 'rel_order_tag', source_column: 'tag_id', target_table: 'tag', target_column: 'tag_id' },
      ],
    },
    { sourceName: 'obda_test' }
  );

  for (const m of built.mappings) {
    assert.equal(m.sample_values, undefined, `Raw sample_values should not be persisted on ${m.column}`);
  }
  const phoneMap = built.mappings.find((m) => m.column === 'phone') as Record<string, any>;
  assert.ok(phoneMap?.profile_summary);
  assert.equal(phoneMap.profile_summary.has_pii_pattern, true);
  assert.equal(phoneMap.profile_summary.value_fingerprints, undefined);
  assert.ok(!JSON.stringify(phoneMap).includes('13800138000'));

  const segMap = built.mappings.find((m) => m.column === 'segment') as Record<string, any>;
  assert.ok(segMap?.profile_summary);
  assert.equal(segMap.profile_summary.sample_count, 3);
  assert.equal(segMap.profile_summary.distinct_count, 2);
  assert.ok(Array.isArray(segMap.profile_summary.value_fingerprints) && segMap.profile_summary.value_fingerprints.length > 0);
  assert.ok(!JSON.stringify(segMap.profile_summary).includes('VIP'));

  // Explicit opt-in keeps sample_values for non-PII columns only
  const optIn = buildOntologyFromSchema(
    {
      schema: 'public',
      tables: [
        {
          name: 'customer',
          columns: [
            { name: 'segment', type: 'varchar', sample_values: ['VIP', 'SMB'] },
            { name: 'phone', type: 'varchar', sample_values: ['13800138000'] },
          ],
        },
      ],
    },
    { sourceName: 'opt_in_test', persistRawSamples: true }
  );
  const optSeg = optIn.mappings.find((m) => m.column === 'segment') as Record<string, any>;
  const optPhone = optIn.mappings.find((m) => m.column === 'phone') as Record<string, any>;
  assert.deepEqual(optSeg.sample_values, ['VIP', 'SMB']);
  assert.equal(optPhone.sample_values, undefined);

  // Step 1: Mapping-driven object projection with belongs_to + N:M bridge + parameterized IN + mandatory raw sql_filter
  const rawConstraints = [
    {
      id: 'c_active_only',
      table: 'public.orders',
      sql_filter: 'is_deleted = 0',
      scope: 'orders',
    },
  ];
  // Filtered view intentionally omits is_deleted property and raw constraint to simulate denied filter column
  const filteredRecords = {
    terms: built.terms,
    mappings: built.mappings.filter((m) => m.column !== 'is_deleted'),
    relations: built.relations,
    constraints: [],
  };

  const nmRel = built.relations.find(
    (r) => r.relation_type === 'associated_with' && r.cardinality === 'N:M'
  );
  assert.ok(nmRel);

  const orderObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.orders');
  const customerObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.customer');
  assert.ok(orderObj && customerObj);

  const compiled = compileObjectProjection(
    filteredRecords,
    {
      objectId: String(orderObj.id),
      properties: ['order_id', 'amount', 'status'],
      filters: [
        { property: 'status', operator: 'IN', value: ['paid', 'pending'] },
        { property: 'amount', operator: '>=', value: 100 },
      ],
      traverse: [
        { targetObjectId: String(customerObj.id), properties: ['customer_id', 'segment'], joinType: 'INNER' },
        { relationId: String(nmRel.id), properties: ['tag_name'], joinType: 'LEFT' },
      ],
      orderBy: [{ property: 'amount', direction: 'DESC' }],
      limit: 500, // should be clamped to budget.maxRows (100 default, 200 hard cap)
    },
    { rawConstraints }
  );

  assert.equal(compiled.limit, 100);
  assert.equal(compiled.estimatedJoins, 3); // 1 for customer + 2 for N:M bridge
  assert.ok(compiled.sql.includes('"public"."rel_order_tag"'));
  assert.ok(compiled.sql.includes('("t0"."is_deleted" = $3)'));
  assert.ok(compiled.sql.includes('ANY($1::text[])') && compiled.sql.includes('$2'));
  assert.ok(!compiled.sql.includes('paid'));
  assert.deepEqual(compiled.params, [['paid', 'pending'], 100, 0]);

  // Budget enforcement rejects excessive joins
  assert.throws(
    () =>
      compileObjectProjection(
        filteredRecords,
        {
          objectId: String(orderObj.id),
          properties: ['order_id'],
          traverse: [
            { targetObjectId: String(customerObj.id), properties: ['customer_id'] },
            { relationId: String(nmRel.id), properties: ['tag_name'] },
          ],
          budget: { maxJoins: 2 },
        },
        { rawConstraints }
      ),
    /JOIN|预算|budget/i
  );

  // Verify buildGuardedPgQueryPlan keeps baseParams without colliding with RLS placeholders
  const rlsUser = {
    id: 'u_rls_obda',
    name: 'RLS User',
    role: 'analyst',
    email: 'rls@x.com',
    delegationUid: 'rls_obda',
    accountType: 'personal',
    policies: {
      'public.orders': {
        visible: true,
        allowSampleValues: false,
        rowRule: { column: 'status', values: ['paid'] },
        columns: { order_id: 'allow', amount: 'allow', status: 'allow', customer_id: 'allow', is_deleted: 'allow' },
      },
      'public.customer': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { customer_id: 'allow', segment: 'allow' },
      },
      'public.rel_order_tag': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { order_id: 'allow', tag_id: 'allow' },
      },
      'public.tag': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { tag_id: 'allow', tag_name: 'allow' },
      },
    },
  } as unknown as ServerUserRecord;

  const plan = buildGuardedPgQueryPlan(compiled.sql, rlsUser, {
    blockSelectStar: true,
    maxRows: compiled.limit,
    enforceRlsPredicates: true,
    baseParams: compiled.params,
  });
  assert.equal(plan.params.length, 4); // 3 baseParams (array + amount + AST constraint) + 1 RLS param
  assert.deepEqual(plan.params[0], ['paid', 'pending']);
  assert.equal(plan.params[1], 100);
  assert.equal(plan.params[2], 0);
  assert.equal(plan.params[3], 'paid');
  assert.ok(plan.rewrittenSql.includes('$4'));

  // Step 3: Policy-version-bound LRU+TTL cache + budget clamping
  const clamped = clampQueryBudget({ maxRows: 9999, maxJoins: 99, maxExecutionMs: 999999, ttlMs: 10 });
  assert.equal(clamped.maxRows, 200);
  assert.equal(clamped.maxJoins, 6);
  assert.equal(clamped.maxExecutionMs, 8000);
  assert.equal(clamped.ttlMs, 1000);

  const cache = new PolicyBoundAboxCache<string>(16, 2000);
  const k1 = buildPolicyBoundCacheKey({
    userId: 'u1',
    role: 'analyst',
    policyVersion: 'p1',
    ontologyVersion: 'v1',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  const kPolicyBump = buildPolicyBoundCacheKey({
    userId: 'u1',
    role: 'analyst',
    policyVersion: 'p2',
    ontologyVersion: 'v1',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  const kOntBump = buildPolicyBoundCacheKey({
    userId: 'u1',
    role: 'analyst',
    policyVersion: 'p1',
    ontologyVersion: 'v2',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  const kOtherUser = buildPolicyBoundCacheKey({
    userId: 'u2',
    role: 'analyst',
    policyVersion: 'p1',
    ontologyVersion: 'v1',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  assert.notEqual(k1.key, kPolicyBump.key);
  assert.notEqual(k1.key, kOntBump.key);
  assert.notEqual(k1.key, kOtherUser.key);

  cache.set(k1.key, 'rows_v1_p1', { policyVersion: 'p1', ontologyVersion: 'v1', ttlMs: 2000 }, 1000);
  assert.equal(cache.get(k1.key, 1500), 'rows_v1_p1');
  assert.equal(cache.get(kPolicyBump.key, 1500), undefined);
  assert.equal(cache.get(kOntBump.key, 1500), undefined);
  assert.equal(cache.get(kOtherUser.key, 1500), undefined);
  assert.equal(cache.get(k1.key, 3500), undefined); // expired
  const stats = cache.stats();
  assert.equal(stats.hits, 1);
  assert.equal(stats.misses, 4);
});


test('P0: listAuthorizedMetrics keeps mandatory default_filters when filter column is denied & evaluates derived formula locally', () => {
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-metric-p0-'));
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    commitLocalBundle(
      {
        terms: [
          {
            id: 't_orders',
            name: '订单',
            type: 'entity',
            scope: 'sales',
          },
          {
            id: 't_aov',
            name: '客单价',
            type: 'metric',
            scope: 'sales',
            formula: 'SUM(gmv_amount) / NULLIF(COUNT(order_id), 0)',
            time_column: 'order_date',
          },
        ],
        mappings: [
          {
            id: 'm_aov',
            term_id: 't_aov',
            table: 'dwd.sales_order_di',
            column: 'gmv_amount',
            aggregation_semantics: 'SUM(gmv_amount)',
            time_column: 'order_date',
          },
          {
            id: 'm_status',
            term_id: 't_orders',
            table: 'dwd.sales_order_di',
            column: 'order_status',
          },
          {
            id: 'm_order_id',
            term_id: 't_orders',
            table: 'dwd.sales_order_di',
            column: 'order_id',
          },
          {
            id: 'm_order_date',
            term_id: 't_orders',
            table: 'dwd.sales_order_di',
            column: 'order_date',
          },
        ],
        relations: [],
        constraints: [
          {
            id: 'c_paid_only',
            target: 't_aov',
            constraint_type: 'business_filter',
            severity: 'warn',
            sql_filter: "order_status = 'paid'",
            description: '仅统计已支付订单',
          },
        ],
        evidence: [],
      },
      'admin'
    );

    const nonAdmin = {
      id: 'u_analyst_p0',
      name: 'Bob',
      role: 'analyst',
      email: 'bob@x.com',
      delegationUid: 'bob',
      accountType: 'personal',
      policies: {
        dwd_sales_order_di: {
          visible: true,
          columns: {
            gmv_amount: 'allow',
            order_id: 'allow',
            order_date: 'allow',
            order_status: 'deny',
          },
          rowFilter: '',
        },
      },
    } as unknown as ServerUserRecord;

    const listed = listAuthorizedMetrics(nonAdmin, {
      hideDeniedColumns: true,
      disableSensitiveSamples: true,
    });
    const aov = listed.metrics.find((m) => m.id === 't_aov');
    assert.ok(aov, 't_aov should be listed for authorized analyst');
    assert.ok(
      aov.default_filters.some((f) => f.includes('order_status')),
      'mandatory default_filter must NOT be dropped when non-admin denies filter column'
    );

    const evalRes = evaluateLocalMetricOnBaseline({
      metric: aov,
      caller: nonAdmin,
      groupCols: [],
      timeGrain: 'month',
      whereClauses: aov.default_filters,
      limit: 10,
      baselineRows: [
        { order_id: 'o1', gmv_amount: 100, order_date: '2025-05-01', order_status: 'paid' },
        { order_id: 'o2', gmv_amount: 200, order_date: '2025-05-12', order_status: 'paid' },
        { order_id: 'o3', gmv_amount: 999, order_date: '2025-05-20', order_status: 'cancelled' },
      ],
    });
    assert.ok(evalRes, 'baseline metric evaluation should succeed without SQL engine');
    assert.ok(evalRes.columns.includes('time_bucket'));
    assert.ok(evalRes.columns.includes('gmv_amount_value'));
    assert.equal(evalRes.rows.length, 1);
    assert.equal(evalRes.rows[0].gmv_amount_value, 150);
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P1: hybrid synonyms + custom synonyms drive browseLocalSemantics and resolveLocalSemantics', () => {
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-syn-'));
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    saveCustomSynonyms(tmpDir, [['客单价', 'AOV', 'avg_ticket']]);
    commitLocalBundle(
      {
        terms: [
          { id: 't_gmv', name: 'GMV', type: 'metric', scope: 'sales', definition: '成交总额' },
          { id: 't_ticket', name: 'avg_ticket', type: 'metric', scope: 'sales', definition: '平均每单金额' },
        ],
        mappings: [
          { id: 'm_gmv', term_id: 't_gmv', table: 'sales.orders', column: 'gmv_amount' },
          { id: 'm_ticket', term_id: 't_ticket', table: 'sales.orders', column: 'ticket_amount' },
        ],
        relations: [],
        constraints: [],
        evidence: [],
      },
      'admin'
    );

    const admin = {
      id: 'u_admin',
      name: 'Admin',
      role: 'admin',
      email: 'admin@x.com',
      delegationUid: 'admin',
      accountType: 'personal',
      policies: {
        'sales.orders': { visible: true, columns: { gmv_amount: 'allow', ticket_amount: 'allow' }, rowFilter: '' },
      },
    } as unknown as ServerUserRecord;

    const browseRes = browseLocalSemantics('销售额', admin, {
      hideDeniedColumns: true,
      disableSensitiveSamples: true,
    });
    assert.ok(
      browseRes.items.some((i) => String((i as Record<string, unknown>).id || '') === 't_gmv'),
      '销售额 should recall GMV via builtin synonym'
    );

    const resolveRes = resolveLocalSemantics(['客单价'], admin, {
      hideDeniedColumns: true,
      disableSensitiveSamples: true,
    });
    assert.ok(
      resolveRes.resolved[0]?.terms.some((t) => t.id === 't_ticket'),
      '客单价 should resolve avg_ticket via custom synonym'
    );
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P2: indirect impact analysis, eval assertions & publish gate, and enhanced dbt YAML', () => {
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-p2-'));
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    const records = structuredClone(golden.records);
    records.terms.push({
      id: 't_arpu',
      name: 'ARPU',
      type: 'metric',
      scope: 'sales',
      formula: 'SUM(t_gmv) / COUNT(t_customer)',
      time_column: 'order_date',
    });
    commitLocalBundle(records, 'admin');

    const evalCase = addGoldenEvalCase(tmpDir, {
      question: '查询客户GMV',
      expectedTerms: ['客户', 'GMV'],
      expectedConstraints: ['c_valid_order'],
      expectDerivedFormula: 'SUM(t_gmv)',
    });
    const impact = analyzeOntologyImpact(records, 'terms', 't_gmv', [], [evalCase]);
    assert.ok(impact.affectedDerivedMetrics.some((d) => d.id === 't_arpu'));
    assert.ok(impact.affectedEvalCases.some((c) => c.id === evalCase.id));

    const relImpact = analyzeOntologyImpact(records, 'relations', 'r_cust_ord_default', [], [evalCase]);
    assert.ok(relImpact.affectedDefaultPaths.some((p) => p.id === 'r_cust_ord_default'));

    const adminUser = {
      id: 'u_admin_p2',
      name: 'Admin',
      role: 'admin',
      email: 'admin@x.com',
      delegationUid: 'admin',
      accountType: 'personal',
      policies: {},
    } as unknown as ServerUserRecord;

    // Publish gate should block a consistent update that causes Golden Eval regression
    const regProp = stageLocalProposal(adminUser, {
      family: 'terms',
      operation: 'upsert',
      record: {
        id: 't_gmv',
        name: '无关指标XYZ',
        type: 'metric',
        scope: 'sales',
        aliases: [],
      },
      reason: 'simulate golden eval regression without breaking consistency',
    });
    assert.throws(
      () => publishLocalProposal(regProp.id, 'admin', { enforceEvalGate: true }),
      /回归|Golden Eval|退化|regression/i
    );

    // Enhanced dbt YAML with anchor/alias, multiline description, and semantic_models
    const richDbt = `
version: 2
x-common-desc: &common_desc
  description: |
    多行描述第一行
    多行描述第二行
models:
  - name: fct_orders
    description: |
      订单事实表
      含支付金额
    columns:
      - name: order_id
        <<: *common_desc
semantic_models:
  - name: orders_sm
    entities:
      - name: order
        type: primary
    measures:
      - name: total_revenue
        agg: sum
        expr: gmv_amount
        description: 总营收
    dimensions:
      - name: order_date
        type: time
`;
    const parsed = parseExternalOntology(richDbt, 'dbt_yaml');
    assert.equal(parsed.detected_format, 'dbt_yaml');
    assert.ok(parsed.terms.some((t) => String(t.definition || '').includes('订单事实表')));
    assert.ok(parsed.terms.some((t) => String(t.name || '').includes('total_revenue') || String(t.definition || '').includes('总营收')));
    assert.ok(parsed.mappings.some((m) => String(m.aggregation_semantics || '').toUpperCase().includes('SUM')));
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P0-P2 Object Semantics: FK lifting, table roles, bridge N:M, clustering, doc+sample, disambiguation, and RBAC entity visibility', () => {
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-obj-'));
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    const built = buildOntologyFromSchema(
      {
        schema: 'public',
        document_text: '订单（又称 交易单）\n订单状态：待支付 -> 已支付 -> 已发货 -> 已完成\n唯一标识：order_no',
        tables: [
          {
            name: 'customer',
            comment: '客户',
            columns: [
              { name: 'customer_id', type: 'bigint', is_pk: true, sample_values: ['C1', 'C2', 'C3'] },
              { name: 'customer_code', type: 'varchar', is_unique: true },
            ],
          },
          {
            name: 'orders_2024',
            comment: '订单',
            columns: [
              { name: 'order_id', type: 'bigint', is_pk: true },
              { name: 'order_no', type: 'varchar' },
              { name: 'customer_id', type: 'bigint', sample_values: ['C1', 'C2'] },
              { name: 'order_status', type: 'varchar', enum_values: ['待支付', '已支付'] },
              { name: 'amount', type: 'numeric' },
              { name: 'created_at', type: 'timestamp' },
            ],
          },
          {
            name: 'orders_2025',
            comment: '订单',
            columns: [
              { name: 'order_id', type: 'bigint', is_pk: true },
              { name: 'order_no', type: 'varchar' },
              { name: 'customer_id', type: 'bigint', sample_values: ['C2', 'C3'] },
            ],
          },
          {
            name: 'order_item',
            comment: '订单明细',
            columns: [
              { name: 'item_id', type: 'bigint', is_pk: true },
              { name: 'order_id', type: 'bigint' },
              { name: 'sku_code', type: 'varchar' },
            ],
          },
          {
            name: 'tag',
            comment: '标签',
            columns: [
              { name: 'tag_id', type: 'bigint', is_pk: true },
              { name: 'tag_name', type: 'varchar' },
            ],
          },
          {
            name: 'rel_order_tag',
            comment: '订单标签关联',
            columns: [
              { name: 'order_id', type: 'bigint', is_pk: true },
              { name: 'tag_id', type: 'bigint', is_pk: true },
            ],
          },
          {
            name: 'dim_region',
            comment: '地区维度',
            columns: [
              { name: 'region_code', type: 'varchar', is_pk: true },
              { name: 'region_name', type: 'varchar' },
            ],
          },
          {
            name: 'dws_order_daily',
            comment: '订单日汇总',
            columns: [
              { name: 'dt', type: 'date' },
              { name: 'gmv_amount', type: 'numeric' },
              { name: 'order_cnt', type: 'bigint' },
            ],
          },
          {
            schema: 'crm',
            system_source: 'crm_sys',
            name: 'account',
            comment: 'CRM账户',
            columns: [
              { name: 'acct_id', type: 'bigint', is_pk: true, sample_values: ['A1', 'A2'] },
              { name: 'owner_name', type: 'varchar' },
              { name: 'lead_stage', type: 'varchar' },
            ],
          },
          {
            schema: 'fin',
            system_source: 'fin_sys',
            name: 'account',
            comment: '财务科目',
            columns: [
              { name: 'gl_code', type: 'varchar', is_pk: true, sample_values: ['6001', '6002'] },
              { name: 'debit_flag', type: 'varchar' },
              { name: 'ledger_level', type: 'int' },
            ],
          },
        ],
        foreign_keys: [
          { source_table: 'order_item', source_column: 'order_id', target_table: 'orders_2024', target_column: 'order_id' },
          { source_table: 'rel_order_tag', source_column: 'order_id', target_table: 'orders_2024', target_column: 'order_id' },
          { source_table: 'rel_order_tag', source_column: 'tag_id', target_table: 'tag', target_column: 'tag_id' },
        ],
      },
      { sourceName: 'dw_test' }
    );

    const btRels = built.relations.filter((r) => r.relation_type === 'belongs_to');
    assert.ok(btRels.length > 0);
    for (const r of btRels) {
      assert.ok(String(r.source).startsWith('obj_'), `Expected obj_ source, got ${r.source}`);
      assert.ok(String(r.target).startsWith('obj_'), `Expected obj_ target, got ${r.target}`);
      assert.equal(r.domain, 'entity');
      assert.equal(r.range, 'entity');
      assert.ok(Array.isArray(r.join_keys) && r.join_keys.length > 0);
    }

    assert.ok(btRels.some((r) => String(r.target).includes('customer') && r.source_kind === 'inferred_fk_sample'));

    const orderObj = built.terms.find((t) => t.id === 'obj_public_order') as Record<string, any>;
    assert.ok(orderObj);
    assert.equal(orderObj.source_tables.length, 2);
    assert.ok(orderObj.aliases.includes('交易单'));
    assert.ok(orderObj.identity.business_keys.includes('order_no'));
    assert.ok(orderObj.business_lifecycle.states.includes('已完成'));

    const rolesByTbl = new Map(
      built.terms.filter((t) => t.type === 'entity').map((t) => [t.canonical_table, t.object_kind])
    );
    assert.equal(rolesByTbl.get('public.rel_order_tag'), 'bridge');
    assert.equal(rolesByTbl.get('public.dim_region'), 'dimension');
    assert.equal(rolesByTbl.get('public.dws_order_daily'), 'summary');

    assert.ok(built.relations.some((r) => r.relation_type === 'contains' && r.source === 'obj_public_order' && r.target === 'obj_public_order_item'));
    assert.ok(built.relations.some((r) => r.relation_type === 'associated_with' && r.cardinality === 'N:M' && r.via_table === 'public.rel_order_tag'));
    assert.ok(built.disambiguation_candidates.some((d) => d.classification === 'homonym_conflict'));

    // Verify Node RBAC preserves obj_* and lifted relation only when both endpoints have allowed properties
    commitLocalBundle(
      {
        terms: built.terms,
        mappings: built.mappings,
        relations: built.relations,
        constraints: built.constraints,
        evidence: built.evidence,
      },
      'admin'
    );
    const ordOnlyUser = {
      id: 'u_ord_only',
      name: 'OrdOnly',
      role: 'analyst',
      email: 'o@x.com',
      delegationUid: 'ord',
      accountType: 'personal',
      policies: {
        'public.orders_2024': {
          visible: true,
          allowSampleValues: false,
          rowRule: null,
          columns: { order_id: 'allow', customer_id: 'allow', order_no: 'allow', order_status: 'allow', amount: 'allow', created_at: 'allow' },
        },
        'public.customer': {
          visible: false,
          allowSampleValues: false,
          rowRule: null,
          columns: { customer_id: 'deny' },
        },
      },
    } as unknown as ServerUserRecord;
    const bothUser = {
      id: 'u_both',
      name: 'Both',
      role: 'analyst',
      email: 'b@x.com',
      delegationUid: 'both',
      accountType: 'personal',
      policies: {
        'public.orders_2024': {
          visible: true,
          allowSampleValues: false,
          rowRule: null,
          columns: { order_id: 'allow', customer_id: 'allow', order_no: 'allow', order_status: 'allow', amount: 'allow', created_at: 'allow' },
        },
        'public.customer': {
          visible: true,
          allowSampleValues: false,
          rowRule: null,
          columns: { customer_id: 'allow', customer_code: 'allow' },
        },
      },
    } as unknown as ServerUserRecord;
    const bothView = getLocalWorkspaceSnapshot(bothUser, { hideDeniedColumns: true, disableSensitiveSamples: true });
    assert.ok(bothView.terms.some((t) => t.id === 'obj_public_order'));
    assert.ok(bothView.terms.some((t) => t.id === 'obj_public_customer'));
    assert.ok(
      bothView.relations.some(
        (r) => r.source === 'obj_public_order' && r.target === 'obj_public_customer' && r.relation_type === 'belongs_to'
      )
    );

    const ordView = getLocalWorkspaceSnapshot(ordOnlyUser, { hideDeniedColumns: true, disableSensitiveSamples: true });
    assert.ok(ordView.terms.some((t) => t.id === 'obj_public_order'));
    assert.ok(!ordView.terms.some((t) => t.id === 'obj_public_customer'));
    assert.ok(!ordView.relations.some((r) => r.target === 'obj_public_customer'));
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('OBDA 3-Step: projection compiler (1:N + N:M + parameterized IN + raw constraints + budget + RLS baseParams), profile_summary, and policy-bound cache', () => {
  // Step 2: profile_summary emitted without raw sample_values by default (and no plaintext PII)
  const built = buildOntologyFromSchema(
    {
      schema: 'public',
      tables: [
        {
          name: 'customer',
          comment: '客户',
          columns: [
            { name: 'customer_id', type: 'bigint', is_pk: true, sample_values: ['C1', 'C2', 'C3'] },
            { name: 'phone', type: 'varchar', sample_values: ['13800138000', '13900139000'] },
            { name: 'segment', type: 'varchar', sample_values: ['VIP', 'VIP', 'SMB'] },
          ],
        },
        {
          name: 'orders',
          comment: '订单',
          columns: [
            { name: 'order_id', type: 'bigint', is_pk: true },
            { name: 'customer_id', type: 'bigint', sample_values: ['C1', 'C2'] },
            { name: 'amount', type: 'numeric' },
            { name: 'status', type: 'varchar', sample_values: ['paid', 'pending'] },
            { name: 'is_deleted', type: 'int' },
          ],
        },
        {
          name: 'tag',
          comment: '标签',
          columns: [
            { name: 'tag_id', type: 'bigint', is_pk: true },
            { name: 'tag_name', type: 'varchar', sample_values: ['VIP', 'NEW'] },
          ],
        },
        {
          name: 'rel_order_tag',
          comment: '订单标签关联',
          columns: [
            { name: 'order_id', type: 'bigint', is_pk: true },
            { name: 'tag_id', type: 'bigint', is_pk: true },
          ],
        },
      ],
      foreign_keys: [
        { source_table: 'orders', source_column: 'customer_id', target_table: 'customer', target_column: 'customer_id' },
        { source_table: 'rel_order_tag', source_column: 'order_id', target_table: 'orders', target_column: 'order_id' },
        { source_table: 'rel_order_tag', source_column: 'tag_id', target_table: 'tag', target_column: 'tag_id' },
      ],
    },
    { sourceName: 'obda_test' }
  );

  for (const m of built.mappings) {
    assert.equal(m.sample_values, undefined, `Raw sample_values should not be persisted on ${m.column}`);
  }
  const phoneMap = built.mappings.find((m) => m.column === 'phone') as Record<string, any>;
  assert.ok(phoneMap?.profile_summary);
  assert.equal(phoneMap.profile_summary.has_pii_pattern, true);
  assert.equal(phoneMap.profile_summary.value_fingerprints, undefined);
  assert.ok(!JSON.stringify(phoneMap).includes('13800138000'));

  const segMap = built.mappings.find((m) => m.column === 'segment') as Record<string, any>;
  assert.ok(segMap?.profile_summary);
  assert.equal(segMap.profile_summary.sample_count, 3);
  assert.equal(segMap.profile_summary.distinct_count, 2);
  assert.ok(Array.isArray(segMap.profile_summary.value_fingerprints) && segMap.profile_summary.value_fingerprints.length > 0);
  assert.ok(!JSON.stringify(segMap.profile_summary).includes('VIP'));

  // Explicit opt-in keeps sample_values for non-PII columns only
  const optIn = buildOntologyFromSchema(
    {
      schema: 'public',
      tables: [
        {
          name: 'customer',
          columns: [
            { name: 'segment', type: 'varchar', sample_values: ['VIP', 'SMB'] },
            { name: 'phone', type: 'varchar', sample_values: ['13800138000'] },
          ],
        },
      ],
    },
    { sourceName: 'opt_in_test', persistRawSamples: true }
  );
  const optSeg = optIn.mappings.find((m) => m.column === 'segment') as Record<string, any>;
  const optPhone = optIn.mappings.find((m) => m.column === 'phone') as Record<string, any>;
  assert.deepEqual(optSeg.sample_values, ['VIP', 'SMB']);
  assert.equal(optPhone.sample_values, undefined);

  // Step 1: Mapping-driven object projection with belongs_to + N:M bridge + parameterized IN + mandatory raw sql_filter
  const rawConstraints = [
    {
      id: 'c_active_only',
      table: 'public.orders',
      sql_filter: 'is_deleted = 0',
      scope: 'orders',
    },
  ];
  // Filtered view intentionally omits is_deleted property and raw constraint to simulate denied filter column
  const filteredRecords = {
    terms: built.terms,
    mappings: built.mappings.filter((m) => m.column !== 'is_deleted'),
    relations: built.relations,
    constraints: [],
  };

  const nmRel = built.relations.find(
    (r) => r.relation_type === 'associated_with' && r.cardinality === 'N:M'
  );
  assert.ok(nmRel);

  const orderObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.orders');
  const customerObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.customer');
  assert.ok(orderObj && customerObj);

  const compiled = compileObjectProjection(
    filteredRecords,
    {
      objectId: String(orderObj.id),
      properties: ['order_id', 'amount', 'status'],
      filters: [
        { property: 'status', operator: 'IN', value: ['paid', 'pending'] },
        { property: 'amount', operator: '>=', value: 100 },
      ],
      traverse: [
        { targetObjectId: String(customerObj.id), properties: ['customer_id', 'segment'], joinType: 'INNER' },
        { relationId: String(nmRel.id), properties: ['tag_name'], joinType: 'LEFT' },
      ],
      orderBy: [{ property: 'amount', direction: 'DESC' }],
      limit: 500, // should be clamped to budget.maxRows (100 default, 200 hard cap)
    },
    { rawConstraints }
  );

  assert.equal(compiled.limit, 100);
  assert.equal(compiled.estimatedJoins, 3); // 1 for customer + 2 for N:M bridge
  assert.ok(compiled.sql.includes('"public"."rel_order_tag"'));
  assert.ok(compiled.sql.includes('("t0"."is_deleted" = $3)'));
  assert.ok(compiled.sql.includes('ANY($1::text[])') && compiled.sql.includes('$2'));
  assert.ok(!compiled.sql.includes('paid'));
  assert.deepEqual(compiled.params, [['paid', 'pending'], 100, 0]);

  // Budget enforcement rejects excessive joins
  assert.throws(
    () =>
      compileObjectProjection(
        filteredRecords,
        {
          objectId: String(orderObj.id),
          properties: ['order_id'],
          traverse: [
            { targetObjectId: String(customerObj.id), properties: ['customer_id'] },
            { relationId: String(nmRel.id), properties: ['tag_name'] },
          ],
          budget: { maxJoins: 2 },
        },
        { rawConstraints }
      ),
    /JOIN|预算|budget/i
  );

  // Verify buildGuardedPgQueryPlan keeps baseParams without colliding with RLS placeholders
  const rlsUser = {
    id: 'u_rls_obda',
    name: 'RLS User',
    role: 'analyst',
    email: 'rls@x.com',
    delegationUid: 'rls_obda',
    accountType: 'personal',
    policies: {
      'public.orders': {
        visible: true,
        allowSampleValues: false,
        rowRule: { column: 'status', values: ['paid'] },
        columns: { order_id: 'allow', amount: 'allow', status: 'allow', customer_id: 'allow', is_deleted: 'allow' },
      },
      'public.customer': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { customer_id: 'allow', segment: 'allow' },
      },
      'public.rel_order_tag': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { order_id: 'allow', tag_id: 'allow' },
      },
      'public.tag': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { tag_id: 'allow', tag_name: 'allow' },
      },
    },
  } as unknown as ServerUserRecord;

  const plan = buildGuardedPgQueryPlan(compiled.sql, rlsUser, {
    blockSelectStar: true,
    maxRows: compiled.limit,
    enforceRlsPredicates: true,
    baseParams: compiled.params,
  });
  assert.equal(plan.params.length, 4); // 3 baseParams (array + amount + AST constraint) + 1 RLS param
  assert.deepEqual(plan.params[0], ['paid', 'pending']);
  assert.equal(plan.params[1], 100);
  assert.equal(plan.params[2], 0);
  assert.equal(plan.params[3], 'paid');
  assert.ok(plan.rewrittenSql.includes('$4'));

  // Step 3: Policy-version-bound LRU+TTL cache + budget clamping
  const clamped = clampQueryBudget({ maxRows: 9999, maxJoins: 99, maxExecutionMs: 999999, ttlMs: 10 });
  assert.equal(clamped.maxRows, 200);
  assert.equal(clamped.maxJoins, 6);
  assert.equal(clamped.maxExecutionMs, 8000);
  assert.equal(clamped.ttlMs, 1000);

  const cache = new PolicyBoundAboxCache<string>(16, 2000);
  const k1 = buildPolicyBoundCacheKey({
    userId: 'u1',
    role: 'analyst',
    policyVersion: 'p1',
    ontologyVersion: 'v1',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  const kPolicyBump = buildPolicyBoundCacheKey({
    userId: 'u1',
    role: 'analyst',
    policyVersion: 'p2',
    ontologyVersion: 'v1',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  const kOntBump = buildPolicyBoundCacheKey({
    userId: 'u1',
    role: 'analyst',
    policyVersion: 'p1',
    ontologyVersion: 'v2',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  const kOtherUser = buildPolicyBoundCacheKey({
    userId: 'u2',
    role: 'analyst',
    policyVersion: 'p1',
    ontologyVersion: 'v1',
    requestPayload: { objectId: 'obj_public_order', limit: 10 },
  });
  assert.notEqual(k1.key, kPolicyBump.key);
  assert.notEqual(k1.key, kOntBump.key);
  assert.notEqual(k1.key, kOtherUser.key);

  cache.set(k1.key, 'rows_v1_p1', { policyVersion: 'p1', ontologyVersion: 'v1', ttlMs: 2000 }, 1000);
  assert.equal(cache.get(k1.key, 1500), 'rows_v1_p1');
  assert.equal(cache.get(kPolicyBump.key, 1500), undefined);
  assert.equal(cache.get(kOntBump.key, 1500), undefined);
  assert.equal(cache.get(kOtherUser.key, 1500), undefined);
  assert.equal(cache.get(k1.key, 3500), undefined); // expired
  const stats = cache.stats();
  assert.equal(stats.hits, 1);
  assert.equal(stats.misses, 4);
});

test('P0-P2 Audit Fixes: multi-hop traversal, aggregates, dialects, tightened constraint scoping, trusted CTE filter, disambiguation persistence, and OWL axioms', () => {
  // 1) Multi-hop OBDA (Order -> OrderItem -> Product) + cross-object filter + aggregates + dialects + trusted CTE without column grant
  const built = buildOntologyFromSchema(
    {
      schema: 'public',
      tables: [
        {
          name: 'orders',
          comment: '订单',
          columns: [
            { name: 'order_id', type: 'bigint', is_pk: true },
            { name: 'status', type: 'varchar' },
            { name: 'is_deleted', type: 'int' },
          ],
        },
        {
          name: 'order_item',
          comment: '订单明细',
          columns: [
            { name: 'item_id', type: 'bigint', is_pk: true },
            { name: 'order_id', type: 'bigint' },
            { name: 'product_id', type: 'bigint' },
            { name: 'line_amount', type: 'numeric' },
          ],
        },
        {
          name: 'product',
          comment: '商品',
          columns: [
            { name: 'product_id', type: 'bigint', is_pk: true },
            { name: 'category', type: 'varchar' },
          ],
        },
      ],
      foreign_keys: [
        { source_table: 'order_item', source_column: 'order_id', target_table: 'orders', target_column: 'order_id' },
        { source_table: 'order_item', source_column: 'product_id', target_table: 'product', target_column: 'product_id' },
      ],
    },
    { sourceName: 'multihop_test' }
  );

  const ordObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.orders')!;
  const itemObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.order_item')!;
  const prodObj = built.terms.find((t) => t.type === 'entity' && t.canonical_table === 'public.product')!;

  const rawConstraints = [
    { id: 'c_orders_active', table: 'public.orders', sql_filter: 'is_deleted = 0' },
    // Unscoped constraint (no target, no table) MUST NOT be broadcast globally
    { id: 'c_unscoped', sql_filter: 'tenant_id = 999' },
  ];
  const filteredRecords = {
    terms: built.terms,
    mappings: built.mappings.filter((m) => m.column !== 'is_deleted'),
    relations: built.relations,
    constraints: [],
  };

  const compiledAgg = compileObjectProjection(
    filteredRecords,
    {
      objectId: String(ordObj.id),
      properties: [],
      traverse: [
        { targetObjectId: String(itemObj.id), properties: [], joinType: 'INNER' },
        { fromObjectId: String(itemObj.id), targetObjectId: String(prodObj.id), properties: ['category'], joinType: 'INNER' },
      ],
      filters: [
        { objectId: String(prodObj.id), property: 'category', operator: 'IN', value: ['books', 'electronics'] },
      ],
      aggregates: [
        { function: 'SUM', objectId: String(itemObj.id), property: 'line_amount', alias: 'total_sales' },
        { function: 'COUNT', alias: 'row_cnt' },
      ],
      groupBy: [{ objectId: String(prodObj.id), property: 'category' }],
      orderBy: [{ objectId: String(prodObj.id), property: 'category', direction: 'ASC' }],
      dialect: 'postgres',
      limit: 50,
    },
    { rawConstraints }
  );

  assert.equal(compiledAgg.estimatedJoins, 2);
  assert.ok(compiledAgg.sql.includes('SUM(') && compiledAgg.sql.includes('GROUP BY'));
  assert.ok(compiledAgg.sql.includes('"t0"."is_deleted" = $2'), `Expected alias-qualified parameterized constraint, got: ${compiledAgg.sql}`);
  assert.deepEqual(compiledAgg.params, [['books', 'electronics'], 0]);
  assert.deepEqual(compiledAgg.guardParams, [['books', 'electronics']]);
  assert.ok(!compiledAgg.sql.includes('tenant_id = 999'), 'Unscoped constraint must not broadcast globally');
  assert.ok(!compiledAgg.guardSql.includes('is_deleted'), 'guardSql should omit TBox constraint');
  assert.equal(compiledAgg.appliedConstraints.length, 1);
  assert.equal(compiledAgg.appliedConstraints[0].table, 'public.orders');
  assert.equal(compiledAgg.appliedConstraints[0].filter_ast?.kind, 'compare');

  // Verify sqlite and pyformat dialects
  const compiledSqlite = compileObjectProjection(
    filteredRecords,
    {
      objectId: String(ordObj.id),
      properties: ['order_id'],
      filters: [{ property: 'status', operator: 'IN', value: ['paid', 'shipped'] }],
      dialect: 'sqlite',
      limit: 10,
    },
    { rawConstraints }
  );
  assert.ok(compiledSqlite.sql.includes('IN (?, ?)'));
  assert.ok(compiledSqlite.sql.includes('("t0"."is_deleted" = ?)'));
  assert.deepEqual(compiledSqlite.params, ['paid', 'shipped', 0]);

  const compiledPy = compileObjectProjection(
    filteredRecords,
    {
      objectId: String(ordObj.id),
      properties: ['order_id'],
      filters: [{ property: 'status', operator: '=', value: 'paid' }],
      dialect: 'pyformat',
      limit: 10,
    },
    { rawConstraints }
  );
  assert.ok(compiledPy.sql.includes('%s'));

  // Unsafe SQL filters (subqueries, function calls, DDL/comments) must be rejected by strict AST whitelist
  for (const badFilter of [
    '1=1; DROP TABLE orders',
    'EXISTS (SELECT 1 FROM pg_shadow)',
    "pg_read_binary_file('/etc/passwd') = 'x'",
    "status = 'paid' OR (SELECT 1) = 1",
  ]) {
    assert.throws(
      () =>
        compileObjectProjection(
          filteredRecords,
          { objectId: String(ordObj.id), properties: ['order_id'] },
          { rawConstraints: [{ id: 'c_evil', table: 'public.orders', sql_filter: badFilter }] }
        ),
      /不安全|拒绝|禁止|非法/
    );
  }

  // Structured filter_ast compiles directly with table alias qualification & bound params
  const astCompiled = compileObjectProjection(
    filteredRecords,
    { objectId: String(ordObj.id), properties: ['order_id'], dialect: 'postgres' },
    {
      rawConstraints: [
        {
          id: 'c_ast',
          table: 'public.orders',
          filter_ast: {
            kind: 'and',
            items: [
              { kind: 'compare', column: 'is_deleted', operator: '=', value: 0 },
              { kind: 'in', column: 'status', values: ['paid', 'shipped'] },
            ],
          },
        },
      ],
    }
  );
  assert.ok(astCompiled.sql.includes('"t0"."is_deleted" = $1'));
  assert.ok(astCompiled.sql.includes('"t0"."status" IN ($2, $3)'));
  assert.deepEqual(astCompiled.params, [0, 'paid', 'shipped']);

  // Trusted TBox filter injected inside CTE even when is_deleted is DENIED to the user (zero false 403!)
  const restrictedUser = {
    id: 'u_no_del',
    name: 'NoDel',
    role: 'analyst',
    email: 'n@x.com',
    delegationUid: 'nodel',
    accountType: 'personal',
    policies: {
      'public.orders': {
        visible: true,
        allowSampleValues: false,
        rowRule: { column: 'status', values: ['paid'] },
        columns: { order_id: 'allow', status: 'allow', is_deleted: 'deny' },
      },
      'public.order_item': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { item_id: 'allow', order_id: 'allow', product_id: 'allow', line_amount: 'allow' },
      },
      'public.product': {
        visible: true,
        allowSampleValues: false,
        rowRule: null,
        columns: { product_id: 'allow', category: 'allow' },
      },
    },
  } as unknown as ServerUserRecord;

  const plan = buildGuardedPgQueryPlan(compiledAgg.guardSql, restrictedUser, {
    blockSelectStar: true,
    maxRows: compiledAgg.limit,
    enforceRlsPredicates: true,
    baseParams: compiledAgg.guardParams,
    trustedConstraints: compiledAgg.appliedConstraints,
  });
  assert.ok(plan.rewrittenSql.includes('("is_deleted" = $3)'), `Expected parameterized constraint in CTE, got: ${plan.rewrittenSql}`);
  assert.deepEqual(plan.params, [['books', 'electronics'], 'paid', 0]);

  // PG guard must ALSO reject malicious raw sql_filter passed via trustedConstraints (no raw splicing!)
  assert.throws(
    () =>
      buildGuardedPgQueryPlan(compiledAgg.guardSql, restrictedUser, {
        blockSelectStar: true,
        maxRows: compiledAgg.limit,
        enforceRlsPredicates: true,
        baseParams: compiledAgg.guardParams,
        trustedConstraints: [
          { id: 'c_bad_pg', table: 'public.orders', sql_filter: "EXISTS (SELECT 1 FROM pg_shadow)" },
        ],
      }),
    /AST 白名单|安全拦截|禁止/
  );

  // Equivalent-class relation transfer must validate peer physical mappings & NOT blindly copy join_keys
  const eqRecords = {
    terms: [
      { id: 'obj_a', name: 'A', type: 'entity', canonical_table: 'public.tbl_a' },
      { id: 'obj_b_diff', name: 'B_Diff', type: 'entity', canonical_table: 'public.tbl_b' },
      { id: 'obj_b_match', name: 'B_Match', type: 'entity', canonical_table: 'public.tbl_b_ok' },
      { id: 'obj_b_type_bad', name: 'B_TypeBad', type: 'entity', canonical_table: 'public.tbl_b_bad' },
      { id: 'obj_b_same', name: 'B_Same', type: 'entity', canonical_table: 'public.tbl_a' },
      { id: 'obj_target', name: 'Target', type: 'entity', canonical_table: 'public.tbl_target' },
    ],
    mappings: [
      { id: 'm1', term_id: 'p_a_fk', table: 'public.tbl_a', column: 'target_id', data_type: 'bigint' },
      { id: 'm2', term_id: 'p_b_other', table: 'public.tbl_b', column: 'other_key', data_type: 'bigint' },
      { id: 'm3', term_id: 'p_bok_fk', table: 'public.tbl_b_ok', column: 'target_id', data_type: 'integer' },
      { id: 'm4', term_id: 'p_bbad_fk', table: 'public.tbl_b_bad', column: 'target_id', data_type: 'varchar' },
      { id: 'm5', term_id: 'p_t_pk', table: 'public.tbl_target', column: 'target_id', data_type: 'bigint' },
    ],
    relations: [
      { id: 'eq_diff', source: 'obj_a', relation_type: 'equivalent_class', target: 'obj_b_diff' },
      { id: 'eq_match', source: 'obj_a', relation_type: 'equivalent_class', target: 'obj_b_match' },
      { id: 'eq_type_bad', source: 'obj_a', relation_type: 'equivalent_class', target: 'obj_b_type_bad' },
      { id: 'eq_same', source: 'obj_a', relation_type: 'equivalent_class', target: 'obj_b_same' },
      {
        id: 'rel_a_t',
        source: 'obj_a',
        relation_type: 'links_to',
        target: 'obj_target',
        join_keys: [{ source_table: 'public.tbl_a', source_column: 'target_id', target_table: 'public.tbl_target', target_column: 'target_id' }],
      },
    ],
    constraints: [],
  };
  const eqGraph = compileOntologyGraph(eqRecords);
  const infDiff = eqGraph.inferredObjectRelations.find((e) => e.axiom === 'equivalent_class' && e.source === 'obj_b_diff');
  assert.ok(infDiff && infDiff.joinKeys.length === 0, 'Missing column on peer table must drop joinKeys');
  const infTypeBad = eqGraph.inferredObjectRelations.find((e) => e.axiom === 'equivalent_class' && e.source === 'obj_b_type_bad');
  assert.ok(infTypeBad && infTypeBad.joinKeys.length === 0, 'Incompatible type family on peer table must drop joinKeys');
  const infMatch = eqGraph.inferredObjectRelations.find((e) => e.axiom === 'equivalent_class' && e.source === 'obj_b_match');
  assert.ok(infMatch && infMatch.joinKeys.length === 1);
  assert.equal(infMatch!.joinKeys[0].source_table, 'public.tbl_b_ok', 'Matched peer table must remap source_table');
  const infSame = eqGraph.inferredObjectRelations.find((e) => e.axiom === 'equivalent_class' && e.source === 'obj_b_same');
  assert.ok(infSame && infSame.joinKeys.length === 1 && infSame.joinKeys[0].source_table === 'public.tbl_a');

  // 2) Disambiguation candidates persistence roundtrip
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-disambig-'));
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    const disambigList = [{ left_id: 'obj_crm_account', right_id: 'obj_fin_account', classification: 'homonym_conflict' }];
    const committed = commitLocalBundle(
      {
        terms: built.terms,
        mappings: built.mappings,
        relations: built.relations,
        constraints: built.constraints,
        evidence: built.evidence,
        disambiguation_candidates: disambigList,
      },
      'admin'
    );
    assert.equal(committed.disambiguation_candidates_saved, 1);
    const loadedDisambig = loadLocalDisambiguationCandidates(committed.published_version);
    assert.equal(loadedDisambig.candidates.length, 1);
    assert.equal(loadedDisambig.candidates[0].classification, 'homonym_conflict');
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3) OWL/RDFS axiom reasoning: inverse_of, symmetric, transitive, equivalent_class, property_chain, disjoint_with
  const axiomRecords = {
    terms: [
      { id: 'c_dog', name: '犬类', type: 'entity' },
      { id: 'c_mammal', name: '哺乳动物', type: 'entity' },
      { id: 'c_animal', name: '动物', type: 'entity' },
      { id: 'c_plant', name: '植物', type: 'entity' },
      { id: 'c_canine', name: '犬科别名', type: 'entity' },
      { id: 'c_order', name: '订单', type: 'entity' },
      { id: 'c_warehouse', name: '仓库', type: 'entity' },
      { id: 'c_city', name: '城市', type: 'entity' },
    ],
    mappings: [],
    relations: [
      { id: 'r1', source: 'c_dog', relation_type: 'subclass_of', target: 'c_mammal' },
      { id: 'r2', source: 'c_mammal', relation_type: 'subclass_of', target: 'c_animal' },
      { id: 'r3', source: 'c_animal', relation_type: 'disjoint_with', target: 'c_plant' },
      { id: 'r4', source: 'c_dog', relation_type: 'equivalent_class', target: 'c_canine' },
      { id: 'r5', source: 'c_order', relation_type: 'stored_in', target: 'c_warehouse', inverse_of: 'stores' },
      { id: 'r6', source: 'c_warehouse', relation_type: 'located_in', target: 'c_city' },
    ],
    constraints: [
      {
        id: 'pc_order_city',
        property_chain: { first: 'stored_in', second: 'located_in', implies: 'ships_from' },
      },
    ],
  };

  const okRep = checkConsistency(axiomRecords);
  assert.equal(okRep.consistent, true);
  assert.ok(okRep.issues.some((i) => i.code === 'INVERSE_RELATION_HINT'));

  const axioms = inferAxioms(axiomRecords);
  assert.ok(axioms.some((a) => a.axiom === 'transitive' && a.source === 'c_dog' && a.target === 'c_animal'));
  assert.ok(axioms.some((a) => a.axiom === 'symmetric' && a.source === 'c_plant' && a.relation_type === 'disjoint_with' && a.target === 'c_animal'));
  assert.ok(axioms.some((a) => a.axiom === 'inverse_of' && a.source === 'c_warehouse' && a.relation_type === 'stores' && a.target === 'c_order'));
  assert.ok(axioms.some((a) => a.axiom === 'equivalent_class' && a.source === 'c_canine' && a.relation_type === 'subclass_of' && a.target === 'c_mammal'));
  assert.ok(axioms.some((a) => a.axiom === 'property_chain' && a.source === 'c_order' && a.relation_type === 'ships_from' && a.target === 'c_city'));

  const reasonRes = reasonOverOntology(axiomRecords, { ontologyVersion: 'v1', query: '订单' });
  assert.ok(reasonRes.axiom_inferences.length >= 5);

  // Disjoint conflict: c_dog subclass_of c_plant contradicts c_animal disjoint_with c_plant
  const conflictRecords = {
    ...axiomRecords,
    relations: [
      ...axiomRecords.relations,
      { id: 'r_bad', source: 'c_dog', relation_type: 'subclass_of', target: 'c_plant' },
    ],
  };
  const badRep = checkConsistency(conflictRecords);
  assert.equal(badRep.consistent, false);
  assert.ok(badRep.issues.some((i) => i.code === 'DISJOINT_CONFLICT'));
});

test('Unified Ontology Kernel contract: TBox IR, Object Relation, ABox Projection, Reasoning & Metric Projection', () => {
  const contractPath = path.resolve('tests/fixtures/ontology_kernel_contract.json');
  const contract = JSON.parse(fs.readFileSync(contractPath, 'utf-8'));
  const records = contract.records;
  const exp = contract.expectations;

  // 1) Compiled graph stats & canonical normalization
  const graph = compileOntologyGraph(records);
  assert.equal(graph.stats.object_types, exp.object_types);
  assert.equal(graph.stats.multi_shard_objects, exp.multi_shard_objects);
  assert.ok(graph.stats.inherited_properties_count >= exp.inherited_properties_min);
  assert.equal(graph.normalizedTypeById.get('obj_base_doc'), 'entity');

  // Inherited property from subclass_of parent
  const orderObj = graph.objectTypes.get('obj_order');
  assert.ok(orderObj);
  assert.ok(orderObj.properties.some((p) => p.column === 'created_at' && p.inheritedFrom === 'obj_base_doc'));

  // 2) Inverse relation carries reversed join_keys & flipped cardinality
  const invPlaces = graph.inferredObjectRelations.find(
    (e) =>
      e.source === exp.expect_inferred_inverse_join_keys.source &&
      e.relationType === exp.expect_inferred_inverse_join_keys.relation_type &&
      e.target === exp.expect_inferred_inverse_join_keys.target
  );
  assert.ok(invPlaces);
  assert.equal(invPlaces.cardinality, exp.expect_inferred_inverse_join_keys.cardinality);
  assert.equal(invPlaces.joinKeys.length, 1);
  assert.equal(invPlaces.joinKeys[0].source_table, 'public.customer');
  assert.equal(invPlaces.joinKeys[0].target_table, 'public.orders_2024');

  // 3) 2-hop property_chain carries executable chainSteps
  const chainEdge = graph.inferredObjectRelations.find(
    (e) =>
      e.source === exp.expect_executable_property_chain.source &&
      e.relationType === exp.expect_executable_property_chain.relation_type &&
      e.target === exp.expect_executable_property_chain.target
  );
  assert.ok(chainEdge);
  assert.equal(chainEdge.chainSteps?.length, 2);

  // 4) Subsumption-aware domain/range consistency check passes
  const cons = checkConsistency(records);
  assert.equal(cons.consistent, exp.consistent);

  // 5) Diagnostics detect unmapped join key & non-numeric aggregate
  const diagRecords = {
    ...records,
    mappings: [
      ...records.mappings,
      { id: 'm_bad_agg', term_id: 'p_ord_no', table: 'public.orders_2024', column: 'order_no', data_type: 'varchar', aggregation_semantics: 'SUM(order_no)' },
    ],
    relations: [
      ...records.relations,
      {
        id: 'r_bad_jk',
        source: 'obj_order',
        relation_type: 'belongs_to',
        target: 'obj_customer',
        join_keys: [{ source_table: 'public.orders_2024', source_column: 'ghost_fk', target_table: 'public.customer', target_column: 'customer_id' }],
      },
    ],
  };
  const diagCons = checkConsistency(diagRecords);
  assert.ok(diagCons.issues.some((i) => i.code === 'JOIN_KEY_UNMAPPED'));
  assert.ok(diagCons.issues.some((i) => i.code === 'AGGREGATE_TYPE_MISMATCH'));

  // 6) findOntologyPaths excludes has_property and exposes kernel inferred edges with provenance
  const hpPath = findOntologyPaths(records, 'obj_order', 'p_ord_amt');
  assert.equal(hpPath.join_path_found, false);
  const infPath = findOntologyPaths(records, 'obj_order', 'obj_city');
  assert.equal(infPath.join_path_found, true);
  assert.ok(infPath.paths.some((p) => p.edges.some((e) => e.is_inferred && e.axiom === 'property_chain')));
  // Explicit path is ranked before inferred path if equal/default
  const reasonRes = reasonOverOntology(records, { ontologyVersion: 'vk1', query: '订单', source: 'obj_order', target: 'obj_city' });
  assert.ok(reasonRes.kernel_stats);
  assert.equal(reasonRes.kernel_stats.object_types, exp.object_types);

  // 7) Executable inverse_of traversal (Customer -[places]-> Order)
  const invProj = compileObjectProjection(records, {
    objectId: 'obj_customer',
    properties: ['customer_id', 'segment'],
    traverse: [{ relationType: 'places', targetObjectId: 'obj_order', properties: ['order_id', 'amount'] }],
    limit: 20,
  });
  assert.equal(invProj.joins[0].isInferred, true);
  assert.equal(invProj.joins[0].axiom, 'inverse_of');
  assert.equal(invProj.joins[0].cardinality, '1:N');
  assert.ok(invProj.sql.includes('"public"."orders_2024"'));

  // 8) Executable 2-hop property_chain traversal (Order -[ships_from]-> City) + multi-shard UNION ALL
  const chainProj = compileObjectProjection(records, {
    objectId: 'obj_order',
    properties: ['order_id', 'amount'],
    traverse: [{ relationType: 'ships_from', targetObjectId: 'obj_city', properties: ['city_name'] }],
    applyLifecycleFilter: true,
    limit: 20,
  });
  assert.equal(chainProj.estimatedJoins, 2);
  assert.equal(chainProj.joins[0].isInferred, true);
  assert.equal(chainProj.joins[0].axiom, 'property_chain');
  assert.ok(chainProj.sql.includes('UNION ALL'));
  assert.ok(chainProj.sql.includes('"public"."orders_2024"') && chainProj.sql.includes('"public"."orders_2025"'));
  assert.ok(chainProj.sql.includes('"public"."warehouse"') && chainProj.sql.includes('"public"."city"'));
  assert.ok(chainProj.sql.includes('ANY($1::text[])'));
  assert.deepEqual(chainProj.params, [['paid', 'shipped']]);

  // 9) 1:N fan-out warning on SUM(order.amount) when traversing Order -[contains]-> OrderItem
  const fanOutProj = compileObjectProjection(records, {
    objectId: 'obj_order',
    traverse: [{ targetObjectId: 'obj_order_item', properties: [] }],
    aggregates: [{ function: 'SUM', objectId: 'obj_order', property: 'amount', alias: 'gmv' }],
    groupBy: [{ objectId: 'obj_order', property: 'order_status' }],
    limit: 20,
  });
  assert.ok(fanOutProj.fanOutWarnings.length >= 1);
  assert.equal(fanOutProj.fanOutWarnings[0].cardinality, '1:N');
  assert.ok(fanOutProj.fanOutWarnings[0].distinctHint?.includes('order_no'));

  // 10) metricQuery.compileMetricProjection delegates cleanly through ABox projector
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-kernel-metric-'));
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    commitLocalBundle(
      {
        terms: records.terms,
        mappings: records.mappings,
        relations: records.relations,
        constraints: records.constraints,
        evidence: [],
      },
      'admin'
    );
    const adminUser = {
      id: 'u_admin',
      name: 'Admin',
      role: 'admin',
      email: 'a@x.com',
      delegationUid: 'admin',
      accountType: 'personal',
      policies: {},
    } as unknown as ServerUserRecord;
    const mp = compileMetricProjection(
      adminUser,
      {
        metric_id: 'p_ord_amt',
        traverse: [{ targetObjectId: 'obj_customer', properties: [] }],
        group_by: [{ objectId: 'obj_customer', property: 'segment' }],
        applyLifecycleFilter: true,
        limit: 15,
      },
      { hideDeniedColumns: true, disableSensitiveSamples: true }
    );
    assert.equal(mp.metric.id, 'p_ord_amt');
    assert.ok(mp.projection.sql.includes('SUM('));
    assert.ok(mp.projection.sql.includes('UNION ALL'));
    assert.ok(mp.projection.sql.includes('"public"."customer"'));
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Shared MCP contract & 3-tier deterministic funnel: schema parity, self-healing hints, and provenance', async () => {
  const contract = JSON.parse(
    fs.readFileSync(path.resolve('shared/mcpContract.json'), 'utf8')
  );
  const names = USER_MCP_TOOLS.map((t) => t.name);
  assert.deepEqual(
    names,
    contract.coreTools.map((t: { name: string }) => t.name)
  );
  assert.ok(names.indexOf('query_metric') < names.indexOf('project_objects'));
  assert.ok(names.indexOf('project_objects') < names.indexOf('execute_sql'));

  const projTool = USER_MCP_TOOLS.find((t) => t.name === 'project_objects');
  assert.ok(projTool);
  const projProps = (projTool.inputSchema.properties || {}) as Record<string, { properties?: Record<string, unknown>; items?: { properties?: Record<string, unknown> } }>;
  assert.ok(projProps.filters?.items?.properties?.operator);
  assert.ok(projProps.traverse?.items?.properties?.relationId);
  assert.ok(projProps.aggregates?.items?.properties?.function);
  assert.ok(projProps.groupBy?.items?.properties?.property);
  assert.ok(projProps.orderBy?.items?.properties?.direction);
  assert.ok(projProps.mode);
  assert.ok(projProps.question);

  const execTool = USER_MCP_TOOLS.find((t) => t.name === 'execute_sql');
  assert.ok(execTool);
  assert.ok((execTool.inputSchema.properties as Record<string, unknown>).fallback_reason);
  assert.ok(execTool.description.includes('Fallback'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-mcp-funnel-'));
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  const prevPg = process.env.PG_ONTOLOGY_URL;
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  delete process.env.PG_ONTOLOGY_URL;
  try {
    commitLocalBundle(
      {
        terms: [
          { id: 'obj_order', name: '订单', type: 'object', aliases: ['order'], canonical_table: 'public.orders_demo' },
          { id: 'p_oid', name: '订单ID', type: 'property' },
          { id: 'p_amt', name: '金额', type: 'property' },
        ],
        mappings: [
          { id: 'm_oid', term_id: 'p_oid', table: 'public.orders_demo', column: 'order_id' },
          { id: 'm_amt', term_id: 'p_amt', table: 'public.orders_demo', column: 'amount' },
        ],
        relations: [],
        constraints: [
          { id: 'c_del', name: '未删除', type: 'hard_filter', table: 'public.orders_demo', scope: 'orders_demo', sql_filter: 'is_deleted = 0' },
        ],
        evidence: [],
      },
      'admin'
    );
    const adminUser = {
      id: 'u_admin_mcp',
      name: 'Admin',
      role: 'admin',
      email: 'a@x.com',
      delegationUid: 'admin',
      accountType: 'personal',
      policies: {},
    } as unknown as ServerUserRecord;
    const opts = { hideDeniedColumns: true, disableSensitiveSamples: true, blockSelectStar: true };

    const initRes = await handleUserMcpRpc({ jsonrpc: '2.0', id: 1, method: 'initialize' }, adminUser, opts);
    assert.ok(String((initRes as { result: { instructions: string } }).result.instructions).includes('project_objects'));

    // Self-healing error hints when objectId is invalid
    const badRes = (await handleUserMcpRpc(
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'project_objects', arguments: { objectId: 'nonexistent_obj', question: '查订单' } } },
      adminUser,
      opts
    )) as { result: { isError: boolean; content: { text: string }[] } };
    assert.equal(badRes.result.isError, true);
    const badPayload = JSON.parse(badRes.result.content[0].text);
    assert.equal(badPayload.query_path, 'projection');
    assert.equal(badPayload.retryable, true);
    assert.ok(Array.isArray(badPayload.hints?.authorized_objects));
    assert.ok(badPayload.hints.authorized_objects.some((o: { id: string }) => o.id === 'obj_order'));

    // Successful compile mode returns standardized provenance
    const okRes = (await handleUserMcpRpc(
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'project_objects',
          arguments: {
            objectId: 'obj_order',
            properties: ['order_id', 'amount'],
            mode: 'compile',
            question: '查订单金额',
          },
        },
      },
      adminUser,
      opts
    )) as { result: { isError: boolean; content: { text: string }[] } };
    assert.equal(okRes.result.isError, false);
    const okPayload = JSON.parse(okRes.result.content[0].text);
    assert.equal(okPayload.mode, 'compile');
    assert.equal(okPayload.provenance.query_path, 'projection');
    assert.ok(okPayload.provenance.ontology_version);
    assert.ok(okPayload.provenance.policy_version);
    assert.deepEqual(okPayload.provenance.applied_constraints, ['c_del']);

    // L3 execute_sql records fallback_reason and query_path in provenance
    const l3Res = (await handleUserMcpRpc(
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'execute_sql',
          arguments: {
            sql: 'SELECT order_id, amount FROM public.orders LIMIT 5',
            question: '用窗口函数排查订单',
            fallback_reason: '需要 ROW_NUMBER() 窗口函数',
          },
        },
      },
      adminUser,
      opts
    )) as { result: { isError: boolean; content: { text: string }[] } };
    const l3Payload = JSON.parse(l3Res.result.content[0].text);
    assert.equal(l3Payload.provenance.query_path, 'raw_sql');
    assert.equal(l3Payload.provenance.fallback_reason, '需要 ROW_NUMBER() 窗口函数');
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    if (prevPg === undefined) delete process.env.PG_ONTOLOGY_URL;
    else process.env.PG_ONTOLOGY_URL = prevPg;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});




