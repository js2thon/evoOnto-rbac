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
import { checkConsistency, findOntologyPaths } from '../server/reasoningEngine.ts';
import { buildOntologyFromSchema } from '../server/constructionEngine.ts';
import {
  browseLocalSemantics,
  commitLocalBundle,
  getLocalWorkspaceSnapshot,
  publishLocalProposal,
  resolveLocalSemantics,
  stageLocalProposal,
} from '../server/evoWorkspace.ts';
import {
  evaluateLocalMetricOnBaseline,
  listAuthorizedMetrics,
} from '../server/metricQuery.ts';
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

