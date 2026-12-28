import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { hybridSimilarity, selectOntologySubgraph } from '../server/ontologyRag.ts';
import { diffOntologyVersions } from '../server/ontologyDiff.ts';
import { analyzeOntologyImpact } from '../server/ontologyImpact.ts';
import { addGoldenEvalCase, runEvalRegression } from '../server/evalSuite.ts';
import { parseExternalOntology } from '../server/ontologyImporter.ts';
import { checkConsistency, findOntologyPaths } from '../server/reasoningEngine.ts';
import { commitLocalBundle } from '../server/evoWorkspace.ts';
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
  const prevWs = process.env.EVO_WORKSPACE_DIR;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-gate-'));
  process.env.EVO_WORKSPACE_DIR = tmpDir;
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
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_DIR;
    else process.env.EVO_WORKSPACE_DIR = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
