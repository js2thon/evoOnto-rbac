import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkConsistency,
  evaluateIfThenRules,
  findOntologyPaths,
  reasonOverOntology,
  type OntologyRecordsMap,
} from '../server/reasoningEngine.ts';
import { buildOntologyFromSchema } from '../server/constructionEngine.ts';
import {
  proposeEvolutionFromTrajectories,
  validateEvolutionCandidate,
} from '../server/evolutionRules.ts';

function baseRecords(): OntologyRecordsMap {
  return {
    terms: [
      { id: 't_customer', name: '客户', type: 'entity', scope: 'crm' },
      { id: 't_order', name: '订单', type: 'entity', scope: 'sales' },
      { id: 't_salary', name: '薪资', type: 'metric', scope: 'hr' },
    ],
    mappings: [
      { id: 'm_cust', term_id: 't_customer', table: 'crm.customer', column: 'customer_id' },
      { id: 'm_ord', term_id: 't_order', table: 'sales.orders', column: 'order_id' },
      { id: 'm_sal', term_id: 't_salary', table: 'hr.payroll', column: 'salary' },
    ],
    relations: [
      {
        id: 'r_cust_ord',
        source: 't_customer',
        relation_type: 'places',
        target: 't_order',
        connection_condition: 'crm.customer.customer_id = sales.orders.customer_id',
      },
    ],
    constraints: [
      {
        id: 'c_order_valid',
        target: 't_order',
        constraint_type: 'business_filter',
        trigger_keywords: ['订单'],
        severity: 'warn',
        description: '默认排除已取消订单',
      },
      {
        id: 'c_pii_rule',
        target: 't_customer',
        constraint_type: 'security',
        severity: 'error',
        description: '外部导出客户 PII 需脱敏',
        rule: { if: ['pii_export', 'external'], then: ['require_masking'] },
      },
    ],
  };
}

test('checkConsistency detects clean state and structural errors', () => {
  const clean = checkConsistency(baseRecords());
  assert.equal(clean.consistent, true);
  assert.equal(clean.summary.errors, 0);

  const broken = baseRecords();
  broken.mappings.push({
    id: 'm_bad',
    term_id: 't_missing',
    table: 'crm.customer',
    column: 'customer_id',
  });
  broken.relations.push(
    { id: 'r_self', source: 't_customer', relation_type: 'rel', target: 't_customer' },
    { id: 'r_cyc1', source: 't_customer', relation_type: 'subclass_of', target: 't_order' },
    { id: 'r_cyc2', source: 't_order', relation_type: 'subclass_of', target: 't_customer' }
  );
  broken.constraints.push(
    { id: 'c_allow', target: 't_order', constraint_type: 'acl', effect: 'allow' },
    { id: 'c_deny', target: 't_order', constraint_type: 'acl', effect: 'deny' }
  );

  const rep = checkConsistency(broken);
  assert.equal(rep.consistent, false);
  const codes = new Set(rep.issues.map((i) => i.code));
  assert.ok(codes.has('DANGLING_MAPPING_TERM'));
  assert.ok(codes.has('DUPLICATE_MAPPING'));
  assert.ok(codes.has('SELF_LOOP_RELATION'));
  assert.ok(codes.has('INHERITANCE_CYCLE'));
  assert.ok(codes.has('CONSTRAINT_CONFLICT'));
});

test('findOntologyPaths, evaluateIfThenRules, and reasonOverOntology work together', () => {
  const recs = baseRecords();
  const paths = findOntologyPaths(recs, '客户', '订单', 3);
  assert.equal(paths.join_path_found, true);
  assert.equal(paths.paths[0].hops, 1);
  assert.ok(
    paths.paths[0].join_conditions.includes('crm.customer.customer_id = sales.orders.customer_id')
  );

  const infs = evaluateIfThenRules(recs, ['pii_export', 'external']);
  assert.equal(infs.length, 1);
  assert.deepEqual(infs[0].conclusions, ['require_masking']);

  const reasoned = reasonOverOntology(recs, {
    ontologyVersion: 'v1',
    query: '客户订单',
    source: '客户',
    target: '订单',
    facts: ['pii_export', 'external'],
  });
  assert.equal(reasoned.provenance.ontology_version, 'v1');
  assert.equal(reasoned.provenance.permission_filtered, true);
  assert.ok(reasoned.provenance.used_relations.includes('r_cust_ord'));
});

test('buildOntologyFromSchema generates PII/quality constraints and redacts PII samples', () => {
  const bundle = buildOntologyFromSchema(
    {
      schema: 'public',
      tables: [
        {
          name: 'customer',
          comment: '客户主表',
          columns: [
            { name: 'customer_id', type: 'bigint', is_pk: true },
            { name: 'mobile', type: 'varchar', sample_values: ['13800001111'] },
            { name: 'status', type: 'varchar', not_null: true, enum_values: ['active', 'inactive'] },
            { name: 'order_amount', type: 'numeric' },
          ],
        },
      ],
    },
    { existingTerms: baseRecords().terms, sourceName: 'pg_test' }
  );

  assert.ok(bundle.stats.terms >= 5);
  const mobileMap = bundle.mappings.find((m) => m.column === 'mobile');
  assert.ok(mobileMap);
  assert.equal('sample_values' in mobileMap, false);
  const cTypes = new Set(bundle.constraints.map((c) => c.constraint_type));
  assert.ok(cTypes.has('privacy'));
  assert.ok(cTypes.has('data_quality'));
  assert.ok(cTypes.has('domain_value'));
});

test('proposeEvolutionFromTrajectories and validateEvolutionCandidate enforce validation gate', () => {
  const recs = baseRecords();
  const mined = proposeEvolutionFromTrajectories(
    [
      {
        id: 't1',
        timestamp: '2026-12-28T00:00:00Z',
        origin: 'ai_ask',
        role: 'analyst',
        question: '复购率口径',
        sql: "SELECT a.id FROM crm.customer a JOIN sales.orders b ON a.id = b.customer_id WHERE status = 'paid'",
        targetTables: ['crm.customer', 'sales.orders'],
        usedTerms: [],
        executionMode: 'local_policy_engine',
        decision: 'clarification',
        httpStatus: 200,
        returnedRows: 0,
        maskedColumns: [],
        summary: 'missing concept',
      },
      {
        id: 't2',
        timestamp: '2026-12-28T00:01:00Z',
        origin: 'ai_ask',
        role: 'analyst',
        question: '复购率口径',
        sql: "SELECT a.id FROM crm.customer a JOIN sales.orders b ON a.id = b.customer_id WHERE status = 'paid'",
        targetTables: ['crm.customer', 'sales.orders'],
        usedTerms: [],
        executionMode: 'local_policy_engine',
        decision: 'error',
        httpStatus: 400,
        returnedRows: 0,
        maskedColumns: [],
        summary: 'missing concept',
      },
    ],
    recs,
    2
  );
  assert.ok(mined.recommended_count >= 1);
  const fams = new Set(mined.candidates.map((c) => c.family));
  assert.ok(fams.has('terms'));
  assert.ok(fams.has('constraints'));

  const blocked = validateEvolutionCandidate(
    {
      family: 'relations',
      operation: 'upsert',
      record: { id: 'r_bad', source: 't_customer', relation_type: 'x', target: 't_ghost' },
    },
    recs
  );
  assert.equal(blocked.passed, false);
  assert.ok(blocked.blockers.length > 0);
});
