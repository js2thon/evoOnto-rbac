import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseCreateTableDdl,
  runOntologyAssistant,
} from '../server/ontologyAssistant.ts';

test('parseCreateTableDdl extracts tables, PK, NOT NULL, comments, and foreign keys', () => {
  const ddl = `
    CREATE TABLE crm.customers (
      customer_id BIGINT PRIMARY KEY COMMENT '客户ID',
      phone VARCHAR(32) NOT NULL COMMENT '手机号',
      tier VARCHAR(20) COMMENT '客户等级'
    );
    CREATE TABLE sales.orders (
      order_id BIGINT PRIMARY KEY,
      customer_id BIGINT NOT NULL,
      total_amount DECIMAL(12,2) NOT NULL,
      CONSTRAINT fk_ord_cust FOREIGN KEY (customer_id) REFERENCES crm.customers (customer_id)
    );
  `;
  const parsed = parseCreateTableDdl(ddl);
  assert.equal(parsed.tables.length, 2);
  assert.equal(parsed.tables[0].schema, 'crm');
  assert.equal(parsed.tables[0].name, 'customers');
  assert.equal(parsed.tables[0].columns.length, 3);
  assert.equal(parsed.tables[0].columns[0].is_pk, true);
  assert.equal(parsed.tables[0].columns[1].not_null, true);
  assert.equal(parsed.tables[0].columns[1].comment, '手机号');
  assert.equal(parsed.foreign_keys.length, 1);
  assert.equal(parsed.foreign_keys[0].target_table, 'customers');
});

test('runOntologyAssistant falls back cleanly to DDL parsing or guidance when LLM is unconfigured', async () => {
  const emptyOntology = {
    terms: [],
    mappings: [],
    relations: [],
    constraints: [],
  };

  const ddlRes = await runOntologyAssistant({
    mode: 'build',
    ontologyVersion: 'v1',
    records: emptyOntology,
    messages: [{ role: 'user', content: '请帮我根据这份 DDL 构建本体' }],
    documentName: 'schema.sql',
    documentText: `
      CREATE TABLE public.member (
        member_id BIGINT PRIMARY KEY,
        mobile VARCHAR(20) NOT NULL,
        gmv_amount DECIMAL(12,2)
      );
    `,
  });

  if (!ddlRes.llmConfigured) {
    assert.equal(ddlRes.mode, 'ddl_rule_fallback');
    assert.ok(ddlRes.changes.length >= 4);
    assert.ok(ddlRes.changes.some((c) => c.family === 'constraints'));

    const textOnly = await runOntologyAssistant({
      mode: 'optimize',
      ontologyVersion: 'v1',
      records: emptyOntology,
      messages: [{ role: 'user', content: '帮我优化本体定义' }],
    });
    assert.equal(textOnly.mode, 'llm_not_configured');
    assert.equal(textOnly.changes.length, 0);
  }
});

test('Assistant P0-P2: ALTER TABLE FK, COMMENT ON, balanced DDL quotas, privacy gate, atomic commit, 409 lock, and RBAC warning', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const { collectProtectedConstraintIds, validateEvolutionCandidate } = await import(
    '../server/evolutionRules.ts'
  );
  const { commitLocalBundle, commitLocalChangesAtomic } = await import(
    '../server/evoWorkspace.ts'
  );

  // P1: ALTER TABLE FK + PostgreSQL COMMENT ON TABLE / COLUMN
  const pgDdl = `
    CREATE TABLE public.accounts (account_id BIGINT PRIMARY KEY, phone TEXT);
    CREATE TABLE public.invoices (invoice_id BIGINT PRIMARY KEY, account_id BIGINT, amount NUMERIC(12,2));
    ALTER TABLE public.invoices ADD CONSTRAINT fk_inv_acc FOREIGN KEY (account_id) REFERENCES public.accounts (account_id);
    COMMENT ON TABLE public.accounts IS '客户账户表';
    COMMENT ON COLUMN public.accounts.phone IS '联系手机号';
  `;
  const parsedPg = parseCreateTableDdl(pgDdl);
  assert.equal(parsedPg.foreign_keys.length, 1);
  assert.equal(parsedPg.foreign_keys[0].source_table, 'invoices');
  assert.equal(parsedPg.foreign_keys[0].target_table, 'accounts');
  assert.equal(parsedPg.tables[0].comment, '客户账户表');
  assert.equal(parsedPg.tables[0].columns[1].comment, '联系手机号');

  // P1: large DDL still includes mappings, relations & constraints (not starved by terms)
  const manyTables = Array.from({ length: 10 }, (_, i) =>
    `CREATE TABLE public.tbl_${i} (id_${i} BIGINT PRIMARY KEY, phone_${i} VARCHAR(20) NOT NULL, amt_${i} NUMERIC(12,2));`
  ).join('\n');
  const largeRes = await runOntologyAssistant({
    mode: 'build',
    ontologyVersion: 'v1',
    records: { terms: [], mappings: [], relations: [], constraints: [] },
    messages: [{ role: 'user', content: '构建本体' }],
    documentName: 'large.sql',
    documentText: manyTables + '\nALTER TABLE public.tbl_1 ADD FOREIGN KEY (id_1) REFERENCES public.tbl_0 (id_0);',
  });
  if (!largeRes.llmConfigured) {
    const fams = new Set(largeRes.changes.map((c) => c.family));
    assert.ok(fams.has('terms'));
    assert.ok(fams.has('mappings'));
    assert.ok(fams.has('constraints'));
  }

  // P2: RBAC filtered-view consistency warning
  const filteredRes = await runOntologyAssistant({
    mode: 'optimize',
    ontologyVersion: 'v1',
    records: {
      terms: [{ id: 't_a', name: 'A', type: 'entity' }],
      mappings: [{ id: 'm_bad', term_id: 't_hidden', table: 'public.a', column: 'id' }],
      relations: [],
      constraints: [],
    },
    messages: [{ role: 'user', content: '体检一下' }],
    isFilteredView: true,
    hiddenItemsCount: 3,
  });
  assert.ok(filteredRes.warnings.some((w) => w.includes('受限权限视图')));

  // P0: Privacy/security constraint hard anti-weakening & AST validation gate
  const baseRecs = {
    terms: [{ id: 't_cust', name: '客户', type: 'entity', canonical_table: 'public.cust' }],
    mappings: [{ id: 'm_id', term_id: 't_cust', table: 'public.cust', column: 'id' }],
    relations: [],
    constraints: [
      {
        id: 'c_priv_phone',
        target: 't_cust',
        constraint_type: 'privacy',
        severity: 'error',
        table: 'public.cust',
        sql_filter: 'is_deleted = 0',
        description: '隐私保护',
      },
    ],
  };
  const protectedIds = collectProtectedConstraintIds(baseRecs);
  assert.ok(protectedIds.has('c_priv_phone'));

  // Delete blocked
  const delGate = validateEvolutionCandidate(
    { family: 'constraints', operation: 'delete', record: { id: 'c_priv_phone' } },
    baseRecs,
    protectedIds
  );
  assert.equal(delGate.passed, false);

  // Downgrade type/severity or clearing filter blocked
  const downType = validateEvolutionCandidate(
    {
      family: 'constraints',
      operation: 'upsert',
      record: { id: 'c_priv_phone', constraint_type: 'business_filter', severity: 'error', sql_filter: 'is_deleted = 0' },
    },
    baseRecs,
    protectedIds
  );
  assert.equal(downType.passed, false);

  const downSev = validateEvolutionCandidate(
    {
      family: 'constraints',
      operation: 'upsert',
      record: { id: 'c_priv_phone', constraint_type: 'privacy', severity: 'info', sql_filter: 'is_deleted = 0' },
    },
    baseRecs,
    protectedIds
  );
  assert.equal(downSev.passed, false);

  const clearFilter = validateEvolutionCandidate(
    {
      family: 'constraints',
      operation: 'upsert',
      record: { id: 'c_priv_phone', constraint_type: 'privacy', severity: 'error', sql_filter: '' },
    },
    baseRecs,
    protectedIds
  );
  assert.equal(clearFilter.passed, false);

  // Malicious SQL filter rejected at gate
  const badSql = validateEvolutionCandidate(
    {
      family: 'constraints',
      operation: 'upsert',
      record: { id: 'c_evil', constraint_type: 'business_filter', severity: 'warn', sql_filter: '1=1; DROP TABLE orders' },
    },
    baseRecs
  );
  assert.equal(badSql.passed, false);

  // P0: Atomic single-version publish (upsert + delete together) & optimistic 409 lock
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evo-assistant-atomic-'));
  const prevWs = process.env.EVO_WORKSPACE_PATH;
  process.env.EVO_WORKSPACE_PATH = tmpDir;
  try {
    const v1 = commitLocalBundle(
      {
        terms: [
          { id: 't_keep', name: '保留术语', type: 'entity' },
          { id: 't_del', name: '待删术语', type: 'entity' },
        ],
        mappings: [],
        relations: [],
        constraints: [],
        evidence: [],
      },
      'admin'
    );

    // Stale baseVersion triggers 409
    assert.throws(
      () =>
        commitLocalChangesAtomic(
          [{ family: 'terms', operation: 'delete', record: { id: 't_del' } }],
          'admin',
          { baseVersion: 'v0.0.0' }
        ),
      (err: unknown) => (err as { status?: number }).status === 409
    );

    // Mixed upsert + delete produces exactly ONE new version
    const v2 = commitLocalChangesAtomic(
      [
        { family: 'terms', operation: 'upsert', record: { id: 't_new', name: '新术语', type: 'entity' } },
        { family: 'terms', operation: 'delete', record: { id: 't_del' } },
      ],
      'admin',
      { baseVersion: v1.published_version }
    );
    assert.equal(v2.base_version, v1.published_version);
    assert.notEqual(v2.published_version, v1.published_version);
    assert.equal(v2.applied_count, 2);
  } finally {
    if (prevWs === undefined) delete process.env.EVO_WORKSPACE_PATH;
    else process.env.EVO_WORKSPACE_PATH = prevWs;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
