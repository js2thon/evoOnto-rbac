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
