import pg from 'pg';
import type { AuditLogEntry, PolicyVersionSnapshot } from '../src/types/governance.ts';
import type { PersistedState } from './store.ts';

const { Pool } = pg;

let pool: pg.Pool | null = null;

export function isPgGovernanceEnabled(): boolean {
  return (
    String(process.env.GOVERNANCE_STORAGE_BACKEND || '').trim().toLowerCase() === 'postgres' &&
    Boolean(String(process.env.GOVERNANCE_PG_URL || '').trim())
  );
}

function getPool(): pg.Pool {
  if (!pool) {
    const connUrl = String(process.env.GOVERNANCE_PG_URL || '').trim();
    if (!connUrl) {
      throw new Error('GOVERNANCE_PG_URL 未配置');
    }
    pool = new Pool({ connectionString: connUrl, max: 6, idleTimeoutMillis: 30_000 });
  }
  return pool;
}

export async function ensurePgGovernanceSchema(): Promise<void> {
  if (!isPgGovernanceEnabled()) return;
  const db = getPool();
  await db.query(`
    CREATE TABLE IF NOT EXISTS evo_governance_state (
      id TEXT PRIMARY KEY,
      policy_version TEXT NOT NULL,
      payload JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS evo_policy_versions (
      version_id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      created_by TEXT NOT NULL,
      reason TEXT NOT NULL,
      snapshot JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS evo_audit_logs (
      id TEXT PRIMARY KEY,
      timestamp TIMESTAMPTZ NOT NULL,
      user_name TEXT NOT NULL,
      delegation_uid TEXT NOT NULL,
      role TEXT NOT NULL,
      auth_method TEXT NOT NULL,
      policy_version TEXT,
      decision TEXT NOT NULL,
      http_status INT NOT NULL,
      question TEXT,
      sql_text TEXT,
      payload JSONB NOT NULL
    );
  `);
}

export async function saveStateToPg(state: PersistedState): Promise<void> {
  if (!isPgGovernanceEnabled()) return;
  const db = getPool();
  await db.query(
    `INSERT INTO evo_governance_state (id, policy_version, payload, updated_at)
     VALUES ($1, $2, $3::jsonb, NOW())
     ON CONFLICT (id) DO UPDATE
       SET policy_version = EXCLUDED.policy_version,
           payload = EXCLUDED.payload,
           updated_at = NOW()`,
    ['primary', state.policyVersion || 'p0', JSON.stringify(state)]
  );
}

export async function savePolicySnapshotToPg(snap: PolicyVersionSnapshot): Promise<void> {
  if (!isPgGovernanceEnabled()) return;
  const db = getPool();
  await db.query(
    `INSERT INTO evo_policy_versions (version_id, label, created_by, reason, snapshot, created_at)
     VALUES ($1, $2, $3, $4, $5::jsonb, $6::timestamptz)
     ON CONFLICT (version_id) DO UPDATE
       SET snapshot = EXCLUDED.snapshot,
           label = EXCLUDED.label,
           reason = EXCLUDED.reason`,
    [snap.versionId, snap.label, snap.createdBy, snap.reason, JSON.stringify(snap), snap.createdAt]
  );
}

export async function appendAuditToPg(entry: AuditLogEntry): Promise<void> {
  if (!isPgGovernanceEnabled()) return;
  const db = getPool();
  await db.query(
    `INSERT INTO evo_audit_logs (id, timestamp, user_name, delegation_uid, role, auth_method, policy_version, decision, http_status, question, sql_text, payload)
     VALUES ($1, $2::timestamptz, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
     ON CONFLICT (id) DO NOTHING`,
    [
      entry.id,
      entry.timestamp,
      entry.userName,
      entry.delegationUid,
      entry.role,
      entry.authMethod,
      entry.policyVersion || 'p0',
      entry.decision,
      entry.httpStatus,
      entry.question || '',
      entry.sql || '',
      JSON.stringify(entry),
    ]
  );
}
