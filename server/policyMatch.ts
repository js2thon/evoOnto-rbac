import type { TablePolicy } from '../src/types/governance.ts';

function toTableId(schemaName: string, tableName: string): string {
  return `${schemaName}_${tableName}`.toLowerCase().replace(/[^a-z0-9_]+/g, '_');
}

/**
 * Matches a policy key stored in user.policies against a physical table name or dynamic table ID
 * without allowing cross-schema collisions (e.g. `sales_users` never matches `hr.users`).
 */
export function doesPolicyKeyMatchTable(
  policyKey: string,
  tableName: string,
  tableId?: string
): boolean {
  const k = policyKey.trim().toLowerCase();
  if (!k) return false;

  const normalized = tableName.trim().toLowerCase().replace(/["`]/g, '');
  const idLow = (tableId || '').trim().toLowerCase();

  if (idLow && k === idLow) return true;
  if (normalized && k === normalized) return true;

  if (normalized.includes('.')) {
    const parts = normalized.split('.');
    const schema = parts[parts.length - 2];
    const short = parts[parts.length - 1];
    const derivedId = toTableId(schema, short);
    if (k === derivedId) return true;
    // Allow bare table-name policy key (legacy demo keys like "dws_order_summary") only
    // when the stored key itself has no schema prefix.
    if (k === short) return true;
    return false;
  }

  // Query referenced a bare table name (e.g. "orders") — match exact bare key or default public_orders
  if (normalized) {
    if (k === normalized) return true;
    if (k === toTableId('public', normalized)) return true;
    if (k.endsWith(`.${normalized}`)) return true;
  }
  return false;
}

export function lookupTablePolicy(
  policies: Record<string, TablePolicy> | undefined,
  tableName: string,
  tableId?: string
): TablePolicy | null {
  if (!policies) return null;

  const normalized = tableName.trim().toLowerCase().replace(/["`]/g, '');
  const idLow = (tableId || '').trim().toLowerCase();
  const entries = Object.entries(policies);

  // Pass 1: exact tableId or exact full schema.table match
  for (const [key, policy] of entries) {
    const k = key.trim().toLowerCase();
    if ((idLow && k === idLow) || (normalized && k === normalized)) {
      return policy;
    }
  }

  // Pass 2: schema_table <-> schema.table normalized match
  if (normalized.includes('.')) {
    const parts = normalized.split('.');
    const derivedId = toTableId(parts[parts.length - 2], parts[parts.length - 1]);
    for (const [key, policy] of entries) {
      if (key.trim().toLowerCase() === derivedId) {
        return policy;
      }
    }
  }

  // Pass 3: legacy bare tableName fallback (e.g. "dws_order_summary" -> "dw_sales.dws_order_summary")
  for (const [key, policy] of entries) {
    if (doesPolicyKeyMatchTable(key, tableName, tableId)) {
      return policy;
    }
  }

  return null;
}

export function isValidSqlIdentifier(name: string): boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name);
}
