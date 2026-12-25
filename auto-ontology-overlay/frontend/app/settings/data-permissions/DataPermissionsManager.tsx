// SPDX-License-Identifier: Apache-2.0
'use client';

import { useCallback, useEffect, useState } from 'react';
import { SettingsSection } from '@/components/settings/SettingsSection';
import { SettingsRow } from '@/components/settings/SettingsRow';

type ColumnAccess = 'allow' | 'mask' | 'deny';
type MaskStrategy = 'partial' | 'hash' | 'null';
type SubjectType = 'delegation_uid' | 'user' | 'group';
type RlsOperator = 'eq' | 'in' | 'neq';

type DataphinSettingsState = {
	enable_delegation_headers: boolean;
	account_type: 'SOURCE_USER_ID' | 'ACCOUNT_NAME' | 'USER_ID';
	delegation_claim: string;
	hide_denied_columns: boolean;
	block_select_star: boolean;
	disable_sensitive_samples: boolean;
	enforce_rls_predicates: boolean;
	default_table_policy: 'allow' | 'deny';
};

type PolicyRow = {
	id: string;
	subject_type: SubjectType;
	subject_id: string;
	table_name: string;
	column_name: string;
	access: ColumnAccess;
	mask_strategy: MaskStrategy;
	rls_column: string | null;
	rls_operator: RlsOperator | null;
	rls_value: string | null;
	sensitive: boolean;
	updated_at?: string;
};

type AuditRow = {
	id: string;
	user_id: string;
	delegation_uid: string;
	role: string;
	decision: 'allow' | 'deny';
	reason_code: string;
	sql_preview: string | null;
	hidden_columns: string[];
	masked_columns: string[];
	row_count: number | null;
	created_at: string;
};

const EMPTY_DRAFT = {
	subject_type: 'delegation_uid' as SubjectType,
	subject_id: '',
	table_name: '',
	column_name: '',
	access: 'deny' as ColumnAccess,
	mask_strategy: 'partial' as MaskStrategy,
	rls_column: '',
	rls_operator: 'eq' as RlsOperator,
	rls_value: '',
	sensitive: false,
};

export const DataPermissionsManager = () => {
	const [settings, setSettings] = useState<DataphinSettingsState | null>(null);
	const [policies, setPolicies] = useState<PolicyRow[]>([]);
	const [audits, setAudits] = useState<AuditRow[]>([]);
	const [draft, setDraft] = useState(EMPTY_DRAFT);
	const [loading, setLoading] = useState(true);
	const [saving, setSaving] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [notice, setNotice] = useState<string | null>(null);

	const loadAll = useCallback(async () => {
		setLoading(true);
		setError(null);
		try {
			const [sRes, pRes, aRes] = await Promise.all([
				fetch('/api/data-permissions/settings', { cache: 'no-store' }),
				fetch('/api/data-permissions/policies', { cache: 'no-store' }),
				fetch('/api/data-permissions/audit?limit=50', { cache: 'no-store' }),
			]);
			if (!sRes.ok || !pRes.ok || !aRes.ok) {
				throw new Error(`Failed to load data permissions (HTTP ${sRes.status}/${pRes.status}/${aRes.status}).`);
			}
			const [sJson, pJson, aJson] = await Promise.all([sRes.json(), pRes.json(), aRes.json()]);
			setSettings(sJson.data);
			setPolicies(pJson.data ?? []);
			setAudits(aJson.data ?? []);
		} catch (err) {
			setError((err as Error).message || 'Unable to reach data permissions API.');
		} finally {
			setLoading(false);
		}
	}, []);

	useEffect(() => {
		void loadAll();
	}, [loadAll]);

	const handleSaveSettings = async () => {
		if (!settings) return;
		setSaving(true);
		setError(null);
		setNotice(null);
		try {
			const res = await fetch('/api/data-permissions/settings', {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify(settings),
			});
			if (!res.ok) {
				const body = await res.json().catch(() => ({}));
				throw new Error(body.detail || `Save failed (HTTP ${res.status})`);
			}
			const json = await res.json();
			setSettings(json.data);
			setNotice('Settings persisted to PostgreSQL and policy cache refreshed.');
		} catch (err) {
			setError((err as Error).message);
		} finally {
			setSaving(false);
		}
	};

	const handleUpsertPolicy = async (item: Partial<PolicyRow>) => {
		setError(null);
		setNotice(null);
		try {
			const res = await fetch('/api/data-permissions/policies', {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ items: [item], replace_all: false }),
			});
			if (!res.ok) {
				const body = await res.json().catch(() => ({}));
				throw new Error(body.detail || `Policy update failed (HTTP ${res.status})`);
			}
			const json = await res.json();
			setPolicies(json.data ?? []);
			setNotice('Policy rule saved.');
			return true;
		} catch (err) {
			setError((err as Error).message);
			return false;
		}
	};

	const handleAddPolicy = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!draft.subject_id.trim() || !draft.table_name.trim()) {
			setError('Subject ID and Table name are required.');
			return;
		}
		const ok = await handleUpsertPolicy({
			subject_type: draft.subject_type,
			subject_id: draft.subject_id.trim(),
			table_name: draft.table_name.trim().toLowerCase(),
			column_name: draft.column_name.trim().toLowerCase(),
			access: draft.access,
			mask_strategy: draft.mask_strategy,
			rls_column: draft.rls_column.trim() || null,
			rls_operator: draft.rls_column.trim() ? draft.rls_operator : null,
			rls_value: draft.rls_column.trim() ? draft.rls_value.trim() : null,
			sensitive: draft.sensitive,
		});
		if (ok) setDraft(EMPTY_DRAFT);
	};

	const handleDeletePolicy = async (id: string) => {
		setError(null);
		setNotice(null);
		try {
			const res = await fetch(`/api/data-permissions/policies/${encodeURIComponent(id)}`, {
				method: 'DELETE',
			});
			if (!res.ok) {
				throw new Error(`Delete failed (HTTP ${res.status})`);
			}
			setPolicies((prev) => prev.filter((row) => row.id !== id));
			setNotice('Policy rule deleted.');
		} catch (err) {
			setError((err as Error).message);
		}
	};

	if (loading) {
		return <div className="p-6 text-sm text-secondary">Loading data permission policies…</div>;
	}

	return (
		<div className="flex flex-col gap-5 p-6">
			{error ? (
				<div className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-700">
					{error}
				</div>
			) : null}
			{notice ? (
				<div className="rounded-lg border border-divider bg-surface-default px-4 py-3 text-xs text-secondary">
					{notice}
				</div>
			) : null}

			{settings ? (
				<>
					<SettingsSection
						title="Dataphin JDBC Delegation"
						hint="Forward signed SSO user identity headers to FastAPI and execute SQL under that user's Dataphin permissions."
						action={
							<button
								type="button"
								disabled={saving}
								onClick={() => void handleSaveSettings()}
								className="rounded-lg bg-action-selected px-4 py-2 text-sm font-medium text-action-text disabled:opacity-60"
							>
								{saving ? 'Saving…' : 'Save'}
							</button>
						}
						bodyClassName="flex flex-col gap-3"
					>
						<SettingsRow
							title="Forward Signed Delegation Headers"
							description="Attach X-Dataphin-Account-Type, X-Dataphin-Delegation-Uid and HMAC-SHA256 signature on Next.js -> FastAPI requests."
						>
							<label className="inline-flex items-center gap-2 text-sm text-body">
								<input
									type="checkbox"
									checked={settings.enable_delegation_headers}
									onChange={(e) =>
										setSettings({ ...settings, enable_delegation_headers: e.target.checked })
									}
								/>
								Enabled
							</label>
						</SettingsRow>

						<SettingsRow
							title="Dataphin account_type"
							description="Identifier type sent in the JDBC Delegation URL."
						>
							<select
								value={settings.account_type}
								onChange={(e) =>
									setSettings({
										...settings,
										account_type: e.target.value as DataphinSettingsState['account_type'],
									})
								}
								className="rounded border border-divider bg-surface-default px-3 py-1.5 text-sm text-heading"
							>
								<option value="SOURCE_USER_ID">SOURCE_USER_ID</option>
								<option value="ACCOUNT_NAME">ACCOUNT_NAME</option>
								<option value="USER_ID">USER_ID</option>
							</select>
						</SettingsRow>

						<SettingsRow
							title="SSO Claim for delegation_uid"
							description="OIDC ID token claim mapped to Dataphin delegation_uid (e.g. employee_id, preferred_username, email)."
						>
							<input
								type="text"
								value={settings.delegation_claim}
								onChange={(e) => setSettings({ ...settings, delegation_claim: e.target.value })}
								className="w-full max-w-xs rounded border border-divider bg-surface-default px-3 py-1.5 font-mono text-sm text-heading"
							/>
						</SettingsRow>

						<SettingsRow
							title="Default Table Access (Unlisted Tables)"
							description="Recommended: Deny (fail-closed) so only explicitly authorized tables are exposed."
						>
							<select
								value={settings.default_table_policy}
								onChange={(e) =>
									setSettings({
										...settings,
										default_table_policy: e.target.value as 'allow' | 'deny',
									})
								}
								className="rounded border border-divider bg-surface-default px-3 py-1.5 text-sm text-heading"
							>
								<option value="deny">Deny (Fail-Closed)</option>
								<option value="allow">Allow</option>
							</select>
						</SettingsRow>
					</SettingsSection>

					<SettingsSection
						title="Ontology & SQL Guardrails"
						hint="Prevent hidden tables, denied columns, unmasked PII, and sensitive sample values from reaching the LLM."
						bodyClassName="flex flex-col gap-3"
					>
						<SettingsRow
							title="Hide Denied Columns in Ontology Recall"
							description="Strip unauthorized columns before handing schema metadata to the Text-to-SQL agent."
						>
							<label className="inline-flex items-center gap-2 text-sm text-body">
								<input
									type="checkbox"
									checked={settings.hide_denied_columns}
									onChange={(e) =>
										setSettings({ ...settings, hide_denied_columns: e.target.checked })
									}
								/>
								Enabled
							</label>
						</SettingsRow>

						<SettingsRow
							title="Block SELECT * / table.*"
							description="Require explicit column projection so column-level checks apply deterministically."
						>
							<label className="inline-flex items-center gap-2 text-sm text-body">
								<input
									type="checkbox"
									checked={settings.block_select_star}
									onChange={(e) =>
										setSettings({ ...settings, block_select_star: e.target.checked })
									}
								/>
								Enabled
							</label>
						</SettingsRow>

						<SettingsRow
							title="Disable Sensitive Sample Values"
							description="Exclude PII / sensitive sample values from embeddings, vector search, and LLM prompts."
						>
							<label className="inline-flex items-center gap-2 text-sm text-body">
								<input
									type="checkbox"
									checked={settings.disable_sensitive_samples}
									onChange={(e) =>
										setSettings({ ...settings, disable_sensitive_samples: e.target.checked })
									}
								/>
								Enabled
							</label>
						</SettingsRow>

						<SettingsRow
							title="Enforce Structured RLS Predicates"
							description="Automatically inject configured row-level WHERE predicates onto guarded tables via sqlglot AST."
						>
							<label className="inline-flex items-center gap-2 text-sm text-body">
								<input
									type="checkbox"
									checked={settings.enforce_rls_predicates}
									onChange={(e) =>
										setSettings({ ...settings, enforce_rls_predicates: e.target.checked })
									}
								/>
								Enabled
							</label>
						</SettingsRow>
					</SettingsSection>
				</>
			) : null}

			<SettingsSection
				title="Add / Update Policy Rule"
				hint="Leave Column blank to define a table-level rule (allow / deny) or optional RLS filter."
			>
				<form onSubmit={(e) => void handleAddPolicy(e)} className="grid grid-cols-1 gap-3 md:grid-cols-4">
					<select
						value={draft.subject_type}
						onChange={(e) => setDraft({ ...draft, subject_type: e.target.value as SubjectType })}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 text-sm text-heading"
					>
						<option value="delegation_uid">delegation_uid</option>
						<option value="user">user</option>
						<option value="group">group</option>
					</select>
					<input
						type="text"
						placeholder="Subject ID (e.g. EMP_E1001)"
						value={draft.subject_id}
						onChange={(e) => setDraft({ ...draft, subject_id: e.target.value })}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 font-mono text-sm text-heading"
					/>
					<input
						type="text"
						placeholder="schema.table"
						value={draft.table_name}
						onChange={(e) => setDraft({ ...draft, table_name: e.target.value })}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 font-mono text-sm text-heading"
					/>
					<input
						type="text"
						placeholder="column (optional)"
						value={draft.column_name}
						onChange={(e) => setDraft({ ...draft, column_name: e.target.value })}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 font-mono text-sm text-heading"
					/>
					<select
						value={draft.access}
						onChange={(e) => setDraft({ ...draft, access: e.target.value as ColumnAccess })}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 text-sm text-heading"
					>
						<option value="allow">Allow</option>
						<option value="mask">Mask</option>
						<option value="deny">Deny (Hidden)</option>
					</select>
					<select
						value={draft.mask_strategy}
						onChange={(e) => setDraft({ ...draft, mask_strategy: e.target.value as MaskStrategy })}
						disabled={draft.access !== 'mask'}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 text-sm text-heading disabled:opacity-50"
					>
						<option value="partial">Mask: Partial</option>
						<option value="hash">Mask: SHA-256 Hash</option>
						<option value="null">Mask: NULL</option>
					</select>
					<input
						type="text"
						placeholder="RLS column (optional)"
						value={draft.rls_column}
						onChange={(e) => setDraft({ ...draft, rls_column: e.target.value })}
						className="rounded border border-divider bg-surface-default px-3 py-1.5 font-mono text-sm text-heading"
					/>
					<div className="flex gap-2">
						<select
							value={draft.rls_operator}
							onChange={(e) => setDraft({ ...draft, rls_operator: e.target.value as RlsOperator })}
							className="rounded border border-divider bg-surface-default px-2 py-1.5 text-sm text-heading"
						>
							<option value="eq">=</option>
							<option value="in">IN</option>
							<option value="neq">!=</option>
						</select>
						<input
							type="text"
							placeholder="RLS value"
							value={draft.rls_value}
							onChange={(e) => setDraft({ ...draft, rls_value: e.target.value })}
							className="min-w-0 flex-1 rounded border border-divider bg-surface-default px-3 py-1.5 font-mono text-sm text-heading"
						/>
					</div>
					<div className="flex items-center justify-between md:col-span-4">
						<label className="inline-flex items-center gap-2 text-xs text-body">
							<input
								type="checkbox"
								checked={draft.sensitive}
								onChange={(e) => setDraft({ ...draft, sensitive: e.target.checked })}
							/>
							Sensitive column (strip sample values)
						</label>
						<button
							type="submit"
							className="rounded-lg bg-action-selected px-4 py-1.5 text-sm font-medium text-action-text"
						>
							Save Rule
						</button>
					</div>
				</form>
			</SettingsSection>

			<SettingsSection
				title={`Active Policy Rules (${policies.length})`}
				hint="Persisted in PostgreSQL (data_permission_policy). Explicit deny overrides mask and allow."
			>
				{policies.length === 0 ? (
					<p className="text-sm text-secondary">
						No rules configured yet. Add a rule above or run scripts/sync_dataphin_policies.py.
					</p>
				) : (
					<div className="overflow-x-auto">
						<table className="w-full border-collapse text-left text-sm">
							<thead>
								<tr className="border-b border-divider text-xs text-secondary">
									<th className="py-2 pr-4">Subject</th>
									<th className="py-2 pr-4">Table</th>
									<th className="py-2 pr-4">Column</th>
									<th className="py-2 pr-4">RLS</th>
									<th className="py-2 pr-4">Access</th>
									<th className="py-2 text-right">Action</th>
								</tr>
							</thead>
							<tbody className="divide-y divide-divider">
								{policies.map((row) => (
									<tr key={row.id}>
										<td className="py-2.5 pr-4 font-mono text-xs text-heading">
											{row.subject_type}: {row.subject_id}
										</td>
										<td className="py-2.5 pr-4 font-mono text-xs text-body">{row.table_name}</td>
										<td className="py-2.5 pr-4 font-mono text-xs text-body">
											{row.column_name || '(table)'}
										</td>
										<td className="py-2.5 pr-4 font-mono text-xs text-secondary">
											{row.rls_column ? `${row.rls_column} ${row.rls_operator} ${row.rls_value}` : '—'}
										</td>
										<td className="py-2.5 pr-4">
											<select
												value={row.access}
												onChange={(e) =>
													void handleUpsertPolicy({
														...row,
														access: e.target.value as ColumnAccess,
													})
												}
												className="rounded border border-divider bg-surface-default px-2 py-1 text-xs text-heading"
											>
												<option value="allow">Allow</option>
												<option value="mask">Mask ({row.mask_strategy})</option>
												<option value="deny">Deny (Hidden)</option>
											</select>
										</td>
										<td className="py-2.5 text-right">
											<button
												type="button"
												onClick={() => void handleDeletePolicy(row.id)}
												className="text-xs text-red-600 hover:underline"
											>
												Delete
											</button>
										</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
				)}
			</SettingsSection>

			<SettingsSection
				title="Recent Permission Audit"
				hint="Last 50 runtime decisions recorded by GuardedSQLDatabase."
				action={
					<button
						type="button"
						onClick={() => void loadAll()}
						className="rounded border border-divider px-3 py-1 text-xs text-heading"
					>
						Refresh
					</button>
				}
			>
				{audits.length === 0 ? (
					<p className="text-sm text-secondary">No permission audit entries recorded yet.</p>
				) : (
					<div className="overflow-x-auto">
						<table className="w-full border-collapse text-left text-xs">
							<thead>
								<tr className="border-b border-divider text-secondary">
									<th className="py-2 pr-3">Time</th>
									<th className="py-2 pr-3">SSO UID</th>
									<th className="py-2 pr-3">Decision</th>
									<th className="py-2 pr-3">Reason</th>
									<th className="py-2 pr-3">Rows</th>
									<th className="py-2">SQL Preview</th>
								</tr>
							</thead>
							<tbody className="divide-y divide-divider">
								{audits.map((row) => (
									<tr key={row.id}>
										<td className="py-2 pr-3 font-mono text-secondary whitespace-nowrap">
											{row.created_at.slice(0, 19).replace('T', ' ')}
										</td>
										<td className="py-2 pr-3 font-mono text-heading">{row.delegation_uid}</td>
										<td className="py-2 pr-3 font-medium text-heading">{row.decision}</td>
										<td className="py-2 pr-3 font-mono text-body">{row.reason_code}</td>
										<td className="py-2 pr-3 tabular-nums text-body">{row.row_count ?? '—'}</td>
										<td className="max-w-sm truncate py-2 font-mono text-secondary">
											{row.sql_preview || '—'}
										</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
				)}
			</SettingsSection>
		</div>
	);
};
