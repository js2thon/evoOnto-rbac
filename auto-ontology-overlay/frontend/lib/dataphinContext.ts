// SPDX-License-Identifier: Apache-2.0
// Fail-closed HMAC-SHA256 signed Dataphin delegation headers for the Next.js -> FastAPI hop.

import crypto from 'crypto';

export type DataphinAccountType = 'SOURCE_USER_ID' | 'ACCOUNT_NAME' | 'USER_ID';

const ALLOWED_ACCOUNT_TYPES = new Set<DataphinAccountType>([
	'SOURCE_USER_ID',
	'ACCOUNT_NAME',
	'USER_ID',
]);

/**
 * Decode an SSO JWT payload (without signature re-verification — the IdP / backend
 * owns trust; this simply extracts the mapped Dataphin identifier claim).
 */
export function extractDelegationUidFromJwt(
	token: string | null | undefined,
	claimName?: string,
): string | null {
	if (!token) return null;
	const parts = token.split('.');
	if (parts.length < 2) return null;
	try {
		const payload = JSON.parse(
			Buffer.from(parts[1], 'base64url').toString('utf8'),
		) as Record<string, unknown>;
		const preferredClaim = (claimName || process.env.DATAPHIN_DELEGATION_CLAIM || 'employee_id').trim();
		for (const key of [preferredClaim, 'employee_id', 'preferred_username', 'email', 'sub']) {
			const val = payload[key];
			if (typeof val === 'string' && val.trim()) {
				return val.trim();
			}
		}
		return null;
	} catch {
		return null;
	}
}

export function isDelegationEnabled(): boolean {
	return process.env.DATAPHIN_ENABLE_DELEGATION_HEADERS === 'true';
}

export function buildDataphinProxyHeaders(params: {
	userId: string;
	role: string | null;
	delegationUid?: string | null;
	subjectToken?: string | null;
	accountType?: DataphinAccountType;
}): Record<string, string> {
	const rawAccountType = (
		params.accountType ??
		process.env.DATAPHIN_ACCOUNT_TYPE ??
		'SOURCE_USER_ID'
	).toUpperCase() as DataphinAccountType;

	if (!ALLOWED_ACCOUNT_TYPES.has(rawAccountType)) {
		throw new Error(`Unsupported DATAPHIN_ACCOUNT_TYPE: ${rawAccountType}`);
	}

	const secret = (process.env.AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET ?? '').trim();
	if (!secret) {
		throw new Error(
			'AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET must be set when DATAPHIN_ENABLE_DELEGATION_HEADERS=true',
		);
	}

	const resolvedDelegationUid = (
		params.delegationUid ||
		extractDelegationUidFromJwt(params.subjectToken) ||
		params.userId
	).trim();

	if (!resolvedDelegationUid) {
		throw new Error('Cannot sign delegation headers without a non-empty delegation_uid');
	}

	const role = (params.role || 'viewer').trim().toLowerCase();
	const timestamp = Math.floor(Date.now() / 1000).toString();
	const payload = [
		params.userId,
		role,
		rawAccountType,
		resolvedDelegationUid,
		timestamp,
	].join('|');

	const signature = crypto
		.createHmac('sha256', secret)
		.update(payload)
		.digest('hex');

	return {
		'X-Auth-User-Id': params.userId,
		'X-Auth-Role': role,
		'X-Dataphin-Account-Type': rawAccountType,
		'X-Dataphin-Delegation-Uid': resolvedDelegationUid,
		'X-Proxy-Timestamp': timestamp,
		'X-Proxy-Signature': signature,
	};
}
