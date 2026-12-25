// SPDX-FileCopyrightText: Copyright (c) 2024-2026, NVIDIA CORPORATION & AFFILIATES.
// All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { resolveSubjectToken } from '@/auth/sso-token';
import { buildInternalIdentityHeaders } from '@/lib/internalIdentity';
import {
	buildDataphinProxyHeaders,
	isDelegationEnabled,
	type DataphinAccountType,
} from '@/lib/dataphinContext';
import { buildGatewayHeaders } from '@/lib/server/gatewayAuth';

const PYTHON_API_URL = process.env.PYTHON_API_URL ?? 'http://127.0.0.1:3001';

export const PROXY_CACHE_CONTROL = 'private, no-store';

export async function proxyToBackend(
	req: Request,
	{
		userId,
		role,
		delegationUid,
		accountType,
	}: {
		userId?: string;
		role?: string | null;
		delegationUid?: string | null;
		accountType?: DataphinAccountType;
	} = {},
): Promise<Response> {
	const incoming = new URL(req.url);
	const target = `${PYTHON_API_URL}${incoming.pathname}${incoming.search}`;

	const headers: Record<string, string> = {
		Accept: 'application/json',
		...buildGatewayHeaders(),
	};
	const contentType = req.headers.get('content-type');
	if (contentType) headers['Content-Type'] = contentType;
	if (userId) {
		Object.assign(headers, buildInternalIdentityHeaders(userId));
		if (isDelegationEnabled()) {
			const subjectToken = delegationUid ? null : await resolveSubjectToken(userId);
			Object.assign(
				headers,
				buildDataphinProxyHeaders({
					userId,
					role: role ?? null,
					delegationUid,
					subjectToken,
					accountType,
				}),
			);
		}
	}

	const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
	const body = hasBody ? await req.arrayBuffer() : undefined;

	const upstream = await fetch(target, { method: req.method, headers, body });

	const respBody = await upstream.arrayBuffer();
	return new Response(respBody, {
		status: upstream.status,
		headers: {
			'Content-Type': upstream.headers.get('content-type') ?? 'application/json',
			'Cache-Control': PROXY_CACHE_CONTROL,
		},
	});
}
