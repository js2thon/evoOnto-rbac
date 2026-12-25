// SPDX-License-Identifier: Apache-2.0
import { withPermission } from '@/auth/with-auth';
import { proxyToBackend } from '@/auth/proxy-backend';

export const GET = withPermission({ pii: ['manage'] })((req, { user }) =>
	proxyToBackend(req, { userId: user.id, role: user.role }),
);

export const POST = withPermission({ pii: ['manage'] })((req, { user }) =>
	proxyToBackend(req, { userId: user.id, role: user.role }),
);

export const PUT = withPermission({ pii: ['manage'] })((req, { user }) =>
	proxyToBackend(req, { userId: user.id, role: user.role }),
);

export const DELETE = withPermission({ pii: ['manage'] })((req, { user }) =>
	proxyToBackend(req, { userId: user.id, role: user.role }),
);
