import crypto from 'crypto';
import type { NextRequest } from 'next/server';
import { resolveUser } from './resolve-user';

export interface DataphinProxyContext {
  userId: string;
  email: string;
  role: 'admin' | 'editor' | 'viewer';
  accountType: 'SOURCE_USER_ID' | 'ACCOUNT_NAME' | 'USER_ID';
  delegationUid: string;
  timestamp: string;
  signature: string;
}

const INTERNAL_HMAC_SECRET = process.env.AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET;

/**
 * 复用 auto-ontology 现有 resolve-user.ts 解析链：
 * Browser Session Cookie -> API Token -> MCP OAuth Bearer -> Trusted SSO ID Token
 * 严禁透传客户端自带的 X-Dataphin-* 头，必须由服务端重新计算并 HMAC 签名。
 */
export async function buildTrustedProxyHeaders(
  req: NextRequest
): Promise<Record<string, string> | null> {
  if (!INTERNAL_HMAC_SECRET) {
    throw new Error('缺少 AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET 环境变量');
  }

  const caller = await resolveUser(req);
  if (!caller || caller.banned) {
    return null;
  }

  const accountType =
    (process.env.DATAPHIN_ACCOUNT_TYPE as DataphinProxyContext['accountType']) ||
    'SOURCE_USER_ID';

  // 从 SSO / 用户表提取映射到 Dataphin 的唯一用户标识
  const delegationUid =
    caller.employeeId || caller.ssoSubject || caller.accountName || caller.email;

  const timestamp = Math.floor(Date.now() / 1000).toString();
  const payload = [
    caller.id,
    caller.role,
    accountType,
    delegationUid,
    timestamp,
  ].join('|');

  const signature = crypto
    .createHmac('sha256', INTERNAL_HMAC_SECRET)
    .update(payload)
    .digest('hex');

  return {
    'X-Auth-User-Id': caller.id,
    'X-Auth-Role': caller.role,
    'X-Dataphin-Account-Type': accountType,
    'X-Dataphin-Delegation-Uid': delegationUid,
    'X-Proxy-Timestamp': timestamp,
    'X-Proxy-Signature': signature,
  };
}
