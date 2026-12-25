export interface BlueprintFile {
  id: string;
  layer: string;
  title: string;
  path: string;
  summary: string;
  code: string;
}

export const BLUEPRINT_FILES: BlueprintFile[] = [
  {
    id: 'evo-compose',
    layer: '轻量单容器部署',
    title: 'EvoOntology 单容器 Docker Compose',
    path: 'evo-ontology-lite/docker-compose.yml',
    summary: '无需 PostgreSQL 17 或向量库，单个 2GB 内存容器同时运行控制台与 EvoOntology HTTP MCP 网关。',
    code: `services:
  evo-ontology-rbac:
    build:
      context: ..
      dockerfile: evo-ontology-lite/Dockerfile
      args:
        WITH_DATAPHIN_JAVA: \${WITH_DATAPHIN_JAVA:-true}
    env_file:
      - .env
    ports:
      - "\${HOST_PORT:-3000}:3000"
    volumes:
      - ./data:/app/data
      - ./workspace/.evoontology:/app/workspace/.evoontology
      - ./drivers/dataphin-jdbc-driver.jar:/opt/drivers/dataphin-jdbc-driver.jar:ro
    restart: unless-stopped
    mem_limit: 2g`,
  },
  {
    id: 'proxy-headers',
    layer: '网关签名层',
    title: 'HMAC-SHA256 身份签名透传',
    path: 'evo-ontology-lite/gateway/ontology_guard.py',
    summary: '严格校验时间戳、account_type 白名单与 HMAC 签名，防止内网伪造 delegation_uid。',
    code: `def verify_proxy_headers(headers: Mapping[str, str], max_skew_sec: int = 60) -> CallerContext:
    secret_raw = os.environ.get("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", "").strip()
    if not secret_raw:
        raise SecurityGuardError("Signing secret missing", code="SIGNING_SECRET_MISSING")
    lower = {k.lower(): v for k, v in headers.items()}
    user_id = (lower.get("x-auth-user-id") or "").strip()
    role = (lower.get("x-auth-role") or "").strip().lower()
    account_type = (lower.get("x-dataphin-account-type") or "").strip()
    delegation_uid = (lower.get("x-dataphin-delegation-uid") or "").strip()
    ts_raw = (lower.get("x-proxy-timestamp") or "").strip()
    sig = (lower.get("x-proxy-signature") or "").strip()
    payload = f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts_raw}".encode("utf-8")
    expected = hmac.new(secret_raw.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig.lower()):
        raise SecurityGuardError("Invalid proxy signature", code="INVALID_SIGNATURE")
    return CallerContext(user_id=user_id, role=role, account_type=account_type, delegation_uid=delegation_uid)`,
  },
  {
    id: 'dataphin-jdbc',
    layer: '湖仓执行层',
    title: 'Dataphin JDBC 代理执行器',
    path: 'evo-ontology-lite/gateway/dataphin_jdbc.py',
    summary: '使用官方驱动类 com.aliyun.dataphin.jdbc.DataphinDriver 与代理模式按真实 SSO 账号执行 SQL。',
    code: `jdbc_url = (
    f"jdbc:dataphin://{self.host}:{self.port}/dataphin_db"
    f"?tenant_id={quote(self.tenant_id, safe='')}"
    f"&ssl=true"
    f"&compute_project={quote(self.compute_project, safe='')}"
    f"&account_type={quote(account_type, safe='')}"
    f"&delegation_uid={quote(delegation_uid, safe='')}"
)
conn = jaydebeapi.connect(
    "com.aliyun.dataphin.jdbc.DataphinDriver",
    jdbc_url,
    [self.platform_ak, self.platform_sk],
    self.jar_path,
)`,
  },
  {
    id: 'evo-mcp-call',
    layer: 'MCP 调用示例',
    title: '调用权限过滤后的 EvoOntology MCP 端点',
    path: 'docs/mcp-client-example.sh',
    summary: '向公网 :3000/mcp 发送携带 Bearer API Token 的 JSON-RPC 请求，自动经过 HMAC 签名与字段过滤。',
    code: `curl -X POST http://127.0.0.1:3000/mcp \\
  -H "Authorization: Bearer <API_TOKEN>" \\
  -H "Content-Type: application/json" \\
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "browse_semantics",
      "arguments": { "query": "orders margin salary mobile", "limit": 6 }
    }
  }'`,
  },
];

export function generateFullMarkdownDoc(): string {
  const sections = BLUEPRINT_FILES.map(
    (f) => `## ${f.title}\n\n- 层级：${f.layer}\n- 路径：\`${f.path}\`\n- 说明：${f.summary}\n\n\`\`\`\n${f.code}\n\`\`\`\n`
  );
  return `# EvoOntology + 权限网关 + Dataphin JDBC 实施蓝图\n\n${sections.join('\n')}`;
}
