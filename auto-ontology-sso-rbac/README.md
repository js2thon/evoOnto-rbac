# auto-ontology SSO 用户数据级权限管控集成包

本目录提供可直接集成到 `NVIDIA/auto-ontology` 的参考实现代码，目标是在 **本体问答（Web UI / API / MCP）** 中，基于 **SSO 用户身份** 实现 **表可见性、字段可见/不可见（Column Visibility）、敏感样本值隔离、以及 Dataphin JDBC 代理模式（Delegation Mode）行/列级权限实时执行**。

## 目录说明

- `frontend/auth/dataphin-context.ts`
  复用 `resolve-user.ts` 解析 SSO / Session / API Token / MCP OAuth 身份，服务端使用 HMAC-SHA256 签名并透传 `X-Dataphin-Account-Type`、`X-Dataphin-Delegation-Uid` 等可信头。
- `backend/security/ontology_guard.py`
  1. 校验网关签名头，防止绕过网关直连 FastAPI；
  2. **字段级可见/不可见预过滤**：在本体检索与交给 LLM 之前，直接剔除无权表、不可见字段（`deny`）及敏感字段 `sample_values`；
  3. **SQL AST 校验（sqlglot）**：只允许单条只读 `SELECT`，阻断 `SELECT *`，并拦截越权表与不可见字段。
- `backend/connectors/dataphin_jdbc_proxy.py`
  使用平台级 `DATAPHIN_PLATFORM_AK` / `DATAPHIN_PLATFORM_SK` 建立 JDBC 连接，按每次请求动态注入当前 SSO 用户的 `account_type` 与 `delegation_uid`，由 Dataphin 权限引擎实时执行行/列级隔离与脱敏。
- `mcp/auto_ontology_mcp/auth_middleware.py`
  保持 MCP Server 不持数据库凭证的原则，将 Bearer Token 原样透传至网关，并将 `403` 与行级过滤空结果翻译为清晰提示。
- `deploy/.env.example`
  环境变量模板（无真实密钥）。
- `scripts/dataphin_policy_sync.md`
  结合 Dataphin CLI / Skills 定期核对与同步行、列级授权关系的参考命令。
- `policies/sample_sso_policy.json`
  按 SSO 用户 / 组定义的字段可见、脱敏、不可见策略示例结构。

## 核心安全原则

1. **禁止信任客户端传入的 `delegation_uid`**：只能由服务端在 SSO / OAuth 验签通过后生成。
2. **字段不可见 = 双重拦截**：
   - 在**本体召回层**直接从 LLM 上下文中删除不可见字段（模型无法感知字段名、描述和样本）；
   - 在**SQL 校验层**强制禁用 `SELECT *`，一旦 SQL 中出现不可见字段立即返回 `403`；
   - 在**执行层**由 Dataphin JDBC 代理按真实用户身份做最终兜底。
3. **禁止跨用户复用带不同 `delegation_uid` 的 JDBC Session**。
4. **敏感字段关闭 `sample_values` 采集**，防止侧信道泄露。

## 快速集成步骤

1. 将上述文件拷贝至你的 `auto-ontology` 对应目录。
2. 按 `deploy/.env.example` 配置 Secrets / 环境变量（注意 Dataphin AK/SK 与阿里云 RAM AK 相互独立）。
3. 在 `pgvector` 本体检索返回后调用 `filter_ontology_candidates()`，传入当前 SSO 用户的表/字段权限集合。
4. 在 Text-to-SQL 执行前调用 `validate_readonly_sql()`，通过后再交由 `DataphinJdbcProxyExecutor.execute_query()` 执行。
5. 将 FastAPI 与摄取服务部署在内网，仅暴露 Next.js 网关与 MCP Server。
