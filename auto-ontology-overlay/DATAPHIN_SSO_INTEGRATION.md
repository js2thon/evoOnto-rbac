# NVIDIA auto-ontology × Dataphin SSO / 字段级权限完整集成包

运行根目录 `./setup-auto-ontology.sh` 后，本目录会以“覆盖 + 新增”方式直接接入官方 `NVIDIA/auto-ontology`（固定提交 `70e75e5b3ea1ee206a9c6e32518574e14f301016`）的真实运行链路。

## 已打通的完整链路

1. **数据库持久化层**
   - `alembic/versions/e9b2c4d6f8a1_add_data_permission_policies.py`（接续官方 HEAD `d81f3c6a2b47`）新增 `data_permission_settings`、`data_permission_policy`、`data_permission_audit` 三张表。
   - `auto_ontology/dal/data_permissions.py` 提供参数化 CRUD、批量同步接口、15 秒 TTL 策略缓存（写操作立即失效），以及 **deny > mask > allow** 合并语义。
2. **安全守卫与运行态接线**
   - `auto_ontology/security/ontology_guard.py` — 严格 fail-closed HMAC-SHA256 签名校验、`sqlglot` 只读与禁 `SELECT *`/`t.*` 检查、CTE 追踪、AST 级 RLS `WHERE` 注入、结果层真实脱敏（`partial` / `hash` / `null`）与敏感字段样本剥离。
   - `auto_ontology/security/runtime_context.py` — 基于 `ContextVar` 将当前用户策略透传给本体召回。
   - `auto_ontology/retrieval/text_to_sql/react/catalog.py` — 在 LLM 获取表/字段前直接过滤无权表、隐藏字段及敏感样本。
   - `auto_ontology/server/model_interchange/embed.py` — 入库向量化前按环境变量 `DISABLE_SENSITIVE_SAMPLES=true` 剥离敏感样本值。
   - `auto_ontology/connectors/dataphin_jdbc.py` — 基于官方驱动类 **`com.aliyun.dataphin.jdbc.DataphinDriver`** 的 `DataphinDatabase`（含并发信号量、超时与脱敏报错）。
   - `auto_ontology/connectors/guarded.py` & `registry.py` — 注册 `"dataphin"` 连接器并封装 `GuardedSQLDatabase` 守卫包装器。
   - `auto_ontology/server/chat/router.py` & `worker.py` — 校验签名头并把 `caller_context` 传入子进程绑定策略与守卫连接器。
3. **后端管理 API 与官方管理页面**
   - `auto_ontology/server/data_permissions/router.py` & `auto_ontology/server/__main__.py` 挂载 `/api/data-permissions/{settings,policies,sync,audit,me}`。
   - `frontend/lib/dataphinContext.ts`（缺失密钥 fail-closed 报错 + JWT `delegation_uid` 提取）、`frontend/auth/proxy-backend.ts`、`frontend/app/api/chat/completions/route.ts`、`frontend/app/api/data-permissions/**`。
   - `frontend/components/settings/SettingsNav.tsx`（复用官方导航在 `Access & Security` 下新增 `Data Permissions`）与 `DataPermissionsManager.tsx`（已直连真实后端 CRUD 与审计接口）。
4. **MCP 与运维脚本**
   - `mcp/auto_ontology_mcp/chat.py` & `dataphin_auth_middleware.py` 对齐官方 `/api/chat/completions` SSE 与 401/403/空集行级权限提示。
   - `scripts/sync_dataphin_policies.py` 支持定时任务推送 Dataphin 导出的 JSON 策略。
   - `tests/test_ontology_guard.py` 提供安全与策略单测。

## 生产部署步骤

```bash
# 1. 合入官方源码并检查覆盖完整性
chmod +x setup-auto-ontology.sh
./setup-auto-ontology.sh

# 2. 放置与企业 Dataphin 版本匹配的 JDBC 驱动 JAR
#    从 Dataphin 控制台（服务 -> 应用管理 / AccessKey 管理）下载
cp /path/to/dataphin-jdbc-driver.jar auto-ontology/drivers/dataphin-jdbc-driver.jar

# 3. 追加环境变量并填写强随机签名密钥及 Dataphin 参数
cd auto-ontology
cat .env.dataphin.example >> .env
# 编辑 .env，设置 AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET=$(openssl rand -hex 32) 等

# 4. 构建镜像 -> 执行迁移 -> 启动全部服务
docker compose -f docker-compose.yml -f docker-compose.dataphin.yml build
docker compose -f docker-compose.yml -f docker-compose.dataphin.yml run --rm auto-ontology migrate
docker compose -f docker-compose.yml -f docker-compose.dataphin.yml up -d
```

## 上线前建议核对项
- 在具备 `sqlglot` 的 Python 环境执行：`python -m unittest discover -s tests -v`。
- 在目标企业网络验证 Dataphin JDBC 驱动版本与 `DATAPHIN_DELEGATION_CLAIM`（如 `employee_id`）是否与 IdP ID Token 一致。
- 仅开放前端 `3000` 端口给终端用户，确保 FastAPI `3001` 端口仅在私网/Docker 内网可达。
