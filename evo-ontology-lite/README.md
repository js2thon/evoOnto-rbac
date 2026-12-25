# EvoOntology + 权限网关 + Dataphin JDBC（极轻量单容器方案）

相比 `NVIDIA/auto-ontology`（PostgreSQL 17 + pgvector + Next.js + Prisma 多容器架构），本方案将 **EvoOntology 版本化 JSON 本体层**、**现有 SSO/RBAC 权限管控台** 与 **Dataphin JDBC 代理执行器** 整合进**单个容器**（默认限制 `2GB` 内存，无需 PG 与向量库）。

## 架构概览

```text
终端用户 / Agent (MCP)
        │  Authorization: Bearer <token>
        ▼
  :3000 Express 管控台 + 认证转发层（公网仅暴露此端口）
    ├── React 管理界面：SSO、用户、RBAC、字段可见/脱敏/RLS、审计
    └── /api/evo/* 与 /mcp ──▶ HMAC-SHA256 签名转发
                                    ▼
  127.0.0.1:8088 Python EvoOntology 网关（仅容器内回环）
    ├── GuardedEvoOntology：按用户策略过滤 terms / mappings / relations / constraints / evidence
    ├── sqlglot AST 守卫：只读校验、禁 SELECT */table.*、CTE 追踪、AST 级 RLS 注入
    ├── 结果脱敏层：partial / hash / null
    ├── 自进化隔离：普通查询仅写脱敏轨迹，提案需管理员审批后才发布 vN+1
    └── DataphinJdbcExecutor（com.aliyun.dataphin.jdbc.DataphinDriver）
```

## 快速部署

```bash
cp evo-ontology-lite/.env.example evo-ontology-lite/.env
# 编辑 .env 填写管理员密码、强随机签名密钥与 Dataphin 参数
# 从企业 Dataphin 控制台下载匹配版本 JDBC 驱动并放到：
#   evo-ontology-lite/drivers/dataphin-jdbc-driver.jar

docker compose -f evo-ontology-lite/docker-compose.yml up --build -d
```

- 仅做本地无 Java 冒烟测试时，可在 `.env` 中设置 `WITH_DATAPHIN_JAVA=false` 与 `EXECUTION_BACKEND=sqlite`。
- 对外提供的 MCP 端点为 `POST http://<host>:3000/mcp`（需携带管控台签发的 Bearer API Token 或会话 Token），暴露工具：`browse_semantics`、`resolve_semantics`、`execute_sql`、`get_my_permissions`。
- 兼容 `ruc-datalab/EvoOntology` v1.1.0 标准目录结构（`active.json` + `versions/<v>/{terms,mappings,relations,constraints,evidence}.json`），可直接挂载你的 EvoOntology 工作区目录到 `./workspace/.evoontology`。

## 运行安全单元测试

```bash
python3 -m unittest discover -s evo-ontology-lite/tests -v
```
