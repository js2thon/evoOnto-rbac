# 配合 Dataphin CLI & Skills 同步授权清单

查询执行走 Dataphin JDBC 代理模式（Delegation Mode），治理与权限关系同步则可以使用 Dataphin CLI / Skills 定期核对并刷新本体预过滤表/字段策略缓存：

```bash
# 1. 使用治理专员/同步任务独立配置的 Dataphin CLI Profile
export DATAPHIN_ENDPOINT="https://dataphin-api.internal.example.com"
export DATAPHIN_TENANT_ID="3000102488"

# 2. 通过 OpenAPI / CLI 查询行级权限绑定的账号列表（对应接口：GetAccountByRowPermissionId）
dataphin-cli permission row list --tenant-id "$DATAPHIN_TENANT_ID"
dataphin-cli permission row accounts --row-permission-id "<ROW_PERM_ID>" --rule-id "<RULE_ID>"

# 3. 导出字段级可见/不可见授权清单，同步写入 Auto-Ontology 预过滤策略表
# 注意：OpenAPI 修改 Dataphin 权限后最长可能需要 30 分钟全局生效；
# 最终强安全边界始终由 JDBC 代理执行时的 Dataphin 引擎实时兜底。
```
