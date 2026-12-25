# 放置 Dataphin JDBC 驱动 JAR 包说明

阿里云 Dataphin JDBC 驱动 **未发布在公共 Maven 中央仓库**，请按以下步骤从企业 Dataphin 控制台手动下载后放到本目录：

1. 登录企业 Dataphin 控制台 → **服务** → **应用管理**（或 **AccessKey 管理 / OpenAPI 调用说明** 页面）。
2. 下载与你当前 Dataphin 实例版本匹配的 JDBC 驱动 `.jar` 文件（需注意高版本驱动通常不能连接低版本实例）。
3. 将文件重命名或放置在：`./drivers/dataphin-jdbc-driver.jar`。
4. 驱动类名固定为：`com.aliyun.dataphin.jdbc.DataphinDriver`。
5. 启动时使用 `docker-compose.dataphin.yml` 挂载至容器内 `/opt/drivers/dataphin-jdbc-driver.jar`。

> **安全提示**：不要将 `.jar` 或包含真实 `DATAPHIN_PLATFORM_AK` / `DATAPHIN_PLATFORM_SK` 的 `.env` 提交到公开 Git 仓库。
