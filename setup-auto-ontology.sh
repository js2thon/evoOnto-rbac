#!/usr/bin/env bash
set -euo pipefail

PINNED_COMMIT="70e75e5b3ea1ee206a9c6e32518574e14f301016"
TARGET_DIR="auto-ontology"
OVERLAY_DIR="auto-ontology-overlay"
VERIFY_ONLY="false"

if [ "${1:-}" = "--verify-only" ]; then
  VERIFY_ONLY="true"
fi

if [ ! -d "$OVERLAY_DIR" ]; then
  echo "ERROR: 未找到 $OVERLAY_DIR 目录，请在仓库根目录执行此脚本。" >&2
  exit 1
fi

REQUIRED_FILES=(
  "alembic/versions/e9b2c4d6f8a1_add_data_permission_policies.py"
  "auto_ontology/security/ontology_guard.py"
  "auto_ontology/security/runtime_context.py"
  "auto_ontology/dal/data_permissions.py"
  "auto_ontology/connectors/dataphin_jdbc.py"
  "auto_ontology/connectors/guarded.py"
  "auto_ontology/connectors/registry.py"
  "auto_ontology/server/data_permissions/router.py"
  "auto_ontology/server/__main__.py"
  "auto_ontology/server/chat/router.py"
  "auto_ontology/server/chat/worker.py"
  "auto_ontology/retrieval/text_to_sql/react/catalog.py"
  "auto_ontology/server/model_interchange/embed.py"
  "frontend/lib/dataphinContext.ts"
  "frontend/auth/proxy-backend.ts"
  "frontend/app/api/chat/completions/route.ts"
  "frontend/app/api/data-permissions/me/route.ts"
  "frontend/app/api/data-permissions/[...path]/route.ts"
  "frontend/components/settings/SettingsNav.tsx"
  "frontend/app/settings/data-permissions/page.tsx"
  "frontend/app/settings/data-permissions/DataPermissionsManager.tsx"
  "mcp/auto_ontology_mcp/chat.py"
  "mcp/auto_ontology_mcp/dataphin_auth_middleware.py"
  "Dockerfile"
  "docker-compose.dataphin.yml"
  ".env.dataphin.example"
  "scripts/sync_dataphin_policies.py"
  "tests/test_ontology_guard.py"
)

for rel in "${REQUIRED_FILES[@]}"; do
  if [ ! -f "$OVERLAY_DIR/$rel" ]; then
    echo "ERROR: 缺少必要覆盖文件: $OVERLAY_DIR/$rel" >&2
    exit 1
  fi
done

echo "校验通过：${#REQUIRED_FILES[@]} 个核心覆盖文件全部齐全。"
if [ "$VERIFY_ONLY" = "true" ]; then
  exit 0
fi

if [ ! -d "$TARGET_DIR/.git" ]; then
  echo "正在拉取官方 NVIDIA/auto-ontology 源码（固定提交: $PINNED_COMMIT）..."
  git clone --depth 1 https://github.com/NVIDIA/auto-ontology.git "$TARGET_DIR"
  git -C "$TARGET_DIR" fetch --depth 1 origin "$PINNED_COMMIT"
  git -C "$TARGET_DIR" checkout --detach "$PINNED_COMMIT"
else
  CURRENT_HEAD="$(git -C "$TARGET_DIR" rev-parse HEAD)"
  echo "检测到已存在 $TARGET_DIR (HEAD: $CURRENT_HEAD)。"
  if [ "$CURRENT_HEAD" != "$PINNED_COMMIT" ]; then
    echo "警告：当前提交与推荐基线 $PINNED_COMMIT 不一致，请确认无冲突后再继续。" >&2
  fi
fi

echo "正在将 SSO / RBAC 与 Dataphin JDBC 代理改造文件合入 $TARGET_DIR ..."
cp -R "$OVERLAY_DIR"/* "$TARGET_DIR"/
cp "$OVERLAY_DIR/.env.dataphin.example" "$TARGET_DIR/.env.dataphin.example"

echo ""
echo "合入完成！上线部署步骤："
echo "1. 放置与企业 Dataphin 版本匹配的 JDBC 驱动 JAR："
echo "   $TARGET_DIR/drivers/dataphin-jdbc-driver.jar"
echo "2. 配置环境变量（务必生成强随机 AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET）："
echo "   cat $TARGET_DIR/.env.dataphin.example >> $TARGET_DIR/.env"
echo "3. 构建镜像并先执行数据库迁移（创建数据权限表）："
echo "   cd $TARGET_DIR && docker compose -f docker-compose.yml -f docker-compose.dataphin.yml build"
echo "   docker compose -f docker-compose.yml -f docker-compose.dataphin.yml run --rm auto-ontology migrate"
echo "4. 启动全部服务："
echo "   docker compose -f docker-compose.yml -f docker-compose.dataphin.yml up -d"
echo "5. 在管理后台 Settings -> Access & Security -> Data Permissions 配置并验证权限策略。"
