# SPDX-License-Identifier: Apache-2.0
# Single-container lightweight deployment:
#   - React + Express Governance Console (:3000, public)
#   - EvoOntology + RBAC MCP Gateway (127.0.0.1:8088, private loopback)
#   - Optional OpenJDK 17 + JPype1 + JayDeBeApi for Dataphin JDBC Delegation
#
# Build from repository root:
#   docker build -f evo-ontology-lite/Dockerfile -t evo-ontology-rbac:latest .

ARG WITH_DATAPHIN_JAVA=true

############################
# Stage 1: Build Governance Console UI
############################
FROM node:22-alpine AS ui-builder
WORKDIR /build
COPY package.json bun.lock* package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY index.html vite.config.ts tsconfig.json ./
COPY src/ ./src/
COPY server.ts ./
COPY server/ ./server/
RUN npm run build

############################
# Stage 2: Lightweight Single-Container Runtime
############################
FROM python:3.12-slim AS runtime
ARG WITH_DATAPHIN_JAVA=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NODE_ENV=production \
    PORT=3000 \
    EVO_GATEWAY_URL=http://127.0.0.1:8088 \
    EVO_WORKSPACE_PATH=/app/workspace/.evoontology \
    GOVERNANCE_STATE_PATH=/app/data/governance-state.json \
    EVO_AUDIT_PATH=/app/data/evo-audit.jsonl \
    DATAPHIN_JDBC_JAR=/opt/drivers/dataphin-jdbc-driver.jar \
    DATAPHIN_JDBC_DRIVER=com.aliyun.dataphin.jdbc.DataphinDriver

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        tini \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && if [ "$WITH_DATAPHIN_JAVA" = "true" ]; then \
        apt-get install -y --no-install-recommends openjdk-17-jre-headless gcc python3-dev \
        && mkdir -p /opt/drivers; \
    fi \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 1000 evorun \
 && useradd --system --uid 1000 --gid evorun --home /app --shell /usr/sbin/nologin evorun

WORKDIR /app

COPY evo-ontology-lite/requirements.txt ./evo-requirements.txt
RUN pip install --no-cache-dir -r ./evo-requirements.txt \
 && if [ "$WITH_DATAPHIN_JAVA" = "true" ]; then \
        pip install --no-cache-dir JPype1 JayDeBeApi; \
    fi \
 && rm -f ./evo-requirements.txt

# Copy Python gateway + sample EvoOntology v0 workspace
COPY --chown=evorun:evorun evo-ontology-lite/gateway/ ./gateway/
COPY --chown=evorun:evorun evo-ontology-lite/sample-workspace/.evoontology/ ./workspace/.evoontology/
COPY --chown=evorun:evorun evo-ontology-lite/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Copy Node/Express governance server + built React console
COPY --from=ui-builder --chown=evorun:evorun /build/dist ./dist
COPY --from=ui-builder --chown=evorun:evorun /build/node_modules ./node_modules
COPY --from=ui-builder --chown=evorun:evorun /build/package.json ./package.json
COPY --from=ui-builder --chown=evorun:evorun /build/server.ts ./server.ts
COPY --from=ui-builder --chown=evorun:evorun /build/server ./server
COPY --from=ui-builder --chown=evorun:evorun /build/src ./src
COPY --from=ui-builder --chown=evorun:evorun /build/tsconfig.json ./tsconfig.json

RUN mkdir -p /app/data && chown -R evorun:evorun /app/data /app/workspace

USER evorun
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -sf http://127.0.0.1:8088/health >/dev/null && curl -sf http://127.0.0.1:3000/api/auth/status >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
