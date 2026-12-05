# Production image for docker-compose.control-tower.yml. Build it only from a
# staged context (scripts/control_tower_stage.py): the verified source archive
# of the accepted frontend revision plus this reviewed packaging file.
ARG NODE_IMAGE=node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f

FROM ${NODE_IMAGE} AS build

ENV CI=1 NEXT_TELEMETRY_DISABLED=1 COREPACK_ENABLE_DOWNLOAD_PROMPT=0
WORKDIR /app

# Corepack verifies the package manager against the hash pinned in package.json.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN corepack pnpm install --frozen-lockfile --ignore-scripts

COPY . .
RUN corepack pnpm build

FROM ${NODE_IMAGE} AS production

ARG OAW_SOURCE_COMMIT
ARG OAW_SOURCE_TREE
ARG OAW_PACKAGING_COMMIT
LABEL org.opencontainers.image.title="OpenAssetWatch Control Tower frontend"
LABEL org.opencontainers.image.revision="${OAW_SOURCE_COMMIT}"
LABEL org.openassetwatch.source.tree="${OAW_SOURCE_TREE}"
LABEL org.openassetwatch.packaging.revision="${OAW_PACKAGING_COMMIT}"

ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
WORKDIR /app

COPY --from=build /app/package.json /app/next.config.ts ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/public ./public
COPY --from=build /app/.next ./.next

USER node
EXPOSE 3000
CMD ["node_modules/.bin/next", "start", "--hostname", "0.0.0.0", "--port", "3000"]
