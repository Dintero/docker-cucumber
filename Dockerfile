ARG DOCKER_REGISTRY=registry-1.docker.io
FROM ${DOCKER_REGISTRY}/library/node:24.21.0-alpine3.24@sha256:ebfe2f90462722a7a4de65e91990e97fe0d401c70e0e762c5b53302f905ec1c1 AS builder
WORKDIR /usr/src
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable pnpm
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --silent --frozen-lockfile && \
    rm -rf node_modules/@biomejs node_modules/.bin/biome && \
    find node_modules -type f \( -name '*.map' -o -iname '*.md' -o -iname '*.markdown' \) -delete && \
    find node_modules -mindepth 2 -type d \( -name test -o -name tests -o -name __tests__ \) -prune -exec rm -rf {} + && \
    rm -rf node_modules/@aws-sdk/*/dist-es node_modules/@smithy/*/dist-es node_modules/@aws/*/dist-es \
        node_modules/@aws-sdk/*/dist-types/ts3.4 node_modules/@smithy/*/dist-types/ts3.4

FROM ${DOCKER_REGISTRY}/library/node:24.21.0-alpine3.24@sha256:ebfe2f90462722a7a4de65e91990e97fe0d401c70e0e762c5b53302f905ec1c1
RUN apk upgrade --no-cache
WORKDIR /usr/src
COPY --from=builder /usr/src/node_modules ./node_modules
# Install dintero-e2e helpers (har-capture, ...) as a node package so
# consumers can `import { harFetch } from "@dintero/e2e-helpers"`.
# Source files are TypeScript; tsx handles them at runtime via the
# `--import tsx` ENTRYPOINT flag.
COPY helpers ./node_modules/@dintero/e2e-helpers
# Register dintero-zap + dintero-zap-to-asff on PATH. Mirrors what pip
# does for the Python sibling image via [project.scripts]. Shell shims
# execute the TS entry points through tsx (same loader as cucumber-js).
RUN printf '#!/bin/sh\nexec node --import tsx /usr/src/node_modules/@dintero/e2e-helpers/src/zap/cli.ts "$@"\n' \
        > /usr/local/bin/dintero-zap && \
    printf '#!/bin/sh\nexec node --import tsx /usr/src/node_modules/@dintero/e2e-helpers/src/zap/to-asff-cli.ts "$@"\n' \
        > /usr/local/bin/dintero-zap-to-asff && \
    chmod +x /usr/local/bin/dintero-zap /usr/local/bin/dintero-zap-to-asff
COPY package.json pnpm-lock.yaml ./
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack install -g "$(node -p 'require("./package.json").packageManager')" && \
    corepack enable pnpm yarn && \
    pnpm --version && \
    node -e 'const f="./package.json",p=require(f);delete p.packageManager;require("fs").writeFileSync(f,JSON.stringify(p,null,4)+"\n")'

WORKDIR /usr/src/app
ENTRYPOINT ["node", "--import", "tsx", "/usr/src/node_modules/.bin/cucumber-js"]
