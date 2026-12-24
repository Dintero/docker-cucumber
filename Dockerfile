ARG DOCKER_REGISTRY=registry-1.docker.io
FROM ${DOCKER_REGISTRY}/library/node:26.15.1-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f AS builder
WORKDIR /usr/src
# Node no longer ships corepack or yarn, so pnpm and yarn come from a locked
# npm package.
COPY tools/package-managers /opt/package-managers
RUN npm ci --prefix /opt/package-managers --no-audit --no-fund
ENV PATH=/opt/package-managers/node_modules/.bin:$PATH
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --silent --frozen-lockfile && \
    rm -rf node_modules/@biomejs node_modules/.bin/biome && \
    find node_modules -type f \( -name '*.map' -o -iname '*.md' -o -iname '*.markdown' \) -delete && \
    find node_modules -mindepth 2 -type d \( -name test -o -name tests -o -name __tests__ \) -prune -exec rm -rf {} + && \
    rm -rf node_modules/@aws-sdk/*/dist-es node_modules/@smithy/*/dist-es node_modules/@aws/*/dist-es \
        node_modules/@aws-sdk/*/dist-types/ts3.4 node_modules/@smithy/*/dist-types/ts3.4

FROM ${DOCKER_REGISTRY}/library/node:26.15.1-alpine3.24@sha256:dd6f241b9c59c6b93629e3b597f4581a834bce342b9834a68cd6cb264abe113f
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
COPY --from=builder /opt/package-managers /opt/package-managers
RUN ln -s /opt/package-managers/node_modules/.bin/* /usr/local/bin/ && \
    pnpm --version && \
    yarn --version && \
    node -e 'const f="./package.json",p=require(f);delete p.packageManager;require("fs").writeFileSync(f,JSON.stringify(p,null,4)+"\n")'

WORKDIR /usr/src/app
ENTRYPOINT ["node", "--import", "tsx", "/usr/src/node_modules/.bin/cucumber-js"]
