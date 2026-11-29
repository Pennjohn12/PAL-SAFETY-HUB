ARG PAL_SIGNATURES_IMAGE=scratch
FROM ${PAL_SIGNATURES_IMAGE} AS signatures
FROM node:24.15.0-alpine@sha256:d1b3b4da11eefd5941e7f0b9cf17783fc99d9c6fc34884a665f40a06dbdfc94f AS app
WORKDIR /pal
COPY package.json pnpm-lock.yaml ./
RUN npm install --global --ignore-scripts pnpm@10.11.0 \
    && pnpm install --prod --frozen-lockfile --ignore-scripts
COPY functions ./functions
COPY functions-employee-link ./functions-employee-link
COPY functions-public-intake ./functions-public-intake
WORKDIR /pal
RUN node --check functions/employee-certification-deployment/runtime.cjs \
    && node -e "require('firebase-admin/app');require('firebase-admin/firestore');require('@google-cloud/storage');require('google-auth-library');require('./functions/employee-certification-deployment/runtime.cjs')"

FROM app AS host
ENV PAL_ROLE=host
USER 1000:1000
ENTRYPOINT ["node","functions/employee-certification-deployment/runtime.cjs"]

FROM clamav/clamav:1.5.2_base@sha256:3aa0c6d6a966dc062899e070fb13f87485acf0cbb710fccaae9a848cd5f5b09a AS worker
ARG PAL_SIGNATURES_IMAGE
RUN printf '%s' "$PAL_SIGNATURES_IMAGE" | grep -Eq '@sha256:[a-f0-9]{64}$'
COPY --from=app /usr/local/bin/node /usr/local/bin/node
COPY --from=app /pal /pal
COPY --from=signatures /pal-signatures /pal-signatures
WORKDIR /pal
RUN node --version && clamscan --version \
    && test -n "$(find /pal-signatures -type f \( -name '*.cvd' -o -name '*.cld' \) -print -quit)"
HEALTHCHECK NONE
ENV PAL_ROLE=worker
USER 1000:1000
ENTRYPOINT ["node","functions/employee-certification-deployment/runtime.cjs"]
