# Airverse images (slices 30c, 30d), from the repository root:
#   docker build -f deploy/Dockerfile --target api -t airverse-api .
#   docker build -f deploy/Dockerfile --target console -t airverse-console .
#   docker build -f deploy/Dockerfile --target backup -t airverse-backup .
# No secret is read at build time or kept in an image: every setting arrives as an environment variable at start
# (deploy/env.example lists them). All run as an unprivileged user.
FROM node:22-trixie-slim AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY . .
RUN npm ci --no-audit --no-fund
RUN npm run build -w @antireverse/console
# What runs needs no compiler, no test tool and no build cache. (npm keeps Playwright because Next.js names it as an
# optional peer.)
RUN npm prune --omit=dev --no-audit --no-fund \
  && rm -rf apps/console/.next/cache node_modules/playwright node_modules/playwright-core node_modules/@playwright

# What both images start from: Node alone. The base image's npm, npx, corepack and yarn are not used at run time, and
# their own packages are most of what an image scan finds (slice 31a): start a command with `node`, not with npm.
FROM node:22-trixie-slim AS runtime
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
  /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=build /app /app

# The API: no build step, it starts through tsx. The key files (Policy Bundle signing key, attestation keys, mail hash
# key) are written BESIDE the data directory, so AR_DATA_DIR is /data/pg and the keys land in /data: mount a volume
# there and keep it with every backup; a new volume is a new identity.
FROM runtime AS api
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8787 AR_DATA_DIR=/data/pg
RUN mkdir -p /data && chown node:node /data
VOLUME /data
USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8787)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "--import", "./apps/api/src/no-inspector.mjs", "--import", "tsx", "apps/api/src/main.ts"]

# Backup and restore (slice 30d), started by hand or from cron, never beside the API: the same commands as
# `npm run data:backup-server`, on the client tools of the very image that runs the database. The API's own image holds
# no database client. The base image's gosu is for its server's start and is not used here.
FROM postgres:16-trixie AS backup
RUN rm -f /usr/local/bin/gosu
WORKDIR /app
COPY --from=runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=runtime /app /app
ENV NODE_ENV=production
# The API's `node` user has the same number: it may read the key files, and a volume first used here belongs to it.
RUN mkdir -p /data /backups && chown 1000:1000 /data /backups && chmod 0700 /backups \
  && node --version && pg_dump --version && pg_restore --version && psql --version
USER 1000:1000
ENTRYPOINT ["node", "--import", "tsx", "apps/api/src/backup/server-cli.ts"]
CMD ["--help"]

# The Console: the production build made above; AR_API_URL (read at start) says where the API is.
FROM runtime AS console
ENV NODE_ENV=production
WORKDIR /app/apps/console
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD node -e "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.status<500?0:1),()=>process.exit(1))"
CMD ["node", "../../node_modules/next/dist/bin/next", "start", "--hostname", "0.0.0.0", "--port", "3000"]
