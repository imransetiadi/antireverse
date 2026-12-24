#!/usr/bin/env bash
# Slice 64: the way back after an upgrade, rehearsed on the running package (deploy/compose.yml, already up, with
# AR_PUBLIC_ORGANIZATIONS=1 in deploy/.env, and with the image `airverse-backup` built: package-backup.sh does both).
# "Newer" is this version with one more migration. This version has to refuse the database that the newer one migrated,
# to start on it with the setting that it names, with nothing lost, and to start without it after a restore.
set -euo pipefail
cd "$(dirname "$0")/../.."
API=http://127.0.0.1:8787
NEWEST=9999_rehearsal.sql
compose() { docker compose -f deploy/compose.yml --env-file deploy/.env "$@"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
field() { node -e 'let t="";process.stdin.on("data",d=>t+=d).on("end",()=>{let v=JSON.parse(t);for(const k of process.argv[1].split("."))v=v?.[k];if(typeof v!=="string")process.exit(1);console.log(v)})' "$1"; }
organization() { # <variable> <name>
  local key
  key=$(curl -fsS -H 'content-type: application/json' -d "{\"name\":\"$2\"}" "$API/v1/organizations" | field admin_key.key)
  echo "::add-mask::$key"
  printf -v "$1" '%s' "$key"
}
status() { curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $1" "$API/v1/organization"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
docker build -q -t airverse-api:newer - > /dev/null <<EOF
FROM airverse-api
USER root
RUN echo 'ALTER TABLE organizations ADD COLUMN rehearsal text;' > apps/api/migrations/$NEWEST
USER node
EOF
echo 'services: { api: { image: "airverse-api:newer" } }' > "$work/newer.yml"

organization before "before the upgrade"
compose run --rm backup > /dev/null
backup=$(compose run --rm --entrypoint ls backup /backups | tr -d '\r' | tail -1)

echo "== the upgrade"
compose -f "$work/newer.yml" up -d --no-build --wait --wait-timeout 180 api
organization after "after the upgrade"

echo "== this version on that database"
compose stop api
if refusal=$(timeout 60 docker compose -f deploy/compose.yml --env-file deploy/.env run --rm -T --no-deps api 2>&1); then
  fail "this version started"
fi
grep -F "AR_ACCEPT_NEWER_DATABASE=$NEWEST" <<<"$refusal" || fail "it does not name the way on: $refusal"

if timeout 60 docker compose -f deploy/compose.yml --env-file deploy/.env run --rm -T --no-deps \
  -e AR_ACCEPT_NEWER_DATABASE=9998_another.sql api > /dev/null 2>&1; then fail "the name of another migration started it"; fi

echo "== with the setting it names"
AR_ACCEPT_NEWER_DATABASE=$NEWEST compose up -d --no-build --wait --wait-timeout 180 api
compose logs --no-log-prefix api | grep "with 1 migration that it does not know" || fail "it does not warn"
[ "$(status "$before")" = 200 ] || fail "what was there before the upgrade is gone"
[ "$(status "$after")" = 200 ] || fail "what was written after the upgrade is gone"
organization meanwhile "on the older version again"

echo "== the newer version again"
compose -f "$work/newer.yml" up -d --no-build --wait --wait-timeout 180 api
[ "$(status "$meanwhile")" = 200 ] || fail "what the older version wrote is gone"

echo "== the restore, and this version without the setting"
compose stop api console
compose run --rm restore --from "/backups/$backup" --force
compose up -d --no-build --wait --wait-timeout 180
[ "$(status "$before")" = 200 ] || fail "the backup is not back"
[ "$(status "$after")" = 401 ] || fail "what was written after the backup is still there"
echo "The way back works, with a restore and without."
