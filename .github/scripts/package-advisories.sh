#!/usr/bin/env bash
# Slice 65: advisories on the running package (deploy/compose.yml, already up, with AR_PUBLIC_ORGANIZATIONS=1 and
# AR_ADVISORIES=0 in deploy/.env). An import beside the running API is noticed by the API, which makes the Finding and
# the Incident; the Findings page says so. Then the daily service itself: with a fresh list it downloads nothing, stays,
# and stops when it is told. For a database without a list, so once. No request to OSV: the real archive is tried by the workflow "Advisories".
set -euo pipefail
cd "$(dirname "$0")/../.."
API=http://127.0.0.1:8787
compose() { docker compose -f deploy/compose.yml --env-file deploy/.env "$@"; }
fail() { echo "FAILED: $*" >&2; compose logs --no-log-prefix --tail 20 api >&2; exit 1; }
field() { node -e 'let t="";process.stdin.on("data",d=>t+=d).on("end",()=>{let v=JSON.parse(t);for(const k of process.argv[1].split("."))v=v?.[k];console.log(v===undefined?"":String(v))})' "$1"; }
post() { curl -fsS -H 'content-type: application/json' -H "authorization: Bearer $1" -d "$3" "$API$2"; }
findings() { curl -fsS -H "authorization: Bearer $admin" "$API/v1/findings"; }

admin=$(curl -fsS -H 'content-type: application/json' -d '{"name":"advisories"}' "$API/v1/organizations" | field admin_key.key)
echo "::add-mask::$admin"
shield=$(post "$admin" /v1/apps '{"name":"shop","environment":"production"}' | field shield_key.key)
echo "::add-mask::$shield"
post "$shield" /v1/inventory '{"components":[{"name":"airverse-stolen","version":"1.0.1","dev":false},{"name":"airverse-honest","version":"1.0.0","dev":false}]}' > /dev/null

echo "== before an import"
[ "$(findings | field advisories.outdated)" = true ] || fail "an installation without a list does not say so"

echo "== an import beside the running API"
list=$(mktemp)
trap 'rm -f "$list"' EXIT
chmod 644 "$list"
cat > "$list" <<'JSON'
[{"id":"MAL-2026-0001","summary":"Malicious code in airverse-stolen (npm)","published":"2026-01-01T00:00:00Z","modified":"2026-01-01T00:00:00Z",
  "affected":[{"package":{"ecosystem":"npm","name":"airverse-stolen"},"versions":["1.0.1"]}]}]
JSON
compose run --rm -T --no-deps -v "$list:/list.json:ro" advisories \
  node --import tsx apps/api/src/vulns/cli.ts --fixture /list.json | grep "received=1 inserted=1" || fail "the import"

for _ in $(seq 1 50); do
  [ "$(findings | field advisories.outdated)" = false ] && break
  sleep 2
done
[ "$(findings | field advisories.outdated)" = false ] || fail "the API did not notice the import"
[ "$(findings | field findings.length)" = 1 ] || fail "not one Finding: $(findings)"
[ "$(findings | field findings.0.advisory_id)" = MAL-2026-0001 ] || fail "another Finding"
incidents=$(curl -fsS -H "authorization: Bearer $admin" "$API/v1/incidents")
[ "$(field incidents.0.severity <<<"$incidents")" = critical ] || fail "no critical Incident: $incidents"

echo "== the daily service"
AR_ADVISORIES=1 compose up -d --no-build advisories
sleep 8
[ "$(compose ps --format '{{.State}}' advisories)" = running ] || fail "it does not stay: $(compose logs advisories)"
if compose logs --no-log-prefix advisories | grep .; then fail "with a fresh list it has nothing to do"; fi
container=$(compose ps -q advisories)
begin=$SECONDS
docker stop -t 30 "$container" > /dev/null
[ $((SECONDS - begin)) -lt 10 ] || fail "it does not stop when it is told"
[ "$(docker inspect -f '{{.State.ExitCode}}' "$container")" = 0 ] || fail "it stops with an error"
compose rm -f advisories > /dev/null
echo "Advisories reach the running package."
