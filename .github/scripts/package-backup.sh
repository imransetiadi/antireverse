#!/usr/bin/env bash
# Slice 30d: proves the packaged deployment's backup on the running package (deploy/compose.yml, already up, with
# AR_PUBLIC_ORGANIZATIONS=1 in deploy/.env): a backup, the loss of the database and of the key files, a restore into
# nothing, and a restore over newer data and other keys. "Restored" means: the same admin key works, and the same key
# signs policies.
set -euo pipefail
cd "$(dirname "$0")/../.."
API=http://127.0.0.1:8787
compose() { docker compose -f deploy/compose.yml --env-file deploy/.env "$@"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
field() { node -e 'let t="";process.stdin.on("data",d=>t+=d).on("end",()=>{let v=JSON.parse(t);for(const k of process.argv[1].split("."))v=v?.[k];if(typeof v!=="string")process.exit(1);console.log(v)})' "$1"; }

# Makes an Organization and leaves its admin key in the variable named; the key never reaches the log.
organization() { # <variable> <name>
  local key
  key=$(curl -fsS -H 'content-type: application/json' -d "{\"name\":\"$2\"}" "$API/v1/organizations" | field admin_key.key)
  echo "::add-mask::$key"
  printf -v "$1" '%s' "$key"
}
status() { curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $1" "$API/v1/organization"; }
name_of() { curl -fsS -H "authorization: Bearer $1" "$API/v1/organization" | field organization.name; }
signing_key() { curl -fsS "$API/v1/signing-key" | field public_key; }
start() { compose up -d --wait --wait-timeout 180 api; }

compose --profile backup build --quiet

organization first "before the backup"
identity=$(signing_key)
echo "== backup"
compose run --rm backup --keep 35
backup=$(compose run --rm --entrypoint ls backup /backups | tr -d '\r')
[[ $backup =~ ^airverse-[0-9]{8}T[0-9]{6}Z$ ]] || fail "one backup was expected, found: $backup"
organization later "after the backup"

echo "== the database and the key files are lost"
compose down
docker volume rm airverse_pgdata airverse_apidata
compose run --rm restore --from "/backups/$backup"
start
[ "$(name_of "$first")" = "before the backup" ] || fail "the Organization of the backup is not back"
[ "$(signing_key)" = "$identity" ] || fail "the signing key is another one"
[ "$(status "$later")" = 401 ] || fail "a key made after the backup still works"

echo "== only the key files are lost, the API makes new ones, and a restore puts the old ones back over newer data"
compose down
docker volume rm airverse_apidata
start
[ "$(signing_key)" != "$identity" ] || fail "a new key volume should have given a new signing key"
organization newer "after the restore"
compose stop api console
refusal=$(compose run --rm restore --from "/backups/$backup" 2>&1) && fail "a restore replaced data without --force"
[[ $refusal == *"the database already holds tables"* ]] || fail "refused for another reason: $refusal"
compose run --rm restore --from "/backups/$backup" --force
start
[ "$(name_of "$first")" = "before the backup" ] || fail "the Organization of the backup is not back"
[ "$(signing_key)" = "$identity" ] || fail "the signing key is another one"
[ "$(status "$newer")" = 401 ] || fail "what was written after the backup is still there"
echo "Backup and restore of the package work."
