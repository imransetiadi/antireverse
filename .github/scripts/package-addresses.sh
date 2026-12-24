#!/usr/bin/env bash
# Slice 61: addresses on the running package (deploy/compose.yml, already up, with AR_WEBAUTHN_* set). Requests from the
# host reach the API as those of a reverse proxy on the host do. Proves that visitors count by their own network behind
# such a proxy and behind the Console, that what a visitor writes into the headers changes nothing, that the Console
# knows the API's public address, and that a setting that cannot be read stops the start.
set -euo pipefail
cd "$(dirname "$0")/../.."
API=http://127.0.0.1:8787
compose() { docker compose -f deploy/compose.yml --env-file deploy/.env "$@"; }
fail() { echo "FAILED: $*" >&2; exit 1; }

echo "== whom the API trusts"
compose logs --no-log-prefix api | grep "trusted proxies: " || fail "the API does not say whom it trusts"

# The limit of the attestations comes first of all (60 a minute for one network), so a request without a body will do.
attest() { # <X-Forwarded-For>
  curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-Forwarded-For: $1" "$API/v1/attest/challenge"
}
echo "== behind a reverse proxy on the host"
# Two rounds at most: the minute may turn in the middle of one.
for round in 1 2; do
  for n in $(seq 1 61); do last=$(attest "10.9.8.$n, 198.51.100.7"); done
  [ "$last" = 429 ] && break
done
[ "$last" = 429 ] || fail "61 requests of one visitor in a minute: $last"
other=$(attest "198.51.100.7, 192.0.2.1")
[ "$other" != 429 ] || fail "another visitor counts as the first"

echo "== behind the Console"
# From the Console's container, as the Console asks: 30 open passkey challenges for one network, then 429.
compose exec -T console node --input-type=module - <<'JS'
const ask = async (visitor) =>
  (await fetch("http://api:8787/v1/auth/passkey/options", {
    method: "POST",
    headers: { "content-type": "application/json", "x-airverse-client-address": visitor },
    body: "{}",
  })).status;
const first = [];
for (let n = 0; n < 31; n += 1) first.push(await ask("198.51.100.7"));
const other = await ask("192.0.2.1");
console.log(`one visitor: ${first.filter((s) => s === 200).length} answered, then ${first.at(-1)}; another: ${other}`);
if (first.slice(0, 30).some((s) => s !== 200) || first.at(-1) !== 429 || other !== 200) process.exit(1);
JS

echo "== a visitor cannot speak as the Console"
forged=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{}' \
  -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Airverse-Client-Address: 203.0.113.9' "$API/v1/auth/passkey/options")
[ "$forged" = 429 ] || fail "a forged visitor address was believed: $forged"

echo "== settings that cannot be read"
refuses() { # <service> <setting> <value>
  local out
  if out=$(compose run --rm -T --no-deps -e "$2=$3" "$1" 2>&1); then fail "$1 started with $2=$3"; fi
  grep -F "failed to start: $2" <<<"$out" || fail "$1 does not name $2: $out"
}
refuses api AR_TRUSTED_PROXIES everyone
refuses console AR_TRUSTED_PROXIES everyone
refuses console AR_PUBLIC_API_URL api.example.org
if out=$(AR_PUBLIC_API_URL='' compose config 2>&1); then fail "the package starts without AR_PUBLIC_API_URL"; fi
grep -F AR_PUBLIC_API_URL <<<"$out"
echo "all held"
