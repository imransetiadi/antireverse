#!/usr/bin/env bash
# Slice 61: addresses on the running package (deploy/compose.yml, already up, with AR_WEBAUTHN_* set and without mail).
# Requests from the host reach the API and the Console as those of a reverse proxy on the host do. Proves that visitors
# count by their own network behind such a proxy and through the Console, that what a visitor writes into the headers
# changes nothing, that the set-up code names the API's public address, and that a setting that cannot be read stops
# the start. Run it once on a fresh start: a second run within five minutes meets the counts of the first.
set -euo pipefail
cd "$(dirname "$0")/../.."
API=http://127.0.0.1:8787
CONSOLE=http://127.0.0.1:3000
compose() { docker compose -f deploy/compose.yml --env-file deploy/.env "$@"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
public=$(sed -n 's/^AR_PUBLIC_API_URL=//p' deploy/.env)
[ -n "$public" ] || fail "deploy/.env names no AR_PUBLIC_API_URL"

echo "== whom the API trusts"
compose logs --no-log-prefix api | grep "trusted proxies: " || fail "the API does not say whom it trusts"

# The limit of the attestations comes first of all (60 a minute for one network), so a request without a body will do.
attest() { # <X-Forwarded-For>
  curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-Forwarded-For: $1" "$API/v1/attest/challenge"
}
# 61 requests whose first entry, the visitor's own invention, is another network each time.
forging() { # <what the proxy wrote>
  local last n
  for n in $(seq 1 61); do last=$(attest "10.$n.8.1, $1"); done
  echo "$last"
}
echo "== behind a reverse proxy on the host"
[ "$(forging 198.51.100.7)" = 429 ] || fail "a visitor chooses the network that they are counted by"
[ "$(attest "198.51.100.7, 192.0.2.1")" != 429 ] || fail "another visitor counts as the first"
# A proxy in a container sees some visitors as the network's gateway: they count as one, whatever they write.
gateway=$(docker network inspect airverse_default --format '{{(index .IPAM.Config 0).Gateway}}')
[ "$(forging "$gateway")" = 429 ] || fail "a visitor behind the gateway $gateway chooses their network"

echo "== the Console speaks for its visitor"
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
forged=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{}' \
  -H 'X-Forwarded-For: 198.51.100.7' -H 'X-Airverse-Client-Address: 203.0.113.9' "$API/v1/auth/passkey/options")
[ "$forged" = 429 ] || fail "a visitor speaks as the Console: $forged"

echo "== a visitor of the Console"
# A wrong code in the sign-in form of the running Console: the API logs a hash of the network it counts.
refused() { compose logs --no-log-prefix api | sed -n 's/.*sign-in refused.*kind=code client=\([0-9a-f]*\).*/\1/p'; }
through_console() { # <X-Forwarded-For>
  local before
  before=$(refused | wc -l)
  node --input-type=module - "$CONSOLE/sign-in" "$1" <<'JS'
const [page, forwarded] = process.argv.slice(2);
const headers = { "x-forwarded-for": forwarded };
const html = await (await fetch(page, { headers })).text();
const plain = (text) => text.replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&");
const form = new FormData();
for (const [input] of html.matchAll(/<input type="hidden"[^>]*>/g)) {
  form.set(plain(/name="([^"]*)"/.exec(input)[1]), plain(/value="([^"]*)"/.exec(input)?.[1] ?? ""));
}
form.set("email", "nobody@example.com");
form.set("code", "000000");
const answer = await fetch(page, { method: "POST", headers: { ...headers, origin: new URL(page).origin }, body: form });
if (answer.status !== 200) throw new Error(`the sign-in form answered ${answer.status}`);
JS
  for _ in $(seq 1 20); do
    [ "$(refused | wc -l)" -gt "$before" ] && { refused | tail -1; return; }
    sleep 0.5
  done
  fail "the API refused no sign-in"
}
one=$(through_console "9.9.9.9, 198.51.100.7")
same=$(through_console "8.8.8.8, 198.51.100.200")
other=$(through_console "9.9.9.9, 192.0.2.1")
echo "one network: $one $same; another: $other"
[ "$one" = "$same" ] || fail "one network counts as two"
[ "$one" != "$other" ] || fail "two networks count as one"

echo "== the set-up code"
# The package has no mail here, so nobody can sign in: a session is written into the database.
id() { node -p 'require("node:crypto").randomBytes(12).toString("hex")'; }
token="ars_$(node -p 'require("node:crypto").randomBytes(32).toString("base64url")')"
hash=$(printf %s "$token" | sha256sum | cut -d' ' -f1)
user="usr_$(id)"
compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -U airverse -d airverse <<SQL
INSERT INTO users (id, email, created_at) VALUES ('$user', '$user@example.com', now());
INSERT INTO sessions (id, user_id, token_hash, created_at, last_used_at, expires_at)
  VALUES ('ses_$(id)', '$user', '$hash', now(), now(), now() + interval '1 hour');
SQL
organization=$(curl -fsS -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"name":"Addresses"}' \
  "$API/v1/me/organizations" | grep -o 'org_[0-9a-f]\{24\}' | head -1)
page=$(curl -fsS -H "cookie: ar_session=$token; ar_org=$organization" "$CONSOLE/apps/new")
grep -qF "$public" <<<"$page" || fail "the page that makes an App does not name $public"
if grep -qF "api:8787" <<<"$page"; then fail "the page that makes an App names the Console's own way to the API"; fi

echo "== settings that cannot be read"
refuses() { # <service> <setting> <value>
  local out
  if out=$(timeout 60 docker compose -f deploy/compose.yml --env-file deploy/.env run --rm -T --no-deps \
    -e "$2=$3" "$1" 2>&1); then fail "$1 started with $2=$3"; fi
  grep -F "failed to start: $2" <<<"$out" || fail "$1 does not name $2, or it started: $out"
}
refuses api AR_TRUSTED_PROXIES everyone
refuses console AR_TRUSTED_PROXIES everyone
refuses console AR_PUBLIC_API_URL api.example.org
refuses console AR_PUBLIC_API_URL http://api:8787
if out=$(AR_PUBLIC_API_URL='' compose config 2>&1); then fail "the package starts without AR_PUBLIC_API_URL"; fi
grep -F AR_PUBLIC_API_URL <<<"$out"
echo "all held"
