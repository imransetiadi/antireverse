#!/usr/bin/env bash
# Slice 65: imports OSV's real npm archive into the empty database of AR_DATABASE_URL, twice, with the command that an
# installation runs. Fails when records are missing, when more than a handful are refused, or when it takes far more time
# or memory than it does (2026-12-24: 234,844 of 234,846 records, 25 s, 420 MB). Bounds, not exact numbers: the archive
# changes every day.
set -euo pipefail
cd "$(dirname "$0")/../.."
log=$(mktemp)
trap 'rm -f "$log"' EXIT
fail() { echo "::error::$*"; exit 1; }
count() { sed -n "s/.* $1=\([0-9]*\).*/\1/p" "$log" | tail -1; }
import() {
  node --import tsx apps/api/src/vulns/cli.ts 2>&1 | tee "$log"
  grep -q "vulns:sync advisories" "$log" || fail "the import failed"
}

import
[ "$(count received)" -ge 200000 ] || fail "only $(count received) advisories"
[ "$(count inserted)" = "$(count received)" ] || fail "not all of them were stored"
[ "$(count invalid)" -le 200 ] || fail "$(count invalid) records are not advisories to us"
[ "$(count too_large)" -le 20 ] || fail "$(count too_large) records are too large for us"
[ "$(count seconds)" -le 300 ] || fail "it took $(count seconds) s"
[ "$(count peak_memory_mb)" -le 1000 ] || fail "it took $(count peak_memory_mb) MB of memory"

import
# The archive of the second download may be a newer one.
[ "$(count unchanged)" -ge 200000 ] || fail "the second import stores what is there already"

node --import tsx --input-type=module - <<'JS'
import { openDb } from "./apps/api/src/db/db.ts";
const db = await openDb({ databaseUrl: process.env.AR_DATABASE_URL });
const { rows } = await db.owner((q) =>
  q.query(`SELECT a.severity, count(*)::int AS n FROM advisories a WHERE a.withdrawn IS NULL GROUP BY 1 ORDER BY 1`),
);
const known = await db.owner((q) =>
  q.query(`SELECT a.id, a.severity FROM advisories a JOIN advisory_packages p ON p.advisory_id = a.id
    WHERE (p.package, a.id) IN (('lodash', 'GHSA-jf85-cpcp-j695'), ('chalk', 'MAL-2025-46969')) ORDER BY 1`),
);
await db.close();
console.log(rows, known.rows);
const by = Object.fromEntries(rows.map((row) => [row.severity, row.n]));
if (known.rows.map((row) => row.severity).join() !== "critical,critical") throw new Error("two known advisories");
if (!(by.high > 2_000 && by.medium > 2_000 && (by.unknown ?? 0) < 200)) throw new Error("severities");
JS
echo "The real archive is imported."
