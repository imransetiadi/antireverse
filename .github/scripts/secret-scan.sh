#!/usr/bin/env bash
# Scans every file version in the git history of HEAD for secrets (slice 31a).
#   secret-scan.sh <repository> <report.json>
# GITLEAKS_IMAGE names the scanner's container image (by digest); GITLEAKS_BIN a local binary instead.
# The report holds the values it found: keep it on the machine and never print it (scan-cli.ts judges it).
# secret-scan-self-test.sh proves, before every scan, that a key cannot hide from it in the ways named below.
set -euo pipefail
repository=$(cd "$1" && pwd)
report=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ "$(git -C "$repository" rev-parse --is-shallow-repository)" != false ]; then
  echo "The checkout holds only a part of the history (fetch-depth: 0 is needed)." >&2
  exit 1
fi
# A copy without a work tree: an ignore list or a config committed to the repository is not there to be followed (the
# scanner also reads them from the folder it is started in, hence the cd and -w below). Git checks every object on the
# way (--no-local), so a history with a hole in it stops here.
git -c advice.detachedHead=false clone --quiet --bare --no-local "$repository" "$work/history.git"
if [ "$(git -C "$work/history.git" rev-parse HEAD)" != "$(git -C "$repository" rev-parse HEAD)" ]; then
  echo "The copy's HEAD is not the checkout's." >&2
  exit 1
fi

# --text: a file marked as binary (by its bytes or by .gitattributes) is read too.
# --diff-merges=first-parent: what a merge commit itself brings in, such as a conflict's resolution, is read too.
options=(git --log-opts='--text --diff-merges=first-parent HEAD' --ignore-gitleaks-allow --no-banner --no-color
  --exit-code 0 --report-format json)
export GITLEAKS_CONFIG_TOML=$'[extend]\nuseDefault = true'
if [ -n "${GITLEAKS_BIN:-}" ]; then
  (cd "$work" && "$GITLEAKS_BIN" "${options[@]}" --report-path "$work/report.json" "$work/history.git") 2> "$work/log" || failed=$?
else
  docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work:/scan" -w /scan -e GITLEAKS_CONFIG_TOML \
    "$GITLEAKS_IMAGE" "${options[@]}" --report-path /scan/report.json /scan/history.git 2> "$work/log" || failed=$?
fi
cat "$work/log" >&2
# gitleaks ends with success when git broke off half-way, and says so only in its log.
if [ -n "${failed:-}" ] || grep -qE '\b(ERR|FTL)\b' "$work/log"; then
  echo "The scan did not finish." >&2
  exit 1
fi
mv "$work/report.json" "$report"
