#!/usr/bin/env bash
# Plants made-up keys in a throwaway repository, each in a place where a scan has missed one (independent review of
# slice 31a), and fails unless secret-scan.sh finds them all and refuses a history that is not whole.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
repo="$work/repo"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.test GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.test
git init --quiet --initial-branch=main "$repo"
cd "$repo"

planted=()
# A key of a known format, made up now: written here, it would be a finding in this repository.
plant() { # <file> [text after it]
  local key
  key="sk_live_$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
  planted+=("$key")
  printf 'const key = "%s";%s\n' "$key" "${2:-}" > "$1"
}
commit() { git add -A && git commit --quiet -m "$1"; }

plant deleted.ts
commit "a key"
broken=$(git rev-parse HEAD:deleted.ts)
rm deleted.ts
commit "the key is gone from the files, not from the history"

plant allowed.ts " // gitleaks:allow"
commit "a comment that asks to look away"

plant ignored.ts
commit "an ignored key"
echo "$(git rev-parse HEAD):ignored.ts:stripe-access-token:1" > .gitleaksignore
printf '[allowlist]\npaths = [".*"]\n' > .gitleaks.toml
commit "an ignore list and a config that allow it"

echo '*.env -diff' > .gitattributes
commit "attributes"
plant prod.env
commit "a file git calls binary"

echo base > conflict.ts
commit "base"
git checkout --quiet -b side
echo side > conflict.ts
commit "side"
git checkout --quiet main
echo main > conflict.ts
commit "main"
git merge --quiet side > /dev/null 2>&1 || true
plant conflict.ts
commit "a merge whose resolution holds a key"

# As in CI, HEAD is a commit and not a branch.
git checkout --quiet --detach
"$here/secret-scan.sh" "$repo" "$work/report.json"
for i in "${!planted[@]}"; do
  if ! grep -qF "${planted[$i]}" "$work/report.json"; then
    echo "The scan missed planted key $((i + 1)) of ${#planted[@]}." >&2
    exit 1
  fi
done

rm -f ".git/objects/${broken:0:2}/${broken:2}"
if "$here/secret-scan.sh" "$repo" "$work/broken.json" > /dev/null 2>&1; then
  echo "The scan accepted a history with a hole in it." >&2
  exit 1
fi
echo "All ${#planted[@]} planted keys were found, and a broken history was refused."
