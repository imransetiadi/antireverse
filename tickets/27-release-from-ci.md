# 27 — Release the SDK packages from CI

**Status:** built and run 2026-12-20: 0.2.0 of Shield, Guard and Harden published from CI with npm provenance (run 50591144813), recorded in `releases/0.2.0` (record-check --online: the registry holds the same bytes). Decision: Jev `a_dispatch`, confidence 0.94 (a manual workflow, not a tag; a reviewed environment, not an open job).

**Why:** MEMORY.md §11 (slice 23): "no protected pipeline in CI builds a release, nothing attests provenance and no two people approve one". Guard and Shield 0.2.0 are built and unpublished; a full release needs them on npm with provenance.

**What:** `.github/workflows/release.yml` (Release SDK). Build job: main only, `sdk:release`, `sdk:release-check`. Publish job: environment `npm-release` (reviewers), `npm publish --provenance` of the built tarballs, `sdk:published-check`.

**Owner steps before the first run:** create the environment `npm-release` with required reviewers; add its secret `NPM_TOKEN`; on npmjs.com allow the workflow as trusted publisher if wanted. After publishing: record `releases/0.2.0/`, bump `apps/console/src/lib/released-version.ts`, update the README install lines.

**Not done:** the run itself (needs the owner's secret); the README/docs lines that name 0.1.0.

**0.3.0, 2026-12-23:** run 51307613313 published the three packages from `e0017e4` with provenance; `releases/0.3.0` is its record. The run is red in its last step only: `sdk:published-check` asked two seconds after `npm publish` and the registry did not list the versions yet. By hand, fifty minutes later, the same command on the run's artifact passed. From this change on the step is `sdk:published-check … --wait 600` (D-314): it asks again every 15 seconds while a version is not listed or the registry does not answer, and still fails at once on other bytes. Tests: `tools/sdk/test/release.test.ts`, "published-check with a wait" (a loopback registry that lists a version during the wait; other bytes; time over; no answer; a refused folder) and the two command tests beside it.
