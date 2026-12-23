# 27 — Release the SDK packages from CI

**Status:** built and run 2026-12-20: 0.2.0 of Shield, Guard and Harden published from CI with npm provenance (run 50591144813), recorded in `releases/0.2.0` (record-check --online: the registry holds the same bytes). Decision: Jev `a_dispatch`, confidence 0.94 (a manual workflow, not a tag; a reviewed environment, not an open job).

**Why:** MEMORY.md §11 (slice 23): "no protected pipeline in CI builds a release, nothing attests provenance and no two people approve one". Guard and Shield 0.2.0 are built and unpublished; a full release needs them on npm with provenance.

**What:** `.github/workflows/release.yml` (Release SDK). Build job: main only, `sdk:release`, `sdk:release-check`. Publish job: environment `npm-release` (reviewers), `npm publish --provenance` of the built tarballs, `sdk:published-check`.

**Owner steps before the first run:** create the environment `npm-release` with required reviewers; add its secret `NPM_TOKEN`; on npmjs.com allow the workflow as trusted publisher if wanted. After publishing: record `releases/0.2.0/`, bump `apps/console/src/lib/released-version.ts`, update the README install lines.

**Not done:** the run itself (needs the owner's secret); the README/docs lines that name 0.1.0.

**0.3.0, 2026-12-23:** run 51307613313 published the three packages from `e0017e4` with provenance; `releases/0.3.0` is its record. The run is red in its last step only: `sdk:published-check` asked two seconds after `npm publish` and the registry did not list the versions yet. By hand, fifty minutes later, the same command on the run's artifact passed. From this change on the step is `sdk:published-check … --wait 600` (D-314): it asks again every 15 seconds while a version is not listed or the registry does not answer, a last time when the seconds are over, and still fails at once on other bytes. Each later question has an npm cache of its own, so a registry that goes away is reported as that. Tests: `tools/sdk/test/release.test.ts`, "published-check with a wait": with an injected clock (a loopback registry that lists a version during the wait; other bytes at once and during the wait; the end of the time for 40, 30, 29, 14 and 1 seconds; the last answer is the one reported; no answer; a registry that goes away; a time that is no number; a refused folder), and "as a command" with the real clock (found during the wait; gives up; no answer; a child process stopped during the wait leaves no folder). The command is `tools/sdk/src/check-command.ts`.

**Independent review of the first `--wait`, 2026-12-23** (each reproduced by the reviewer, each corrected test first):

| Finding | Now |
|---|---|
| Medium: no test noticed a command that ignored `--wait`, multiplied the seconds, or paused for no time | The "as a command" tests; each of those changes was made again by hand and seen to fail a test |
| Medium: after the first question npm's cache hid a registry that had stopped answering | A folder of its own for each later question |
| Low: the waiting line said "not listed yet" when the registry had not answered | It says that the registry did not answer |
| Low: `--wait` of 1 to 15 never asked again, and the check gave up as much as 15 seconds early | The last question is asked when the seconds are over (Jev `last_question_at_end` 0.98) |
| Low, older: a stopped command left `airverse-sdk-check-*` in the temporary directory | Removed on Ctrl-C and SIGTERM (Jev `fix_now` 0.57, confidence 0.48) |
| Low: the report of the first question, `" 5"`, `03`, `5s`, and a wait of `NaN` seconds went unnoticed by the tests | Tests for each; a wait that is no positive number of seconds is no wait |

**Limits:** the wait has never met npm itself; the next release is its first real use. A process killed outright (SIGKILL) still leaves its folder: public metadata of three packages, no secret.
