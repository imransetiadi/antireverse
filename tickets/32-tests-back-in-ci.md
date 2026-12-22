# 32. Tests that no CI job ran, back in CI

**Status:** 32a built 2026-12-22. D-280.

**Goal:** since the owner dropped the macOS job (2026-12-19), the files listed in `vitest.macos.ts` are run by no CI job. Two of them do not need a Mac. They run in CI again.

**What to build**

1. `tools/gate/test/review.test.ts` (the gate's own review findings). 26 of its 27 tests pass on Linux as they are. The other one, "refuses the repository reached through a differently cased path", named a path of the author's Mac. The rule it checks is that a private key is never written inside the repository, whatever the path looks like.
2. `tools/sdk/test/equivalence.test.ts`: the whole suites of protocol, shield-node and harden on the source and on the compiled output, compared test by test. It is the proof that the published SDK behaves like its source.

**Decisions (Jev)**

- The key test runs on every system: `identity_test_everywhere` 0.90, confidence 0.88, over moving the one case to a file nobody runs, and over mounting a case-insensitive disk in CI.
- The equivalence test gets a CI job of its own, "SDK equivalence": `own_job` 0.33, confidence **0.22**, against `end_of_linux_job` 0.28 and `only_when_sdk_changes` 0.28. A weak answer, taken because its suites hold wall-clock budgets that fail on a busy machine, it adds no waiting time (about 4 minutes beside a job of 12), and it is undone by moving a few lines.

**Acceptance**

- [x] The case test finds, on any disk, a differently cased path that reaches the repository, and expects a refusal. A second test does the same with a link to a folder inside the repository. Both fail when the check compares text instead of the directory itself.
- [x] `VITEST_HOST=alone` runs the files of `ALONE_FILES` and nothing else. `host-split.test.ts` asks Vitest for the three parts and finds every file in exactly one, and reads in `ci.yml` that the Linux part and the alone part each have a job with a whole run.
- [x] QASUITE.md "Tests that no CI job runs" names only what is left: the Prove core, the Campaign engine's sandbox and the e2e files that start an engine.

**Independent review:** no high or medium finding, four low, all fixed: CONTRIBUTING.md did not name the ninth check (a test now compares it with the workflows); the workflow test passed with the job commented out; the key tests would have left private keys in the repository if the rule ever broke; two comments spoke of halves. The time limit around the equivalence runs is 15 minutes instead of 5: they took 210 s on 4 cores.

**Known:** the equivalence test asks that no test is skipped. On a machine without IPv6 one Express test of Shield is skipped, so the check fails there and says so. GitHub's runners have IPv6.

**Left, on purpose:** the files that start an engine child. They wait for the review of the sandbox on Linux, which is the owner's decision.
