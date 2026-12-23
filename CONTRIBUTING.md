# Contributing to Airverse

Thank you for helping. This page says how to propose a change and what a change needs before it is merged.

## Before you start

- **Open an issue first** for a bug or a change, so that the design can be agreed before code is written. A change that was not discussed may be declined.
- **Vulnerabilities are not issues.** Report them privately, as [.github/SECURITY.md](.github/SECURITY.md) describes.
- **Authorised use only.** Do not point any part of this repository at a system you do not own. Test against a copy you run yourself (`npm run dev`, see the [README](README.md#quickstart)).
- By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), like the rest of the repository.
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Set up

```bash
npm ci
npm run verify   # lint and format check, type-check, unit and integration tests, the HTTP journey
npm run e2e      # the browser journey (see Commands in the README for the one-time Playwright set-up)
```

Node 22.12 or newer. Run the tests without `AR_ACTOR_KEY` set in the shell.

## What a change needs

These are the rules of the project ([CLAUDE.md](CLAUDE.md) and [OPERATION.md](OPERATION.md) §4 have the full text):

1. **Design before code.** A design is agreed first; then a ticket in `tickets/` and a plan in `plans/`.
2. **Test first.** Write a test, see it fail for the right reason, then write the code. A pull request that adds behaviour without a test will be asked for one. Never skip or disable a test to make a build pass.
3. **Evidence before claims.** Run the command and read its output before you say that something passes; say in the pull request what you ran.
4. **Independent review.** A slice is reviewed by someone who did not write it, and the review has to reproduce what it reports.
5. **English** for code, documents and interface text.

Also:

- Format and lint with `npx biome check --write .`; type-check with `npm run typecheck`.
- A test whose bound is a clock (a p99, a race with a few milliseconds of slack) belongs in `vitest.timing.ts`, so that it runs alone.
- A new database change is a new numbered file in `apps/api/migrations/`; never edit one that has been merged.
- What a user of Shield, Guard or Harden can notice gets a line in [CHANGELOG.md](CHANGELOG.md), under the version of the packages. A test says when that version has to be raised.
- Keep a pull request to one slice. Describe what changed, why, and how you checked it.
- Do not put keys, tokens, passwords or customer data in a commit, an issue or a pull request.

## Continuous integration

A pull request is merged only when every check is green: **Tests (Linux)**, **Lint and type-check**, **Browser journeys (Playwright)**, **Tests (PostgreSQL server)**, **SDK equivalence**, **Detection replay**, **Deployment images**, **Secret scan**, **Static analysis** and **Image scan**. When a scan fails, [OPERATION.md](OPERATION.md) §5.1 says what to do; a made-up key in a test needs an entry in the accepted list. When the detection replay fails, a rule finds fewer attacks or flags more ordinary visitors than before, or more attacks: `npm run detection-replay` shows which, and a change that is meant is recorded with `npm run detection-replay -- --write-baseline D-<number>` in the same pull request, where the number is its entry in the decision log.
