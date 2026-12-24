# Slice 51: the Campaign engine runs in the packaged deployment

Ticket: `tickets/51-campaign-engine-in-the-package.md`. Decisions D-378 and D-379.

## Steps

1. **The check first.** `.github/scripts/campaign-engine.mjs`, read from standard input by `node` in the API container. It uses the API's own wrapper, self-test and `runCampaignEngine`, and answers every probe itself. It fails when the image has no wrapper, when the self-test says `no_answer`, `control_failed`, `connected` or `udp_sent`, when the engine itself shares the API's network or process namespace, or when a check of its catalog did not run. Seen failing in the API image with Docker's default filter.
2. **The filter.** `deploy/seccomp-api.json` from the default profile of Docker 29.1.3 (`vendor/github.com/moby/profiles/seccomp/default.json` in moby/moby) and one entry for `unshare`; `security_opt` for the service `api`. The same check passes.
3. **The switch.** `AR_PROVE_CAMPAIGNS` in `deploy/compose.yml` and `deploy/env.example`.
4. **CI.** The check as a step of "Deployment images", on the running container, before the backup step replaces it.
5. **Documents.** README (operator notes), OPERATION.md §3.1 and §14, NOTICE (where the profile comes from), MEMORY.md.
6. Independent review; Jev on the diff and on the completion claims; pull request.

## What was tried and not taken

| In a container of the API image | `unshare` | `bwrap` |
|---|---|---|
| Docker's defaults | does not start | does not start |
| No filter of system calls, AppArmor kept | runs without network | does not start |
| No filter and no AppArmor | does not start (the host was Ubuntu 24.04, which by default keeps user namespaces from unconfined processes; the likely reason, not proven) | does not start |

So AppArmor has to stay, and `unshare` is the one call the default filter lacks.
