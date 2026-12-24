# 51. The Campaign engine runs in the packaged deployment

**Status:** built and reviewed, 2026-12-24; done when its pull request is merged. Plan: [plans/2026-12-24-slice-51-campaign-engine-in-the-package.md](../plans/2026-12-24-slice-51-campaign-engine-in-the-package.md). Decisions D-378 and D-379.

## What was wrong

A Campaign started in the packaged deployment (`deploy/`) ended as `failed`, `engine_error`, with no request sent. Every one did.

The engine's child process runs in an operating-system sandbox. In the package's image that is `unshare --net --pid …`: a network and process namespace of its own. Docker's default filter of system calls refuses `unshare` to a container without `CAP_SYS_ADMIN`, so the wrapper ended before the engine began. The API reported `wrapper_unproven` with the reason `no_answer`, which the documents describe as "the stand-in still runs inside it". It did not run at all.

CI builds and starts the package and never asked whether the engine runs in it.

Also: `deploy/compose.yml` did not pass `AR_PROVE_CAMPAIGNS`, so an operator could not switch Campaigns on from `deploy/.env`.

## What to build

1. **A filter for the API container** (D-378): `deploy/seccomp-api.json` is Docker's default profile with one entry added, which allows `unshare`. `deploy/compose.yml` names it for the service `api` and for no other. No capability is added, the container is not privileged, and AppArmor stays as Docker sets it.
2. **The switch** (D-379): `AR_PROVE_CAMPAIGNS` goes from `deploy/.env` to the API, empty by default. Campaigns stay off until the operator switches them on.
3. **A check in CI**, in the job "Deployment images": in the running API container, the sandbox starts, the engine itself runs in a network and a process namespace of its own, and it runs every check of its catalog. The check answers the engine's probes itself and sends nothing to any host.
4. **The documents** say what an operator of another container host has to allow, and what `wrapper_unproven` with `no_answer` means.

## What does not change

The API, the engine, its wrapper and the rule of D-175 and its review: a host that has a sandbox never runs the stand-in without it, also when the sandbox does not start. Removing `unshare` from the image would have made Campaigns run, unsandboxed; that is what the review of slice 15b ruled out.

## Honest limits

- **The filter is a little wider.** A process in the API container may now make namespaces of its own, a user namespace included. That gives it no right outside the container, but it opens kernel code that Docker's default keeps shut. An operator who does not use Campaigns can take the two lines `security_opt` out of `deploy/compose.yml`.
- **The state stays `wrapper_unproven`** (`unix_connected`): `unshare` cuts the network and signals to other processes. It does not cut unix sockets or files, and the child can still read the names and command lines of the container's other processes in `/proc`. Node's permission model bounds the files. Nothing but the engine's own code bounds the unix sockets. The model engine asks for a proven sandbox and stays off.
- **The memory limit does not hold inside `unshare`.** The API kills an engine child that holds more than 384 MB; it reads the size of the process it started, which is the wrapper. The heap limit of 128 MB does hold. Older than this slice, which is what brings it into the package.
- **The profile is a copy**, of Docker 29.1.3. What a later Docker adds to its default does not arrive by itself. To renew it: take the new default, add the one entry again, and let CI run.
- A host whose kernel forbids user namespaces to unprivileged processes still cannot run the wrapper. `GET /v1/ops/prove` then says `no_answer`.

## Acceptance criteria

- [x] With Docker's default filter the new check fails, in the API image: `no_answer`, 0 of 6 checks.
- [x] With the package's filter it passes: the sandbox starts without network, 6 of 6 checks.
- [x] The profile is Docker's default and one entry, nothing else.
- [x] A whole Campaign in the package's image, against a reference target of our own, ends `completed` with every check run; with the default filter the same Campaign ends `failed`, `engine_error`.
- [x] The check passes in CI on the package as it is built there.
- [x] The check fails when the engine runs outside the sandbox, when either namespace is missing, when the wrapper does not start and when the engine asks for nothing.
- [x] README and OPERATION.md say it.

## Decisions taken with Jev

| | Decision | Jev |
|---|---|---|
| D-378 | Docker's default profile plus `unshare`, for the API container only | `default_plus_unshare` 0.95, no requirement contradicted |
| D-379 | `AR_PROVE_CAMPAIGNS` passed through, empty by default | `pass-through-empty-default` 1.00. Leaving it to an override file contradicts "reachable from `deploy/.env`"; on by default contradicts "off unless switched on" |

## The independent review, and what was done

No defect in the filter, the compose file or the CI step. Seven findings, each reproduced by the reviewer:

| | Finding | Correction |
|---|---|---|
| 1, medium | The memory limit watches the wrapper: a child of 700 MB lived on | Written down here and in the operator documents; corrected in the next slice |
| 2, medium | The check passed with the engine started outside the sandbox | The check reads the engine's own namespaces |
| 3, low to medium | "6 of 6" counted skipped checks, and the answers were not of the protocol's shape | It answers as the gate does, and a skipped check does not count |
| 4, low | "Sees no process but its own" was wrong | "Cannot signal a process outside its own namespace", which the check now holds |
| 5, low | Node's permission model does not bound unix sockets | Corrected above |
| 6, low | The operator documents named only Docker's filter as the cause of `no_answer` | The host's kernel and AppArmor are named too |
| 7, low | The API's log and the Console still say for `no_answer` that the engine runs inside the sandbox | Written down in the README; corrected in the next slice. The comments of `netdeny.ts` are corrected |

Jev: the two older defects (1 and 7, with the first point below) go to the next slice and not into this one, `follow-up-slice` 0.98.

## Next slice

- A Campaign is refused at creation, with the reason, when the sandbox does not start. Today it is accepted, fails, and counts toward the day's limit. The API's log and the Console say what is true.
- The memory limit reads the size of the engine and not of its wrapper.

## Out of scope

A `bwrap` in the image, which Docker's AppArmor profile refuses as well · a sandbox that is proven on Linux.
