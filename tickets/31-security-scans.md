# Ticket 31: security scans in CI

**Status:** 31a built 2026-12-22. D-278, D-279.

SECURITY.md asks for static analysis and for dependency, secret, infrastructure and container scans on every pull request (SC-SDL-03), and for "no open Critical or High vulnerability in code, dependencies or images" at a release (§12). Until now only `npm audit` ran.

## 31a: secrets, own code, images

1. Every pull request, every push to main and once a week, CI scans every file version in the git history for secrets (gitleaks), our code and workflows (CodeQL), and both container images (Grype).
2. A finding nobody accepted fails the check. Accepted ones are in one committed list, each with its reason: `tools/gate/baselines/scan-accepted.json`. An entry names the rule, the file and a hash of the matched text, so it survives edits elsewhere in the file and a squash merge, and covers no other value.
3. Own code fails from severity 7.0 (High). Images fail on a High or Critical vulnerability that has a fix; those without one are counted and listed.
4. No scanner can write to the repository or read a secret of it. The one that sees secret values has no network. No log, summary or artifact holds a found value.
5. The release gate reads the result for the very commit it runs on (`--online`); a scan of another commit, an unfinished or an old one is not a pass.

## Not here

- The Dockerfile and the compose file are not scanned for bad settings (stated in the gate).
- Fuzzing (SC-SDL-04) and dynamic scanning.
- A scan before the commit on a developer's machine (QASUITE G0). GitHub's push protection covers known key formats at the push.
