# 31c. Static analysis: green on main, and the same on a pull request

**Status:** built and reviewed 2026-12-22, D-286.

**What was wrong.** "Static analysis" has been red on main since slice 31a added it: 17 High findings, none accepted. Every pull request was green. On a pull request the CodeQL action computes the changed lines and reports only what lies in them; on a push to main it reports all. We merge when a pull request is green, so nobody was told, and the release gate, which reads the scan of the commit on main, could not have passed.

**What to build**

1. A pull request reads all code, like main. The job sets `CODEQL_ACTION_DIFF_INFORMED_QUERIES` to `false`.
2. It cannot fall back in silence. The variable is the action's own and in no manual, so a later version may drop it. The accepted findings are the proof: a report of the changed lines only lacks them, and an entry of the `code` list that matches nothing fails the check. A test holds that the variable is set and that the entry of the practice range is in the list.
3. The 15 findings in code that customers or we run are corrected, not accepted. The two that are there on purpose are accepted with a reason.

**The 15 findings** are regular expressions that start again at every character (`js/polynomial-redos`): `/\/+$/` drops the slashes at the end of a service address, `/[?#].*$/` the query of a path, `/[. ]+$/` the dots and spaces at the end of a path segment. A text of 16,000 such characters takes 0.2 to 0.6 s, one of 64,000 takes 3 to 10 s, and the process does nothing else meanwhile.

**Who could use one of them.** Nobody without an account. The addresses come from the customer's or our own configuration; the paths of a tested page are cut to 300 characters before; the address with a dotted tail was already accepted as an IPv6 address. An administrator of a customer could: `POST /v1/prove/authorize` takes a path of 2,048 characters, "…" counts as three dots there, and the check of such a path took 60 to 95 ms (0.1 ms now). A submission of the map objective (W1) may hold 2,000 endpoints of 2 KB, 6.4 s with the old expression (0.08 s now); our own test agent sends none like that.

**Now** each cuts from the end, or at the first match, in one pass: `withoutTrailingSlashes` and `withoutQuery` in the protocol package (used by the API, the Console, Harden and Prove), `serviceUrl` in Shield, which has no dependency, and the same few lines in Guard. The eight further places with the slash pattern that CodeQL did not report use them too.

**Decisions (Jev)**

- The findings: `fix_product_accept_deliberate` 0.97 (confidence 0.96), over accepting all 17, correcting only the reported lines, and turning the query off.
- The pull request: `variable_and_canary` 0.94 (0.93), over the variable alone, our own copy of the command line tool, a scan per push, and watching main.

**Acceptance**

- [x] The pull request that only sets the variable is red with the 15 findings and knows the two accepted ones (run of the first commit of PR 80).
- [x] The same pull request with the corrections is green, and so is main after the merge (PR 80, run 51137715506 on 101b7ad).
- [x] The rewritten functions give the same result as before: for every text of up to five characters over the characters that matter (the two helpers and the path segment), 211,704 random IPv6 addresses, and 300,000 random submitted endpoints. Two differences, both where a line break follows the cut: a query is dropped then too, and so is what follows a directive of the practice range.
- [x] A long text is read once: each test takes most of a minute with the old expression and fails.

**Review.** An independent review found no defect in the code. It compared old and new over 400,000 paths, 300,000 endpoints, 759,764 IPv6 addresses and 528 replays. What it did find:

| Finding | Now |
|---|---|
| Medium: no test held that a segment that is only a suffix (`/admin/;x/../users`) keeps its place. Without that the path would no longer count as excluded | Tested, and seen to fail without the condition |
| Low: "nobody from outside could use one of them" was not true | Corrected above |
| Low: the log says "delete it" of an entry that must stay | The reason, which the log prints beside it, says what to read first |
| Low: main can still turn red after a green pull request: nothing stops the merge of a red one, and two green ones can be red together | The owner's: branch protection with the ten checks, and "up to date before merging" |
| Low: a second difference in behaviour | Written down above |
| Low: at six callers no test notices when the slashes are no longer trimmed | Left: older than this slice, and the function itself is tested |

**Not here:** the two findings below High (`js/bad-code-sanitization`, `js/server-side-unvalidated-url-redirection`), which the check lists and does not fail.
