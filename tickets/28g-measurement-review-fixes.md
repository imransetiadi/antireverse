# Ticket 28g: what the review of 28d and 28e found

**Status:** built 2026-12-22. Source: the catch-up independent review (MEMORY.md §12, 2026-12-22). D-272.

1. The Console's page-load script reports what PB-19 means: a page opened in a background tab reports no paint time and no layout shift score (the library starts that with a first paint it accepts); layout shift is the largest window of shifts (gap under 1 s, at most 5 s), not their sum; interaction is INP. One report per page load, kept until there is something to report; a later in-page navigation is not a page load. Known limit: an interaction followed by uninterrupted work until the page is left is missing (the library takes interactions in when the browser is idle).
2. `POST /api/vitals` on the Console reads at most 256 bytes and nothing at all without `AR_VITALS_TOKEN`; a cut-off upload answers 400.
3. `POST /v1/ops/vitals` reads its body with the common reader, behind the token: 413 past 256 bytes without buffering more, 400 for a cut-off upload (it was a 500).
4. An SLO-08 alert that was firing when the API was restarted without `AR_VITALS_TOKEN` is resolved: stored, logged, sent.
5. The trim of the probe Organization refuses any Organization and App that the registry does not name, and keeps the newest Policy versions of each Environment.

Not here: the three findings about slices 27 and 28f (27b).
