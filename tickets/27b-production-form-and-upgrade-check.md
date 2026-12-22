# Ticket 27b: what the review of slices 27 and 28f found

**Status:** built 2026-12-22. Source: the catch-up independent review (MEMORY.md §12, 2026-12-22). D-274.

1. The production phrase of the Campaign form is in the page at all times. A style rule shows it when "A production system" is chosen, so it works without client-side script; after a refusal that names it, it stays in sight, and the error summary's link leads to it. Before, the field was gone after a refusal, and without script a production Campaign could not be launched.
2. The report, and the Console, no longer say that an admin key acted where a person may have: the declaration is "by the creator of the Campaign", a stop is "by this Organization", an empty audit log speaks of a person or an admin key.
3. The gate check `sdk-upgrade` fails when a released SDK version did not run. The gate reads `releases/` itself and asks for every version's group by name; the test file's own list refuses a release folder without its manifest. Before, the results of one version satisfied the check for all.

Not here: whether a production Campaign needs more than the phrase (D-264 stands).
