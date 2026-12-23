# 42. Every page of the Console is checked for accessibility

**Status:** built 2026-12-23, D-296.

**Goal:** a person who uses a screen reader, a keyboard or large text can use the Console, and a pull request that takes that away fails. UIUX.md §12 and goal G7 promise WCAG 2.2 AA, and gate G2 of QASUITE.md asks for automated checks on every route. There were none: only the contrast of the colour tokens was computed. Nobody had measured the pages.

**Measured first (2026-12-23).** All browser journeys ran with axe-core 4.14.1 reading the page just before each action: 543 states of 35 pages. Then again at 320 px, with text at 200 %, and with the focus on each control. Once, axe also read 698 states that the component tests render (all but contrast, sizes and page structure). Found:

| Defect | Where | WCAG |
|---|---|---|
| Every page had the title "Airverse Console": a screen reader says the same words at each navigation, and six tabs look alike | 34 of 36 pages | 2.4.2 |
| The name of a button leaves out the words it shows ("End session" was named "End the session started …"): who says the words to a voice control gets no answer | Apps, Members, Security | 2.5.3 |
| Terms outside their list | Campaign | 1.3.1 |
| The page scrolls sideways on a phone, one of them also with large text: text for screen readers only stood beside the table that scrolls, or the name of an Organization did not fit its button | Audit log, Data controls, Choose an organization | 1.4.10, 1.4.4 |
| Two regions with one name | Audit log, Security, Service levels | none, best practice |
| Four error messages had the class `text-danger`, a colour that does not exist, and looked like any other text | Sign in with a passkey, step-up, passkeys, admin keys | none; seen while at it |

The component tests, the focus rings and the order of the Tab key showed nothing more.

**What to build**

1. `test` of `tests/e2e/support/test.ts` in place of Playwright's in all journeys. It looks at every distinct state of a Console page that a journey reaches: just before each action, which is what the person saw when they acted, and at the end. A defect fails that journey after its own steps, with the page, the rule and the element.
2. What is looked at (`support/accessibility.ts`): axe-core with the rules for WCAG 2.0 to 2.2, A and AA, and its best practices, where "cannot be decided" counts as a defect; a title of the page's own; a focus ring on every control; no sideways scroll at 320 px and with text at 200 %. Once for each route and each set of controls on it, a walk with the Tab key, wide and at 320 px: every control gets the focus, in the order of the page, nothing holds it, and it can be seen.
3. A run of all journeys fails when a route of the Console was in none of them (`support/scanned-routes.ts`). The routes are read from the source, so a new page cannot escape.
4. A journey for the pages that none opened: admin keys, billing, and "not found". Its Organization has the longest name there can be, in one word.
5. A journey through 22 pages with the longest names that the API takes: App, host, Rule, alert channel, e-mail address, note, route of an Incident.
6. The defects above and those of the review below, corrected. `apps/console/test/titles.test.ts` keeps every page to a title that no other page has.

**Decisions (Jev)**

- The slice: `accessibility` 0.82 (confidence 0.79), over a rule for probing (0.06) and a scan of the Dockerfile and the workflows (0.05).
- How: `journeys_and_coverage` 0.87 (0.85), over a journey of its own (0.03).
- The titles: `metadata_per_page` 0.76 (0.71), over a title element in the shared header (0.12) and titles with the name of the thing, which need a second read (0.05).

- After the review, the focus in a table that scrolls: `listener` 0.88 (0.86), over `scroll-margin`, which changed nothing in Chromium.
- Long names: `base_rule` 0.97 (0.96), one rule in `globals.css` in place of 52 classes.
- The title of "Page not found" on an address of a real page: `generate_metadata` 0.30 (**0.16**, one requirement contradicted), `client_title` 0.26. Built is `client_title`, against Jev's weak pick: it also corrects the page "This page could not be loaded", and the pick does not.

**The independent review (2026-12-23)** reproduced these in the first version. All are corrected, each with a test.

| Finding | Correction |
|---|---|
| High: three journeys failed, and which ones depended on their order, because a route was walked once whatever it showed | A walk for each set of controls |
| High: at 320 px the focus went under the first column of a table that stays in place, or outside the region (alert channels, Members, Apps) | `FocusInView` scrolls the region until the control can be seen, for the keyboard only |
| High: Data controls was wider than 320 px while a deletion was pending | Buttons with long texts wrap |
| Medium: "Page not found" had the title of the page asked for | `TabTitle` |
| Medium: the walk named defects that were none (date fields, radio groups, development tools) | The walk knows them |
| Medium: long names made Set up, Target, Rules of Engagement, New Campaign, Containment and Members scroll sideways | Text breaks anywhere, in tables only where a word does not fit |
| Medium: a page that loaded itself again during the scan was skipped, or stayed 320 px wide | The scan starts again, and the width comes back |
| Low: other windows of a journey not scanned at its end, a transparent focus ring counted as one, states that differ only in a number scanned again, the error page without title and landmark | Corrected |

The corrected scan then found two more. The confirmation that a table opens below a row was as wide as the table, so at 320 px its question and buttons stood outside the view: it is now as wide as the region and stays in place. And the red button had a contrast of 4.07 while the pointer was on it (opacity 85 %, 90 % now); the design-system test computes it.

**The second independent review (2026-12-23)**, of the corrections, found nothing High. Corrected, each with a test that failed before unless it says otherwise:

| Finding | Correction |
|---|---|
| Medium: after a link inside the Console the title of the page asked for arrived later than "Page not found" and took its place | `TabTitle` holds the name as long as it stands |
| Medium: an address that showed "Page not found" counted as its route having been opened | It counts as "Page not found" |
| Medium: a page seen before was not looked at again when only its title, a size or a bar that stays in place had changed | All three are part of what a state is |
| Low: from right to left, `FocusInView` moved a table the wrong way | It asks for the direction |
| Low: the scan did not put back a selection and how far a region was scrolled down | It does |
| Low: on a phone the steps of Set up and the names of keys and passkeys broke inside words | The step wraps, the names break between words; looked at, no test |
| Low: no test held the title of "Page not found" on the server, nor the place of what a row opens | `titles.test.ts` and `long-names` do |

The first run in CI failed once: after a link, Next.js takes the title of the last page away before it gives the next one its own, and the scan looked in between. It now waits up to 5 seconds for a title; one that stays away is still a defect (test).

**Honest limits**

- A program finds a part of what makes a page hard to use. Whether a name makes sense, whether an announcement comes at the right time, what a screen reader really says: the five key journeys with a screen reader (QASUITE.md §13) are still to be done by a person.
- States that no journey reaches are not looked at. The layout for touch (controls of 48 px) and the high-contrast variant are not either.
- The title of an Incident, a Build, a Finding or a Campaign says what it is, not which one: two of them in two tabs look alike.
- The journeys run the Console in development mode. Its tools are left out of the scan.
- Pages with JavaScript off are not scanned: axe needs it.
- The scan does not ask for "cannot be decided" where the edge of a scrolling table cuts off a cell. Its colours are tokens, and the design-system test computes every pair.
