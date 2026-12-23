# 46. A change that needs "Confirm it is you" is not lost

**Status:** built 2026-12-23, D-306 to D-308.

**Goal:** nobody believes that a Rule blocks, that safe mode is on or that a key is revoked when nothing has happened. A signed-in person's sensitive changes need a passkey or an emailed code from the last ten minutes (ticket 24b). Without it the Console sent them to "Confirm it is you", and back to the plain page: the open confirmation, the reason and every other field were gone, and no word said that nothing had been changed. The review of slice 45 met it while it followed Getting started by hand. No browser journey had: each confirms first.

**What to build**

1. The page "Confirm it is you" says that nothing has been changed yet.
2. Afterwards the person is where they were, with the confirmation that was open, and the form is filled in as it was: text, choices, and fields that another one brings. What confirms the change itself (a name typed, the Campaign's phrases, declaration and consent) and a secret (a webhook's address) is asked again, as after every other refusal.
3. A sentence in the form says that nothing has been changed yet and which button to press again. It has the focus, so that it is read first and a second Enter sends nothing.
4. **Nothing is sent by itself**, and nothing comes back in part: a form that has no place any more for something that was sent is left as it is.
5. Where the form is not there any more, or is about something else by now (another version of the Policy, a block that was lifted, another person or Organization in the same browser), the sentence says to make the change again.
6. It holds for every form of the Console, those to come as well, without anybody thinking of it.

**How**

One component in the root layout (`features/security/kept-change.tsx`) remembers the form that was sent last, in the memory of the page. Its identity is its hidden fields, its button and its fields. Another button or link pressed since, or another page, and it is forgotten. A field with `data-ask-again` (the common confirmation step carries it) or of the type `password` or `file` is never remembered. `AppShell` writes on the page whose it is. A confirmation that a press opens in the page, without an address of its own, opens again through `useKeptStep`: there are two, the shorter retention and the erasure of a person's data, whose hash may not be in an address.

**Decisions (Jev)**

- The slice: `confirm_continues` 0.36 (confidence 0.25), over a word about an outdated Shield (0.26), both in one slice (0.25) and the bundlers (0.10). Low confidence; taken because the order can be changed at any time.
- The way: `kept_in_page_memory` 0.67 (0.62), over the confirmation inside each form (0.14: twenty actions, their states and forms, and the next one would have to think of it), asking before a form is filled in (0.10) and the sentence alone (0.02).

- What confirms the change itself: `all_confirmations_again` 0.79 (0.75), over filling in everything but secrets (0.07) and asking again only in the Campaign (0.01).
- The two confirmations without an address: `tell_the_page` 0.95 (0.94), over promising less (0.01) and an address for the step (0.01).

No requirement contradicted.

**What the independent review found** (2026-12-23; every finding reproduced in a browser or a test, all corrected test first)

| Found | Now |
|---|---|
| After a second key was refused the page said "Key revoked. It no longer works." of the first one, beside a key that still worked | The way back leaves out what an address says about an earlier change (`notice`, `done`, …) |
| A key or a range for one App came back as one for the whole Organization when the App was not in the list any more | Nothing is filled in; "Make the change again" |
| "Nothing has been changed yet" stood on after a passkey had been added | The next press of any button takes it away; the passkey's name is a form now |
| The Campaign's phrases and declaration came back filled in | Asked again, with every other such field |
| The shorter retention and the erasure did not come back, though the page had promised it | They do |
| A Slack address was shown again | Asked again |
| What one person had typed was shown to the next who signed in, in another tab | Compared with the person and the Organization of the page |
| The sentence appeared on another page when a link was followed on the way | Only where the way leads |
| The sentence named a button by a name nobody sees; the question of a confirmation came before it | The words on the button, then which row; the sentence is above the question |

Eleven of the review's 24 small breaks had gone unnoticed by the tests; those that matter have a test now.

**Honest limits**

- The page "Confirm it is you" opened by its address, without a change that was refused, says all the same that nothing has been changed yet. That is true, and nothing in the Console leads there.
- Two tabs do not know of each other. A page that is loaded anew in between forgets the form; the sentence then says to make the change again.
- A real screen reader, Firefox and Safari were not tried.
- Without client-side script nothing is kept; neither can a passkey or a code be entered without it.
