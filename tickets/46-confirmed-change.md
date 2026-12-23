# 46. A change that needs "Confirm it is you" is not lost

**Status:** built 2026-12-23, D-306.

**Goal:** nobody believes that a Rule blocks, that safe mode is on or that a key is revoked when nothing has happened. A signed-in person's sensitive changes need a passkey or an emailed code from the last ten minutes (ticket 24b). Without it the Console sent them to "Confirm it is you", and back to the plain page: the open confirmation, the reason and every other field were gone, and no word said that nothing had been changed. The review of slice 45 met it while it followed Getting started by hand. No browser journey had: each confirms first.

**What to build**

1. The page "Confirm it is you" says that nothing has been changed yet.
2. Afterwards the person is where they were, with the confirmation that was open, and the form is filled in as it was: text, choices, and fields that another one brings.
3. A sentence in the form says that nothing has been changed yet and which button to press again. It has the focus, so that it is read first and a second Enter sends nothing.
4. **Nothing is sent by itself.**
5. Where the form is not there any more, or is about something else by now (another version of the Policy, a block that was lifted), or the change was a button without a form, the sentence says to make the change again.
6. It holds for every form of the Console, those to come as well, without anybody thinking of it.

**How**

One component in the root layout (`features/security/kept-change.tsx`) remembers the form that was sent last, in the memory of the page. Its identity is its hidden fields, its button and its fields. Another button or link pressed since, or another page, and it is forgotten. A form that asks for a secret (`type="password"`) is never remembered.

**Decisions (Jev)**

- The slice: `confirm_continues` 0.36 (confidence 0.25), over a word about an outdated Shield (0.26), both in one slice (0.25) and the bundlers (0.10). Low confidence; taken because the order can be changed at any time.
- The way: `kept_in_page_memory` 0.67 (0.62), over the confirmation inside each form (0.14: twenty actions, their states and forms, and the next one would have to think of it), asking before a form is filled in (0.10) and the sentence alone (0.02).

No requirement contradicted.

**Honest limits**

- What is typed to confirm a change with wide effect ("Type production to confirm") is filled in again as well: it is what the same person typed for the same change a minute before.
- Two tabs do not know of each other. A page that is loaded anew in between forgets, and the sentence is then missing too.
- Without client-side script nothing is kept; neither can a passkey or a code be entered without it.
