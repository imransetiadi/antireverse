# Slice 46: a change that needs "Confirm it is you" is not lost

Ticket: `tickets/46-confirmed-change.md`.

1. Unit tests first (`apps/console/test/kept-change.test.tsx`), with the layout that stays, the page of the step-up and the way back: the same form among others, every kind of field, folded forms, a form that is gone, a button without a form, leaving without confirming, a secret, a wrong code.
2. `kept-change.tsx`, its place in the root layout, `StepUpPanel` goes back to where the person was.
3. The words. Buttons in rows of the members' table get a name that says whose they are, because the sentence names the button.
4. Browser: `getting-started.e2e.ts` presses once more instead of filling in again, and so does the guide; `kept-change.e2e.ts` for safe mode and an invitation, each in a session that has not confirmed anything.
5. Independent review, corrections, Jev on the diff, PR.
