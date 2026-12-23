# Slice 41: a copy of a signed request is told

Ticket: `tickets/41-replayed-requests.md`.

1. Protocol: `signature.copy`, `signature.others_answered` (optional, only for `replayed`), rule `replayed-request`, `REPLAY_OTHERS_ANSWERED`, `REPLAY_COPIES`.
2. Shield: `copies.ts` (what is remembered of a signature, `closeCopy`), `signature.ts`, `express.ts`. Tests with real connections: answered, broken off, 5xx, at once, mismatch.
3. API: `rules.ts` (`countedCopy`, `REPLAY_SQL`), `detector.ts` (a store of windows of its own, by client and route; a rest of a minute), `stores/incidents.ts` (group by route, evidence, Actors), `routes/containments.ts`, migration 0075 with an index over the counted Events.
4. Console: route, evidence, containment of an Actor, note, texts.
5. Replay: corpus version 9, baseline D-295.
6. Independent review, corrections, Jev on the diff, PR.
