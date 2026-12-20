# Plan: slice 28d, probe Organization trim

1. Test first: `apps/api/test/probe-trim.test.ts` (function) and one case in `probe-server.test.ts` (timer).
2. `apps/api/src/probe/trim.ts`: two owner-side deletes limited to the registered probe Organization.
3. `server.ts`: trim after provisioning and on `PROBE_TRIM_EVERY_MS`, cleared when the API stops.
4. Docs: README probe section, MEMORY D-265 and handoff.
Not done: replacing the Organization daily; an independent review.
