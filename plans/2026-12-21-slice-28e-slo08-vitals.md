# Plan: slice 28e, SLO-08 field vitals

1. Tests first: `apps/api/test/vitals-routes.test.ts`, `apps/console/test/vitals-route.test.ts`, `vitals-beacon.test.tsx`.
2. Protocol: report schema, limits, `vitalsGood`.
3. API: route with its own token and caps; `attachVitals` makes SLO-08 measured.
4. Console: collector route and the layout script.
5. Docs: README, PERFORMANCE §15, MEMORY D-266 and handoff.
Not done: a real browser run of the production build with the token set; independent review.
