# Slice 52: the scanner

Ticket: `tickets/52-campaign-scanner.md`. Decisions D-380 to D-386.

## Parts

| File | What it does |
|---|---|
| `packages/protocol/src/api-description.ts` | Reads an API description or a list of paths into endpoints: `readApiDescription`, `readEndpointList`. Pure, for the API and the Console; reads a document that was cut |
| `packages/protocol/src/campaign-scan.ts` | The engine's tag, notice, limits, classes, coverage and report sentences |
| `apps/api/migrations/0076_campaign_scanner.sql` | The classes, the new sources, `campaigns.endpoints` and `campaigns.coverage` |
| `apps/api/src/campaign/gate.ts` | A profile may set the bytes read in all and of one wide response; `room()`; facts about a JSON body, read before it is redacted |
| `apps/api/src/campaign/body-facts.ts` | Those facts: field names and counts, never a value |
| `apps/api/src/campaign/discover.ts` | Endpoints out of a response: HTML, JSON, script, `robots.txt`, `sitemap.xml` |
| `apps/api/src/campaign/findings-scan.ts` | The verifiers of the new classes and their evidence |
| `apps/api/src/campaign/scan-host.ts` | The run: discovery, one plain request each, test values, repeats, coverage |
| `apps/api/src/campaign/runner.ts`, `routes/campaigns.ts`, `stores/campaigns.ts`, `server.ts` | The engine by the Campaign's tag; the list; the report |
| `apps/console/src/features/campaigns/*` | The list in the form, the effect in numbers, the coverage |
| `apps/range/src/api.ts` | A reference API with an API description, seeded weaknesses and traps |

## Order

1. Protocol, tests first.
2. Migration and store.
3. Gate, facts, discovery, verifiers.
4. The run, against a fake gate, then through the runner against the reference API.
5. Routes, selection of the engine, Console.
6. Documents, independent review, Jev, pull request.
