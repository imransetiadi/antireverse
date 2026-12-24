# Slice 60: files, templates and document databases

Ticket: `tickets/60-other-injections.md`. Decisions D-470 to D-478.

| File | What it does |
|---|---|
| `packages/protocol/src/campaign-scan.ts` | The fixed values, the two operators, the three classes SC-19 to SC-21 |
| `packages/protocol/src/campaign.ts` | The canonical query takes a name that ends with an operator, only where the caller names the operators |
| `apps/api/migrations/0082_campaign_places.sql` | The three classes in the database, word for word |
| `apps/api/src/campaign/gate.ts` | `queryOperators` in the profile of an engine: the scanner's two, nobody else's |
| `apps/api/src/campaign/findings-scan.ts` | What shows that a file was read or a template was run |
| `apps/api/src/campaign/scan-host.ts` | `files`, `templates`, `operators`, and `follows`, the comparison that the SQL conditions and the operators share |
| `apps/range/src/api.ts` | Four weaknesses (A33 to A36) and their traps |

Order of the work: the tests against models of a file system, a template engine and a document database, seen failing; protocol, migration and gate; the three tests of the scanner; the reference API; a comparison with the version before on many sizes of API; documents, independent review, Jev, pull request.
