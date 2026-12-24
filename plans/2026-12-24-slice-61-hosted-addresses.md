# Slice 61: the right addresses when Airverse is hosted

Ticket: `tickets/61-hosted-addresses.md`. Decisions D-490 to D-495.

## Parts

| File | What it does |
|---|---|
| `packages/protocol/src/client-address.ts` | `parseTrustedProxies` (the setting), `isTrustedProxy`, `forwardedAddress` (the walk). Pure: the caller hands over the machine's interfaces |
| `apps/api/src/client-address.ts` | Where a request began (`origin`), and for the sign-in routes whom the Console speaks for (`visitor`) |
| `apps/api/src/{app,server}.ts` | The setting is read before the database opens; the start log prints the networks; every limit by network gets one of the two |
| `apps/api/src/routes/{accounts,passkeys}.ts` | `signInClient` takes the resolved address; the step-up by code uses it too |
| `apps/console/src/lib/settings.ts` | `publicApiUrl`, `trustedProxies`, `checkSettings` |
| `apps/console/src/instrumentation.ts` | `checkSettings` before the first request |
| `apps/console/src/lib/{api,visitor}.ts`, `app/actions.ts` | The five calls carry the address |
| `apps/console/src/app/apps/new/page.tsx`, `[appId]/setup/page.tsx` | The set-up code names the public address |
| `deploy/{compose.yml,env.example}`, `.github/workflows/ci.yml`, `.github/scripts/package-addresses.sh` | The settings, and a check on the running package |

## Order

1. Protocol, tests first.
2. API: origin and visitor, the routes, the start.
3. Console: settings, the five calls, the pages.
4. The package, with a check in the job "Deployment images" that two visitors count apart and that the set-up code is right.
5. Documents, independent review, Jev, pull request.
