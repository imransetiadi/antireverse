# Slice 26f1: allowlist entries per App

D-261. Migration 0062 adds a nullable `app_id`. `allowlistCidrs(q, appId)` serves untagged and that App's entries to the
bundle, the simulation and the block check. Member routes: GET (filtered), POST (needs `app_id` of an App they
administer), DELETE (entry of an administered App). Tests first (both failed before the code):
`allowlist-app-scope.test.ts`.
