# Slice 27: production Campaigns

Migration 0066 drops the `staging_declared` check. Protocol: `staging` boolean, `production_confirm`. API: second phrase
checked after the authorisation phrase; audit summary and report limit say what was declared. Console: two-way
declaration with the production phrase. Tests first (failed before the code): `campaign-routes.test.ts`,
`campaign.test.ts`, Console actions and components.
