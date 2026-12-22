# Plan: slice 27b, the production phrase, who declared, and the upgrade check

1. Failing tests first, from the reviewer's: `campaigns-components.test.tsx` (a refusal keeps the field, the server's page holds it), `campaigns.e2e.ts` (the error link reaches the field; the same without script), `campaign.test.ts` in protocol (the two sentences), `sdk-upgrade.test.ts` in the gate, `released-versions.test.ts`.
2. Form: the field always in the page, hidden by `group-has-[…:checked]` until production is chosen (Jev `css_shown` 0.95, confidence 0.94). `required` follows the declaration, so a hidden field never holds the submit back.
3. Texts: `CAMPAIGN_REPORT_LIMITS`, `CAMPAIGN_MODEL_REPORT_LIMITS`, `CAMPAIGN_PRODUCTION_LIMIT`, three Console messages.
4. Gate: `Matrix.groups` and `releasedSdkGroups` (Jev `both` 0.76, confidence 0.71); `releasedVersions` throws on a missing manifest.
