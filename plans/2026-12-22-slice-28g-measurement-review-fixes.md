# Plan: slice 28g, measurement and probe trim, after review

1. The reviewer's failing tests first, kept: `probe-review-trim.test.ts`, `vitals-review-routes.test.ts` (API), `vitals-review-route.test.ts` (Console). Eight of them failed.
2. Script: `useReportWebVitals` from `next/web-vitals` in place of the own observers (D-272). Unit tests stand in for the library; `tests/e2e/page-load-report.e2e.ts` measures in Chromium (both of its journeys fail with the old script). The e2e Console gets a token, the e2e API none, so SLO-08 stays "not measured" there.
3. Collector and API route: bounded reads. SLO service: end SLO-08's alerts without the token. Trim: ask the registry, delete per Environment.
