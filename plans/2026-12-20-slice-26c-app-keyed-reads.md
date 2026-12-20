# Slice 26c: App-keyed reads for a Member

Decision D-258 (Jev 0.86): open only reads of Incidents, Findings and Containments, filtered to the granted Apps.

Gate: `memberAppGate` accepts GET/HEAD on the scoped paths when the Member holds any grant (else 403). Handlers take
`appScope` (null for every Organization-wide role, the granted App ids for a Member) and the list stores filter by
`appIds`; a detail of another App is 404, like a missing row. Tests (seen failing first): `app-grants-resources.test.ts`;
mutation checks (scope ignored, detail check removed) each fail one test.
