# 39. The set-up page of a late Environment answers at once

**Status:** built 2026-12-23, D-293.

**Goal:** a team that has run in production for a month and now sets up staging sees "Shield: done" at once. The page asked the Events for the first one of the Environment, and the index by time of receipt does not know Environments: it read all that production got before. 182 ms for 342,000 Events, every five seconds while the page is open and set-up is not finished; it grows with the App.

**What to build**

1. **The first receipt of an App Environment is recorded with its first batch**, in the transaction that stores it: `setup_first_event`, called in the statement that already counts the batch for the usage. The record is the row of `setup_milestones` that the retention sweep and the erasure of a data subject have kept since slice 18c. It is in the export and the purge.
2. **The page reads the record** and looks at no Event for this step. Guard keeps its own small index.
3. **Migration 0073** records the Events from before. What the sweep kept from earlier stays.

**Decisions (Jev)**

- To record it: `record_first` 0.67 (0.60), over an index that makes storing Events 18 % slower (0.05) and a note (0.15). Asked in slice 38.
- Where: `with_metering` 0.72 (0.67), over a set in the memory of the process (0.04), the page writing it (0.02) and a trigger (0.01).

**Result** on PostgreSQL 16, 600,000 Events, 360,000 of the App: the page 182 ms before, 0.1 ms now. A batch of ten Events takes 2.3 ms with and without the record (median of 400, three times each).

**Honest limits**

- While two versions of the API run side by side in an upgrade, the older one records nothing: an Environment first used in those moments shows its next batch as the first, and Shield as not done until that comes.
- Events written past the API (by hand in the database) are not recorded.

## Independent review

One round. It found the product code right: the same times as before after a sweep, an erasure, a restore, a duplicate and an earlier clock; 30 rounds of 40 first batches at once and 30 batches against sweeps and erasures on PostgreSQL 16 without an error or a wrong time; nothing told to another tenant. Corrected: six older test files that wrote the record themselves or stored Events past the API (high; they had not been run); two tests that a wrong function would have passed, the race of two first batches and an App of another tenant that has its record (medium); sentences (low).

Jev on the diff: gate *escalate* and review *escalate*, for low confidence (composite 0.76 and 0.84; lowest for the migration, 0.56 safe to apply), no defect named; all four claims verified.
