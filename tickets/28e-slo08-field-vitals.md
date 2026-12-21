# Ticket 28e: SLO-08 from real page loads

SLO-08 (Console page loads meeting PB-19) was "not measured". D-266: the Console's browser script reports LCP, a longest-interaction stand-in for INP and CLS; the Console forwards them to `POST /v1/ops/vitals` with `AR_VITALS_TOKEN`. Status: built (see MEMORY.md §12).
