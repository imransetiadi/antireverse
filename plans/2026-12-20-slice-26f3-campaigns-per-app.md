# Slice 26f3: targets and Campaigns per App

D-261. Migration 0064 adds `targets.app_id` and `campaigns.app_id` (ON DELETE SET NULL). A Campaign copies its target's
tag at creation. Member routes: targets list (filtered), add (tagged, App administered), read, verify, delete; Campaigns
list (filtered), create (target of an administered App), read, requests, findings, report, stop. The Rules of
Engagement stay closed to a Member. Tests first (failed before the code): `campaign-app-scope.test.ts`.
