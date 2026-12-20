# Slice 26g: admin keys per App

Migration 0065 lets an admin key carry `app_id`. `POST /v1/keys` takes `app_id`; the key principal gets `role: "member"`
and `memberAppGate` runs for it; the grant store answers for `key_…` ids from `api_keys` (one admin grant on its App).
Tests first (failed before the code): `app-admin-keys.test.ts`.
