# Slice 26d: invitations that carry grants

Decision D-259 (Jev 0.85): `invitations.grants` jsonb, copied by `auth_invitation_respond` when the membership is made.
Migration 0061; protocol `grants` (max 50, each App once, only with role `member`); API checks Apps at invite time;
Console invite form with one select per App. Tests (seen failing first for the invite route; migration and check
mutations each fail a test): `app-grants-invitations.test.ts`, Console action, client and component tests.
