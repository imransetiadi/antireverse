-- Slice 15b, step A: a model-driven Campaign engine. Runs once, as the owner of the database, inside one transaction.
--
-- - `rules_of_engagement.queries` (the owner's decision O-2): whether the signed Rules allow a model Campaign to send
--   query strings, `none` or `allowed`. Every version signed before this migration is `none`: nothing signed before
--   the field existed authorises a query. The column is part of what is signed — `content_sha256` covers it when it
--   is `allowed` — and, like every column of a version, it is immutable: the request role may insert and read.
-- - A Campaign's status and its end reason agree (0042): `completed` now also goes with `agent_done` — a model
--   Campaign whose model called its `done` tool — and with nothing else. Every other new end reason of a model
--   Campaign (`turn_budget`, `tool_misuse`, `model_refusal`, `model_error`, `model_unavailable`, `spend_cap_campaign`,
--   `spend_cap_month`, `spend_anomaly`) ends it as failed or refused, which the existing rule already says. The new
--   refusal reasons of the request log need no change: `reason` is a lower-case word of at most 40 characters.

ALTER TABLE rules_of_engagement
  ADD COLUMN queries text NOT NULL DEFAULT 'none' CHECK (queries IN ('none', 'allowed'));
COMMENT ON COLUMN rules_of_engagement.queries IS
  'Whether a model Campaign may send query strings under this version: none (also every version signed before the column) or allowed.';

ALTER TABLE campaigns DROP CONSTRAINT campaigns_status_matches_end_reason;
ALTER TABLE campaigns ADD CONSTRAINT campaigns_status_matches_end_reason CHECK (
  end_reason IS NULL OR (
    (status = 'completed') = (end_reason IN ('checks_complete', 'agent_done'))
    AND (status = 'stopped')
      = (end_reason IN ('owner_stop', 'operator_kill', 'organization_suspended', 'deletion_pending'))
    AND (status = 'interrupted') = (end_reason IN ('api_restart', 'api_shutdown'))
    AND NOT (status = 'refused' AND end_reason = 'engine_error')
  )
);
