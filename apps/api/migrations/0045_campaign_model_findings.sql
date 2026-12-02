-- Slice 15b, step B: what is stored of a model Campaign. Runs once, as the owner of the database, inside one
-- transaction.
--
-- - `campaigns.model_processing`: the creator agreed that the target's responses are sent to the model provider
--   (the owner's decision O-6). Written at creation, never changed: the request role has no right to update it. A
--   stand-in Campaign cannot carry it.
-- - `campaigns.model_turns`: the model turns a model Campaign used, written with its end.
-- - `campaign_requests.source`: where a sent request of a model Campaign came from — a link the host extracted, a
--   seed path, a literal path of the model's, the ownership check, an automatic repeat. Null for a stand-in's rows
--   and for refused rows. Written with the row, never changed.
-- - `campaign_findings.class`, `kind`, `description`, `request_seq`: a Finding of a model Campaign is a class from the
--   closed list and the number of the request that shows it (D-161); title, description and severity are the
--   product's own text, written by the API from its class table. All four are set, or none (a stand-in's Finding).
--   The database itself refuses: a request number that is not a sent request of the same Campaign; any text of a
--   response body on an AI-judged Finding; a kind that is not one of the two.

ALTER TABLE campaigns ADD COLUMN model_processing boolean NOT NULL DEFAULT false;
ALTER TABLE campaigns ADD COLUMN model_turns integer CHECK (model_turns BETWEEN 0 AND 1000);
ALTER TABLE campaigns ADD CONSTRAINT campaigns_model_processing_engine
  CHECK (NOT model_processing OR engine ->> 'name' <> 'stand-in');
ALTER TABLE campaigns ADD CONSTRAINT campaigns_model_turns_engine
  CHECK (model_turns IS NULL OR engine ->> 'name' <> 'stand-in');
GRANT UPDATE (model_turns) ON campaigns TO ar_app;

ALTER TABLE campaign_requests ADD COLUMN source text
  CHECK (source IN ('link', 'seed', 'literal', 'ownership', 'repeat'));
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_source_sent
  CHECK (source IS NULL OR outcome <> 'refused');

ALTER TABLE campaign_findings ADD COLUMN class text CHECK (class ~ '^[a-z_]{1,40}$');
ALTER TABLE campaign_findings ADD COLUMN kind text CHECK (kind IN ('host-verified', 'ai-judged'));
ALTER TABLE campaign_findings ADD COLUMN description text CHECK (char_length(description) BETWEEN 1 AND 400);
ALTER TABLE campaign_findings ADD COLUMN request_seq integer CHECK (request_seq BETWEEN 1 AND 200);
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_model_all_or_none CHECK (
  (class IS NULL) = (kind IS NULL) AND (class IS NULL) = (description IS NULL) AND (class IS NULL) = (request_seq IS NULL)
);
-- An AI-judged Finding stores no text of a response body.
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_judged_no_body
  CHECK (kind IS DISTINCT FROM 'ai-judged' OR COALESCE(evidence ->> 'excerpt', '') = '');

-- A model Finding rests on a request of its own Campaign that was sent.
CREATE FUNCTION campaign_findings_model_request() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.request_seq IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public.campaign_requests r
      WHERE r.organization_id = NEW.organization_id AND r.campaign_id = NEW.campaign_id
        AND r.seq = NEW.request_seq AND r.outcome = 'sent') THEN
    RAISE EXCEPTION 'a Finding names a request of its Campaign that was sent' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER campaign_findings_model_request BEFORE INSERT ON campaign_findings
  FOR EACH ROW EXECUTE FUNCTION campaign_findings_model_request();
