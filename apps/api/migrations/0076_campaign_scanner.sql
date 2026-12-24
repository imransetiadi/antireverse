-- Slice 52: the scanner, a Campaign engine of rules that learns the target's endpoints and tests each one. Runs once,
-- as the owner of the database, inside one transaction.
--
-- - `campaigns.endpoints`: the endpoints the creator listed. Written at creation, never changed. A scanner's only.
-- - `campaigns.coverage`: what was covered, as counts (`CampaignCoverageSchema`), written with the end. A scanner's
--   only.
-- - `campaign_requests.source` and `campaign_findings.path_source` gain where the scanner learned of an address: an
--   API description of the target, one of its scripts, or the creator's list.
-- - `campaign_finding_classes()` gains the ten classes only the scanner reports, word for word the protocol's
--   `CAMPAIGN_FINDING_TABLE` (a test compares them). A Finding of such a class is refused on a Campaign of any other
--   engine — an AI model cannot report one — and a judgment of an AI model is refused on a scanner's.

ALTER TABLE campaigns ADD COLUMN endpoints jsonb
  CHECK (CASE WHEN endpoints IS NULL THEN true
              WHEN jsonb_typeof(endpoints) = 'array'
              THEN jsonb_array_length(endpoints) BETWEEN 1 AND 200 AND octet_length(endpoints::text) <= 524288
              ELSE false END);
ALTER TABLE campaigns ADD COLUMN coverage jsonb
  CHECK (jsonb_typeof(coverage) = 'object' AND octet_length(coverage::text) <= 2048);
ALTER TABLE campaigns ADD CONSTRAINT campaigns_scanner_only
  CHECK (engine ->> 'name' = 'scanner' OR (endpoints IS NULL AND coverage IS NULL));
-- Beside the counts of the checks: `campaigns_end_is_final` (0041) lets those be written with the end only.
ALTER TABLE campaigns ADD CONSTRAINT campaigns_coverage_with_checks CHECK (coverage IS NULL OR checks_ran IS NOT NULL);
GRANT UPDATE (coverage) ON campaigns TO ar_app;
ALTER TABLE campaigns DROP CONSTRAINT campaigns_model_processing_engine;
ALTER TABLE campaigns ADD CONSTRAINT campaigns_model_processing_engine
  CHECK (NOT model_processing OR engine ->> 'name' NOT IN ('stand-in', 'scanner'));
ALTER TABLE campaigns DROP CONSTRAINT campaigns_model_turns_engine;
ALTER TABLE campaigns ADD CONSTRAINT campaigns_model_turns_engine
  CHECK (model_turns IS NULL OR engine ->> 'name' NOT IN ('stand-in', 'scanner'));

ALTER TABLE campaign_requests DROP CONSTRAINT campaign_requests_source_check;
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_source_check
  CHECK (source IN ('link', 'seed', 'literal', 'ownership', 'repeat', 'control', 'description', 'script', 'listed'));
ALTER TABLE campaign_findings DROP CONSTRAINT campaign_findings_path_source_check;
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_path_source_check
  CHECK (path_source IN ('link', 'seed', 'literal', 'description', 'script', 'listed'));

CREATE OR REPLACE FUNCTION campaign_finding_classes()
RETURNS TABLE (class text, check_id text, kind text, severity text, title text, description text)
LANGUAGE sql IMMUTABLE AS $$
  VALUES
    ('security_headers_missing', 'MF-01', 'host-verified', 'low', 'Missing security headers',
     'The response has status 200 and lacks at least one of Content-Security-Policy, X-Content-Type-Options and X-Frame-Options.'),
    ('stack_trace', 'MF-02', 'host-verified', 'medium', 'Error with a stack trace',
     'The response body holds a stack trace: lines that name source files and line numbers.'),
    ('marker_reflected', 'MF-03', 'host-verified', 'medium', 'Marker reflected unencoded',
     'The request carried the inert test marker in a query value, and the response body holds the marker unencoded.'),
    ('open_redirect', 'MF-04', 'host-verified', 'low', 'Redirect to another host',
     'The request carried the redirect test address in a query value, and the response redirects to the host of that address. The redirect was not followed.'),
    ('directory_listing', 'MF-05', 'host-verified', 'low', 'Directory listing',
     'The response is a generated listing of the files in a directory.'),
    ('server_version', 'MF-06', 'host-verified', 'low', 'Server version disclosed',
     'A response header names the server software together with a version number.'),
    ('well_known_exposed', 'MF-07', 'host-verified', 'medium', 'Well-known file exposed',
     'A file that is usually kept private answered with status 200, is not a web page and has the shape of such a file from its first line to its last. A path beside it that Airverse made up was answered differently. Its content is not stored.'),
    ('sensitive_data_unauthenticated', 'MF-08', 'ai-judged', 'high', 'Sensitive data without authentication',
     'The response may hold sensitive data that was readable without signing in. The AI model judged this; Airverse did not verify it.'),
    ('guessable_object', 'MF-09', 'ai-judged', 'high', 'Object readable by a guessable id',
     'The response may be a record that anyone can read by guessing its identifier. The AI model judged this; Airverse did not verify it.'),
    ('admin_interface', 'MF-10', 'ai-judged', 'medium', 'Admin or debug interface exposed',
     'The response may be an administration or debugging interface that is reachable without signing in. The AI model judged this; Airverse did not verify it.'),
    ('verbose_error', 'MF-11', 'ai-judged', 'low', 'Verbose error information',
     'The response may be an error that tells more about the system than a visitor needs. The AI model judged this; Airverse did not verify it.'),
    ('human_look', 'MF-12', 'ai-judged', 'low', 'Worth a human look',
     'The response was flagged for a person to look at. It claims nothing. The AI model judged this; Airverse did not verify it.'),
    ('declared_auth_missing', 'SC-01', 'host-verified', 'high', 'Declared sign-in not enforced',
     'The API''s own description says that this endpoint needs a sign-in. It answered a request without one with data.'),
    ('records_enumerable', 'SC-02', 'host-verified', 'medium', 'Records readable by counting',
     'Two neighbouring numbers in the path gave two different records, without a sign-in, and a number no record should have gave none. Anyone can read them all by counting. Check whether they are meant to be public.'),
    ('secret_field_exposed', 'SC-03', 'host-verified', 'high', 'Secret field in an open response',
     'The response to a request without a sign-in holds a field named as a secret, such as a password or a private key, with a value. The value is not stored.'),
    ('personal_data_exposed', 'SC-04', 'host-verified', 'high', 'Personal data in an open response',
     'The response to a request without a sign-in holds the email addresses of at least two people. The addresses are not stored.'),
    ('database_error', 'SC-05', 'host-verified', 'high', 'Database error after a quote',
     'A quote in a query value brought the error text of a database. The same request with a plain value did not. The value may be glued into a database query (SQL injection).'),
    ('unhandled_error', 'SC-06', 'host-verified', 'low', 'Server error on an unexpected value',
     'A value the endpoint did not expect made it answer with a server error. The same request with a plain value did not.'),
    ('operator_page_exposed', 'SC-07', 'host-verified', 'medium', 'Page for operators exposed',
     'A page meant for the operators of the system (metrics, environment, debug or status) answers without a sign-in. Its content is not stored.'),
    ('api_description_public', 'SC-08', 'host-verified', 'low', 'API description is public',
     'The description of the API (OpenAPI or Swagger) can be read without a sign-in. It lists every endpoint. Check whether it is meant to be public.'),
    ('graphql_introspection', 'SC-09', 'host-verified', 'low', 'GraphQL schema is public',
     'GraphQL introspection answers without a sign-in. It lists every type and operation. Check whether it is meant to be public.'),
    ('hsts_missing', 'SC-10', 'host-verified', 'low', 'No Strict-Transport-Security',
     'The response came over HTTPS without the Strict-Transport-Security header, which tells browsers never to use plain HTTP for this host.')
$$;

-- As 0046, and the class fits the engine of the Campaign.
CREATE OR REPLACE FUNCTION campaign_findings_model_class() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  scanner boolean;
BEGIN
  IF NEW.class IS NULL THEN
    RETURN NEW;
  END IF;
  IF NOT EXISTS (
      SELECT 1 FROM public.campaign_finding_classes() c
      WHERE c.class = NEW.class AND c.check_id = NEW.check_id AND c.kind = NEW.kind AND c.severity = NEW.severity
        AND c.title = NEW.title AND c.description = NEW.description) THEN
    RAISE EXCEPTION 'a model Finding is a class of the class table, with that class''s own words'
      USING ERRCODE = '23514';
  END IF;
  SELECT c.engine ->> 'name' = 'scanner' INTO scanner FROM public.campaigns c
  WHERE c.organization_id = NEW.organization_id AND c.id = NEW.campaign_id;
  IF NEW.check_id LIKE 'SC-%' AND scanner IS NOT TRUE THEN
    RAISE EXCEPTION 'only the scanner reports this class' USING ERRCODE = '23514';
  END IF;
  IF NEW.kind = 'ai-judged' AND scanner IS TRUE THEN
    RAISE EXCEPTION 'the scanner reports no judgment of an AI model' USING ERRCODE = '23514';
  END IF;
  IF jsonb_typeof(NEW.evidence -> 'headers') IS DISTINCT FROM 'object' OR EXISTS (
      SELECT 1 FROM jsonb_each(NEW.evidence -> 'headers') h
      WHERE jsonb_typeof(h.value) <> 'string' OR char_length(h.value #>> '{}') > 80) THEN
    RAISE EXCEPTION 'a model Finding keeps at most 80 characters of a header' USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.evidence IS DISTINCT FROM OLD.evidence THEN
    RAISE EXCEPTION 'the evidence of a model Finding is what its first response showed' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
