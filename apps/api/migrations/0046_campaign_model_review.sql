-- Slice 15b, step B review: what the database itself holds a model Finding to. Runs once, as the owner of the
-- database, inside one transaction.
--
-- 0045 checked less than its comment said: a class was any lower-case word, and title, description and severity
-- were whatever the writer sent. From here on:
--
-- - `campaign_finding_classes()`: the closed class table, word for word the protocol's (a test compares them). A
--   function, not a table: product text, the same for every Organization, that the request role cannot change.
-- - a model Finding's class is one of the twelve, and its check id, kind, severity, title and description are that
--   class's. Nothing a model or a compromised writer says can be stored in their place.
-- - a judgment Finding's evidence is closed: exactly its eight keys, no body text, of the headers only the media
--   type (no parameter), a size bucket from the list.
-- - a verified Finding's header values are at most 80 characters.
-- - `campaign_findings.state` gains `repeated`: the state of a JUDGMENT whose response repeated (D-176). `confirmed`
--   is a verified Finding's only; `repeated` a judgment's only; a stand-in's Finding is never `repeated`.
-- - a model Finding's evidence is written once: what the first response showed stays stored.
-- - `campaign_findings.path_source`: where the path of the Finding's request came from (D-177) — a link the host
--   extracted, a seed, or text the model wrote. Set for a model Finding, null for a stand-in's.
-- - `campaign_requests.source` gains `control`: the host's own request for a made-up path beside a usually-private
--   file.
--
-- Rows written under 0045 are brought to these rules first (they exist on development databases only; 0045 was
-- never released): a judgment that was `confirmed` becomes `repeated`, its headers are cut to the media type, and
-- every model Finding's path counts as text the model wrote — the cautious reading, shown as text and never a link.

CREATE FUNCTION campaign_finding_classes()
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
     'The response was flagged for a person to look at. It claims nothing. The AI model judged this; Airverse did not verify it.')
$$;

ALTER TABLE campaign_findings ADD COLUMN path_source text CHECK (path_source IN ('link', 'seed', 'literal'));
ALTER TABLE campaign_findings DROP CONSTRAINT campaign_findings_state_check;
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_state_check
  CHECK (state IN ('unverified', 'confirmed', 'repeated'));

ALTER TABLE campaign_findings DISABLE TRIGGER campaign_findings_history;
UPDATE campaign_findings f
SET path_source = 'literal',
    state = CASE WHEN f.kind = 'ai-judged' AND f.state = 'confirmed' THEN 'repeated' ELSE f.state END,
    title = c.title, description = c.description, severity = c.severity,
    evidence = CASE
      WHEN f.kind = 'ai-judged' THEN
        jsonb_build_object(
          'method', f.evidence -> 'method', 'target', f.evidence -> 'target', 'status', f.evidence -> 'status',
          'excerpt', '', 'truncated', COALESCE(f.evidence -> 'truncated', 'false'::jsonb),
          'location', COALESCE(f.evidence -> 'location', 'null'::jsonb),
          'size_bucket', CASE WHEN f.evidence ->> 'size_bucket' IN ('0', '1024', '16384', '65536')
                              THEN f.evidence -> 'size_bucket' ELSE '65536'::jsonb END,
          'headers', CASE
            WHEN lower(btrim(split_part(COALESCE(f.evidence #>> '{headers,content-type}', ''), ';', 1)))
                 ~ '^[a-z0-9][a-z0-9!#$&^_.+-]{0,39}/[a-z0-9][a-z0-9!#$&^_.+-]{0,39}$'
            THEN jsonb_build_object('content-type',
                   lower(btrim(split_part(f.evidence #>> '{headers,content-type}', ';', 1))))
            ELSE '{}'::jsonb END)
      ELSE jsonb_set(f.evidence, '{headers}', COALESCE(
        (SELECT jsonb_object_agg(h.key, left(h.value, 80)) FROM jsonb_each_text(f.evidence -> 'headers') h),
        '{}'::jsonb))
    END
FROM campaign_finding_classes() c
WHERE f.class = c.class;
-- A class 0045 let through that is not one of the twelve cannot be shown truthfully: it is removed.
DELETE FROM campaign_findings f
WHERE f.class IS NOT NULL AND NOT EXISTS (SELECT 1 FROM campaign_finding_classes() c WHERE c.class = f.class);
ALTER TABLE campaign_findings ENABLE TRIGGER campaign_findings_history;

ALTER TABLE campaign_findings DROP CONSTRAINT campaign_findings_model_all_or_none;
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_model_all_or_none CHECK (
  (class IS NULL) = (kind IS NULL) AND (class IS NULL) = (description IS NULL)
  AND (class IS NULL) = (request_seq IS NULL) AND (class IS NULL) = (path_source IS NULL)
);
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_state_kind CHECK (
  (state <> 'repeated' OR kind IS NOT DISTINCT FROM 'ai-judged') AND (state <> 'confirmed' OR kind IS DISTINCT FROM 'ai-judged')
);
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_judged_closed CHECK (
  kind IS DISTINCT FROM 'ai-judged' OR (
    evidence ?& ARRAY['method', 'target', 'status', 'headers', 'excerpt', 'truncated', 'location', 'size_bucket']
    AND evidence - ARRAY['method', 'target', 'status', 'headers', 'excerpt', 'truncated', 'location', 'size_bucket']
        = '{}'::jsonb
    AND evidence ->> 'excerpt' = ''
    AND evidence -> 'size_bucket' IN ('0'::jsonb, '1024'::jsonb, '16384'::jsonb, '65536'::jsonb)
    AND jsonb_typeof(evidence -> 'headers') = 'object'
    AND (evidence -> 'headers') - 'content-type' = '{}'::jsonb
    AND COALESCE(evidence #>> '{headers,content-type}', 'a/b')
        ~ '^[a-z0-9][a-z0-9!#$&^_.+-]{0,39}/[a-z0-9][a-z0-9!#$&^_.+-]{0,39}$'
  )
);

-- The class table's words, the header bound and the first evidence: checked for every row, whoever writes it.
CREATE FUNCTION campaign_findings_model_class() RETURNS trigger
LANGUAGE plpgsql AS $$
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
CREATE TRIGGER campaign_findings_model_class BEFORE INSERT OR UPDATE ON campaign_findings
  FOR EACH ROW EXECUTE FUNCTION campaign_findings_model_class();

ALTER TABLE campaign_requests DROP CONSTRAINT campaign_requests_source_check;
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_source_check
  CHECK (source IN ('link', 'seed', 'literal', 'ownership', 'repeat', 'control'));
