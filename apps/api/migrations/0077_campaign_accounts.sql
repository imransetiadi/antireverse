-- Slice 55: test accounts of the target, with which a scanner Campaign tests behind the sign-in. Runs once, as the
-- owner of the database, inside one transaction.
--
-- No credential is in this database, in any form (D-389): what is kept of an account is its name, A or B, and the name
-- of the request header it uses. The values live in the memory of the API process until the Campaign ends.
--
-- - `rules_of_engagement.accounts` (D-390): whether the signed Rules allow it, as `queries` (0044). Every version
--   signed before is `none`: nothing signed before the field existed authorises a sign-in.
-- - `campaigns.accounts`: the accounts given at creation. Written once; a scanner's only.
-- - `campaign_requests.account`: as whom a request was sent; null without a sign-in, and for a refused one.
-- - The request log holds up to 320 rows (200 before): such a Campaign sends up to 300 requests (D-392).
-- - `campaign_finding_classes()` gains the three classes that need a test account, word for word the protocol's
--   (a test compares them).

ALTER TABLE rules_of_engagement
  ADD COLUMN accounts text NOT NULL DEFAULT 'none' CHECK (accounts IN ('none', 'allowed'));
COMMENT ON COLUMN rules_of_engagement.accounts IS
  'Whether a Campaign may sign in with test accounts of the target under this version: none (also every version signed before the column) or allowed.';

ALTER TABLE campaigns ADD COLUMN accounts jsonb
  CHECK (CASE WHEN accounts IS NULL THEN true
              WHEN jsonb_typeof(accounts) = 'array'
              THEN jsonb_array_length(accounts) BETWEEN 1 AND 2
                AND octet_length(accounts::text) <= 256
                AND NOT jsonb_path_exists(accounts, '$[*] ? (@.type() != "object")')
                -- A name and a header, and nothing beside them.
                AND NOT jsonb_path_exists(accounts, '$[*].keyvalue() ? (@.key != "name" && @.key != "header")')
                -- A first, and B only beside it.
                AND jsonb_path_exists(accounts, '$[0] ? (@.name == "A")')
                AND NOT jsonb_path_exists(accounts, '$[1] ? (!(@.name == "B"))')
                -- The name of a header that signs in, and no key in its place, as the protocol reads it.
                AND NOT jsonb_path_exists(accounts, '$[*] ? (!(@.header like_regex "^[a-z0-9-]{1,64}$"))')
                AND NOT jsonb_path_exists(accounts, '$[*] ? (!(@.header like_regex "^cookie$|key|token|auth|session|jwt"))')
                AND NOT jsonb_path_exists(accounts, '$[*] ? (@.header like_regex "([0-9][^0-9]*){4}")')
              ELSE false END);
ALTER TABLE campaigns ADD CONSTRAINT campaigns_accounts_scanner_only
  CHECK (accounts IS NULL OR engine ->> 'name' = 'scanner');
COMMENT ON COLUMN campaigns.accounts IS
  'The test accounts a scanner Campaign was given: the name of each and the header it uses. Never a value.';

ALTER TABLE campaign_requests ADD COLUMN account text CHECK (account IN ('A', 'B', 'changed'));
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_account_sent
  CHECK (account IS NULL OR outcome <> 'refused');
ALTER TABLE campaign_requests DROP CONSTRAINT campaign_requests_seq_check;
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_seq_check CHECK (seq BETWEEN 1 AND 320);
ALTER TABLE campaign_findings DROP CONSTRAINT campaign_findings_request_seq_check;
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_request_seq_check CHECK (request_seq BETWEEN 1 AND 320);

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
     'The response came over HTTPS without the Strict-Transport-Security header, which tells browsers never to use plain HTTP for this host.'),
    ('object_access_crossed', 'SC-11', 'host-verified', 'high', 'Record of another account readable',
     'Test account B got a record that account A''s own list or profile shows and B''s does not, and that nobody gets without a sign-in. Any signed-in user may be able to read the records of others by their identifier. Check whether B is meant to see it.'),
    ('credential_not_checked', 'SC-12', 'host-verified', 'high', 'Credential not checked',
     'The endpoint refuses a request without a sign-in. It answered a credential that Airverse had changed, so that it is not valid, with the data it gives test account A. Anyone may be able to sign in with a credential they made up.'),
    ('secret_field_signed_in', 'SC-13', 'host-verified', 'medium', 'Password or key in a signed-in response',
     'The response to test account A holds a field named as a password, a password hash or a private key, with a value. No client needs it. The value is not stored.')
$$;
