-- Slice 57: more checks for APIs — another website that may read an answer, an old version without the sign-in, a
-- session cookie without its flags, a personal answer that a shared cache may keep. Runs once, as the owner of the
-- database, inside one transaction.
--
-- - `campaign_requests.foreign_origin` (D-399): the request said that it came from another website. Which one is fixed
--   in code and is no value of this table. False for every row before, for any engine but the scanner, and for a
--   refused one.
-- - `campaign_finding_classes()` gains four classes, word for word the protocol's (a test compares them).

ALTER TABLE campaign_requests ADD COLUMN foreign_origin boolean NOT NULL DEFAULT false;
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_foreign_origin_sent
  CHECK (NOT foreign_origin OR outcome <> 'refused');
COMMENT ON COLUMN campaign_requests.foreign_origin IS
  'Whether the request said, in its Origin header, that it came from another website: the made-up one of the scanner.';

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
     'The response to test account A holds a field named as a password, a password hash or a private key, with a value. No client needs it. The value is not stored.'),
    ('cross_origin_readable', 'SC-14', 'host-verified', 'medium', 'Any website may read with the visitor''s cookies',
     'Asked as if by a script of a website that Airverse made up, the response allows that website to read it together with the visitor''s cookies. Where people sign in with a cookie that browsers send to other sites'' requests (SameSite=None), any page they visit can read what they see. An API that takes only tokens in a header is not at risk from it.'),
    ('old_version_open', 'SC-15', 'host-verified', 'high', 'Old version of the API without the sign-in',
     'The endpoint asks for a sign-in. The same address of an earlier version of the API answered a request without one with data. Check whether the earlier version is still meant to be there.'),
    ('session_cookie_unprotected', 'SC-16', 'host-verified', 'low', 'Session cookie without Secure or HttpOnly',
     'The response sets a cookie that is named like a session or a token without Secure, which keeps it off plain HTTP, or without HttpOnly, which keeps it from scripts of the page. Its value is not stored.'),
    ('personal_answer_cacheable', 'SC-17', 'host-verified', 'medium', 'Signed-in response open to shared caches',
     'Nobody gets this response without a sign-in, and it is marked as one that a cache which many people share may keep and give to others, or a request without a sign-in got it right after test account A. Other endpoints may do the same.')
$$;
