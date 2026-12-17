-- Slice 24a, follow-up: daily caps on sign-in codes per address and per client network. Before this, the only daily
-- cap was the service's (`AR_AUTH_CODES_PER_DAY`), which one client could spend for everyone by asking codes for many
-- addresses. Each code now records the network it was asked from, as a prefix only (IPv4 /24, IPv6 /48, or 'unknown'
-- when the API saw no address): never a full address (D-025). Rows are removed after a day, as before.
ALTER TABLE email_codes ADD COLUMN client text
  CHECK (client IS NULL OR client = 'unknown' OR client ~ '^[0-9a-f.:]{1,40}/(24|48)$');
CREATE INDEX email_codes_by_client ON email_codes (client, created_at);

-- The six-argument function of 0050 stays, so that the code before this migration still runs on this schema (expand,
-- then contract later: OPERATION §5); its codes record no client and count toward no client network's cap.

-- Issues a code for an address asked from a client network: 'issued', or which cap refused it, checked in this order:
-- 'address-daily-limit' (`p_per_address_per_day` to this address in the last day), 'address-limit' (`p_per_address`
-- codes to this address in the last hour; after the daily one, so that a refusal names the longer wait when both
-- are full), 'client-limit' (`p_per_client_per_day` asked from this
-- network in the last day, whatever the address) and 'daily-limit' (`p_per_day` in the last day across every
-- address). A refused request records nothing. Issuing spends the address's earlier unused codes and removes rows
-- older than a day.
CREATE FUNCTION auth_code_issue(p_email text, p_code_hash text, p_now timestamptz, p_ttl_seconds integer,
  p_per_address integer, p_per_day integer, p_client text, p_per_address_per_day integer,
  p_per_client_per_day integer)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  DELETE FROM public.email_codes WHERE created_at < p_now - interval '1 day';
  IF (SELECT count(*) FROM public.email_codes
      WHERE email = p_email AND created_at > p_now - interval '1 day') >= p_per_address_per_day THEN
    RETURN 'address-daily-limit';
  END IF;
  IF (SELECT count(*) FROM public.email_codes
      WHERE email = p_email AND created_at > p_now - interval '1 hour') >= p_per_address THEN
    RETURN 'address-limit';
  END IF;
  IF (SELECT count(*) FROM public.email_codes
      WHERE client = p_client AND created_at > p_now - interval '1 day') >= p_per_client_per_day THEN
    RETURN 'client-limit';
  END IF;
  IF (SELECT count(*) FROM public.email_codes WHERE created_at > p_now - interval '1 day') >= p_per_day THEN
    RETURN 'daily-limit';
  END IF;
  UPDATE public.email_codes SET used_at = p_now WHERE email = p_email AND used_at IS NULL;
  INSERT INTO public.email_codes (email, code_hash, created_at, expires_at, client)
  VALUES (p_email, p_code_hash, p_now, p_now + make_interval(secs => p_ttl_seconds), p_client);
  RETURN 'issued';
END
$$;
REVOKE ALL ON FUNCTION auth_code_issue(text, text, timestamptz, integer, integer, integer, text, integer, integer)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_code_issue(text, text, timestamptz, integer, integer, integer, text, integer, integer)
  TO ar_app;
