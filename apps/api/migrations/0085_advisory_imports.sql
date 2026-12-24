-- Slice 65: the imports of the advisories (0014). Runs once, as the owner of the database, like 0001_init.sql.

-- One row per import that finished, written in the transaction that stored its advisories. The API looks for one that
-- it has not compared with the inventories yet, takes it for a while (`claimed_until`) and marks it when it is done: an
-- API that ends in between leaves it to the next one. Global, as the advisories are: no tenant column. Only the owner
-- reads and writes it; the request role asks `advisories_loaded_at()`.
CREATE TABLE advisory_imports (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finished_at timestamptz NOT NULL,
  -- Advisories the source held and that are wanted; how many of them were new or had changed; how many records were
  -- left out (not an advisory, too large, or of a kind that is not imported).
  received integer NOT NULL CHECK (received > 0),
  stored integer NOT NULL CHECK (stored BETWEEN 0 AND received),
  left_out integer NOT NULL CHECK (left_out >= 0),
  claimed_until timestamptz,
  -- When every Organization had its turn, and the ids of those whose turn failed: they are compared again until none is
  -- left.
  compared_at timestamptz,
  failed text[] NOT NULL DEFAULT '{}'
);

-- When the list was imported that the Findings of the Organization that asks were made from (without one: of anybody);
-- null when there is none. The newest import, not the newest date: a clock may have been wrong.
CREATE FUNCTION advisories_loaded_at()
RETURNS timestamptz
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
AS $$
  SELECT i.finished_at FROM public.advisory_imports i
  WHERE i.compared_at IS NOT NULL AND NOT (COALESCE(current_setting('app.tenant_id', true), '') = ANY (i.failed))
  ORDER BY i.id DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION advisories_loaded_at() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION advisories_loaded_at() TO ar_app;

-- What was imported before this table was: compared at once by the command of that time.
INSERT INTO advisory_imports (finished_at, received, stored, left_out, compared_at)
  SELECT max(synced_at), count(*), count(*), 0, max(synced_at) FROM advisories HAVING count(*) > 0;
