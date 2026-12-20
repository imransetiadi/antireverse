-- Slice 26g: an admin key can be made for one App.
--
-- Until now `app_id` and `environment` were set together, for a Shield key only. An admin key may now carry an App and
-- no Environment: it then acts like a Member with an admin grant on that App (the App-keyed routes of slices 26c to
-- 26f) and reaches nothing else. A key made before has none and keeps its reach over the Organization.

DO $$
DECLARE c text;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
    WHERE conrelid = 'api_keys'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%shield%'
  LOOP
    EXECUTE format('ALTER TABLE api_keys DROP CONSTRAINT %I', c);
  END LOOP;
END $$;

ALTER TABLE api_keys ADD CONSTRAINT api_keys_scope_check CHECK (
  (kind = 'shield' AND app_id IS NOT NULL AND environment IS NOT NULL)
  OR (kind = 'admin' AND environment IS NULL)
);
