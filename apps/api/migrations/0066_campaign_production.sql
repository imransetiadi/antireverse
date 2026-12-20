-- Slice 27: a Campaign can be declared against a production system.
--
-- `staging_declared` was always true. It stays the creator's declaration, now true (a staging or test system) or false
-- (a production system, with a second typed phrase). Neither is verified technically.

DO $$
DECLARE c text;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
    WHERE conrelid = 'campaigns'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%staging_declared%'
  LOOP
    EXECUTE format('ALTER TABLE campaigns DROP CONSTRAINT %I', c);
  END LOOP;
END $$;
