-- Fails on a stored username with an uppercase letter: lowercase those rows and
-- migrate again.
--
-- `ADD CONSTRAINT` has no `IF NOT EXISTS`: the handler makes a re-run a no-op.
DO $$ BEGIN
  ALTER TABLE account
    ADD CONSTRAINT account_username_lowercase
    CHECK (username = lower(username));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
