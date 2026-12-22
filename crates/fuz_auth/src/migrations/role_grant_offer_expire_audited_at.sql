ALTER TABLE role_grant_offer ADD COLUMN IF NOT EXISTS expire_audited_at TIMESTAMPTZ NULL;

CREATE INDEX IF NOT EXISTS role_grant_offer_expire_sweep
  ON role_grant_offer (expires_at)
  WHERE accepted_at IS NULL
    AND declined_at IS NULL
    AND retracted_at IS NULL
    AND superseded_at IS NULL
    AND expire_audited_at IS NULL;
