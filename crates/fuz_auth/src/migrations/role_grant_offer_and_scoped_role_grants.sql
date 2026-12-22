CREATE TABLE IF NOT EXISTS role_grant_offer (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  from_actor_id UUID NOT NULL REFERENCES actor(id) ON DELETE CASCADE,
  to_account_id UUID NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  to_actor_id UUID NULL REFERENCES actor(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  scope_kind TEXT NULL,
  scope_id UUID NULL,
  message TEXT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ NULL,
  declined_at TIMESTAMPTZ NULL,
  decline_reason TEXT NULL,
  retracted_at TIMESTAMPTZ NULL,
  superseded_at TIMESTAMPTZ NULL,
  resulting_role_grant_id UUID NULL REFERENCES role_grant(id) ON DELETE SET NULL,
  CONSTRAINT role_grant_offer_single_terminal CHECK (
    (accepted_at IS NOT NULL)::int
    + (declined_at IS NOT NULL)::int
    + (retracted_at IS NOT NULL)::int
    + (superseded_at IS NOT NULL)::int
    <= 1
  ),
  CONSTRAINT role_grant_offer_role_grant_iff_accepted CHECK (
    (accepted_at IS NOT NULL) = (resulting_role_grant_id IS NOT NULL)
  ),
  CONSTRAINT role_grant_offer_reason_iff_declined CHECK (
    decline_reason IS NULL OR declined_at IS NOT NULL
  ),
  CONSTRAINT role_grant_offer_scope_kind_paired CHECK (
    (scope_kind IS NULL) = (scope_id IS NULL)
  )
);

-- A unique index holds NULLs distinct, so a NULL scope indexes as a sentinel.
CREATE UNIQUE INDEX IF NOT EXISTS role_grant_offer_pending_unique
  ON role_grant_offer (
    to_account_id,
    role,
    COALESCE(scope_kind, 'GLOBAL'),
    COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid),
    from_actor_id
  )
  WHERE accepted_at IS NULL
    AND declined_at IS NULL
    AND retracted_at IS NULL
    AND superseded_at IS NULL;

CREATE INDEX IF NOT EXISTS role_grant_offer_inbox
  ON role_grant_offer (to_account_id, expires_at)
  WHERE accepted_at IS NULL
    AND declined_at IS NULL
    AND retracted_at IS NULL
    AND superseded_at IS NULL;

ALTER TABLE role_grant ADD COLUMN IF NOT EXISTS scope_id UUID NULL;
ALTER TABLE role_grant ADD COLUMN IF NOT EXISTS scope_kind TEXT NULL;
ALTER TABLE role_grant ADD COLUMN IF NOT EXISTS source_offer_id UUID NULL
  REFERENCES role_grant_offer(id) ON DELETE SET NULL;
ALTER TABLE role_grant ADD COLUMN IF NOT EXISTS revoked_reason TEXT NULL;

-- `ADD CONSTRAINT` has no `IF NOT EXISTS`: the handler makes a re-run a no-op.
DO $$ BEGIN
  ALTER TABLE role_grant
    ADD CONSTRAINT role_grant_scope_kind_paired
    CHECK ((scope_kind IS NULL) = (scope_id IS NULL));
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

-- The unscoped unique index gives way to a scoped one.
DROP INDEX IF EXISTS role_grant_actor_role_active_unique;
DROP INDEX IF EXISTS role_grant_actor_role_scope_active_unique;

CREATE UNIQUE INDEX IF NOT EXISTS role_grant_actor_role_scope_active_unique
  ON role_grant (
    actor_id,
    role,
    COALESCE(scope_kind, 'GLOBAL'),
    COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid)
  )
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS role_grant_scope_active
  ON role_grant (actor_id, role, scope_id)
  WHERE revoked_at IS NULL;
