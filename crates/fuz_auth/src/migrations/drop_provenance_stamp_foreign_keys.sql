ALTER TABLE actor DROP CONSTRAINT IF EXISTS actor_updated_by_fkey;
ALTER TABLE actor DROP CONSTRAINT IF EXISTS actor_deleted_by_fkey;
ALTER TABLE role_grant DROP CONSTRAINT IF EXISTS role_grant_granted_by_fkey;
ALTER TABLE role_grant DROP CONSTRAINT IF EXISTS role_grant_revoked_by_fkey;
ALTER TABLE role_grant DROP CONSTRAINT IF EXISTS role_grant_source_offer_id_fkey;
