ALTER TABLE invite DROP CONSTRAINT IF EXISTS invite_created_by_fkey;
ALTER TABLE invite DROP CONSTRAINT IF EXISTS invite_claimed_by_fkey;
ALTER TABLE role_grant_offer DROP CONSTRAINT IF EXISTS role_grant_offer_resulting_role_grant_id_fkey;
