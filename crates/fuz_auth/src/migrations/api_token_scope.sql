ALTER TABLE api_token ADD COLUMN IF NOT EXISTS scope JSONB;

-- A token minted before the column keeps full authority, marked `grandfathered`.
UPDATE api_token
   SET scope = '{"version":1,"kind":"full","grandfathered":true}'::jsonb
 WHERE scope IS NULL;

ALTER TABLE api_token ALTER COLUMN scope SET NOT NULL;
