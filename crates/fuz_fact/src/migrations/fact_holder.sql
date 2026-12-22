CREATE TABLE IF NOT EXISTS fact_holder (
  actor_id UUID NOT NULL REFERENCES actor(id) ON DELETE CASCADE,
  hash TEXT NOT NULL REFERENCES fact(hash) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (actor_id, hash)
);

CREATE INDEX IF NOT EXISTS idx_fact_holder_hash ON fact_holder(hash);
