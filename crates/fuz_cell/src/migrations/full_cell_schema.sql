-- Cell content-primitive schema (no-hub). Mirrors fuz_app's
-- db/cell_ddl.ts. `path` is the sole namespace axis, globally unique on
-- active rows. FKs into `actor` (created by the fuz_auth namespace, which
-- runs first). The full cell-layer surface ships in this one migration,
-- matching the TS twin's schema snapshot.
--
-- The provenance stamps `cell.updated_by` and `cell_grant.granted_by` carry
-- no FK, as fuz_auth's stamps carry none: nothing authorizes on them, so they
-- keep the id they were written with after a purge, and neither a purge's
-- cascade nor a stamp write waits on the other. `cell.created_by` keeps its FK
-- (`ON DELETE SET NULL`): it is the owner the edit and manage predicates read.

CREATE TYPE cell_visibility AS ENUM ('private', 'public');

CREATE TABLE cell (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  data        JSONB NOT NULL,
  kind        TEXT,
  visibility  cell_visibility NOT NULL DEFAULT 'private',
  path        TEXT,
  refs        TEXT[],
  parent_id   UUID REFERENCES cell(id) ON DELETE SET NULL,
  root_id     UUID REFERENCES cell(id) ON DELETE SET NULL,
  review_state TEXT,
  revision    INTEGER NOT NULL DEFAULT 0,
  policy      JSONB,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ,
  deleted_at  TIMESTAMPTZ,
  created_by  UUID REFERENCES actor(id) ON DELETE SET NULL,
  updated_by  UUID,
  -- A contribution policy is a root's alone, and always a JSON object
  -- (`@> '{}'` holds for an object and nothing else; the TS twin runs on
  -- pglet, which has no `jsonb_typeof`).
  CHECK (policy IS NULL OR (parent_id IS NULL AND policy @> '{}'::jsonb)),
  -- The review marker: unreviewed (`NULL`) or one of the three.
  -- `revision` counts the content writes applied to the cell.
  CONSTRAINT cell_review_state_known
    CHECK (review_state IS NULL OR review_state IN ('pending', 'admitted', 'rejected')),
  CONSTRAINT cell_revision_nonnegative CHECK (revision >= 0)
);

CREATE INDEX        idx_cell_active      ON cell(created_at) WHERE deleted_at IS NULL;
CREATE INDEX        idx_cell_kind        ON cell (kind) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX idx_cell_path_unique ON cell(path)       WHERE path IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX        idx_cell_data        ON cell USING gin(data) WHERE deleted_at IS NULL;
CREATE INDEX        idx_cell_refs        ON cell USING gin(refs) WHERE refs IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX        idx_cell_created_by  ON cell(created_by) WHERE deleted_at IS NULL;
-- Directory tree: flat-subtree feed/scope queries by governing root.
CREATE INDEX        idx_cell_root        ON cell(root_id) WHERE deleted_at IS NULL;
-- Review queue: pending contributions per governing root.
CREATE INDEX        idx_cell_review_pending ON cell(root_id) WHERE review_state = 'pending';

-- Resource-side ACL. Written by the grant verbs (fuz_cell_actions) and read
-- by the view / edit predicates' grant branch (cell_authz).
CREATE TABLE cell_grant (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cell_id     UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  level       TEXT NOT NULL CHECK (level IN ('viewer', 'editor')),
  actor_id    UUID REFERENCES actor(id) ON DELETE CASCADE,
  role        TEXT,
  scope_id    UUID,
  granted_by  UUID,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((actor_id IS NOT NULL AND role IS NULL AND scope_id IS NULL)
      OR (actor_id IS NULL AND role IS NOT NULL))
);
CREATE INDEX        idx_cell_grant_cell             ON cell_grant(cell_id);
CREATE INDEX        idx_cell_grant_actor            ON cell_grant(actor_id) WHERE actor_id IS NOT NULL;
CREATE INDEX        idx_cell_grant_role_scope       ON cell_grant(role, scope_id) WHERE role IS NOT NULL;
CREATE UNIQUE INDEX idx_cell_grant_unique_actor     ON cell_grant(cell_id, actor_id) WHERE actor_id IS NOT NULL;
CREATE UNIQUE INDEX idx_cell_grant_unique_role_scope ON cell_grant(cell_id, role, scope_id) NULLS NOT DISTINCT WHERE role IS NOT NULL;

CREATE TABLE cell_field (
  source_id  UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  target_id  UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (source_id, name)
);
CREATE INDEX idx_cell_field_target ON cell_field(target_id);

CREATE TABLE cell_item (
  parent_id  UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  position   TEXT NOT NULL,
  child_id   UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (parent_id, position)
);
CREATE INDEX idx_cell_item_parent_position ON cell_item(parent_id, position);
CREATE INDEX idx_cell_item_child           ON cell_item(child_id);

-- A content write staged for review against an admitted contribution: the
-- ops its author wrote, held until the governing root's reviewer admits them
-- (replayed on the cell) or rejects them, or the author withdraws. One open
-- proposal per author per cell; `root_id` is the cell's governing root, copied
-- at open, for the review queue. `created_by` is the authoring actor, a
-- provenance stamp with no FK, as `decided_by` is: a purge of the author
-- leaves the proposal and its decisions standing (an admit then refuses
-- `cell_proposal_author_forbidden`), and takes no lock here that a staging
-- write could meet. `revision` counts the amends; `ops` is a JSON array.
CREATE TABLE cell_proposal (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cell_id        UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  root_id        UUID NOT NULL,
  created_by     UUID NOT NULL,
  base_revision  INTEGER NOT NULL,
  revision       INTEGER NOT NULL DEFAULT 0,
  ops            JSONB NOT NULL,
  state          TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at     TIMESTAMPTZ,
  CONSTRAINT cell_proposal_state_known
    CHECK (state IN ('open', 'applied', 'rejected', 'withdrawn')),
  CONSTRAINT cell_proposal_base_revision_nonnegative CHECK (base_revision >= 0),
  CONSTRAINT cell_proposal_revision_nonnegative CHECK (revision >= 0),
  -- `@> '[]'` holds for an array and nothing else (pglet has no `jsonb_typeof`)
  CONSTRAINT cell_proposal_ops_array CHECK (ops @> '[]'::jsonb)
);
CREATE UNIQUE INDEX idx_cell_proposal_open_unique ON cell_proposal(cell_id, created_by) WHERE state = 'open';
CREATE INDEX        idx_cell_proposal_open_root   ON cell_proposal(root_id, created_at) WHERE state = 'open';
CREATE INDEX        idx_cell_proposal_cell        ON cell_proposal(cell_id);
CREATE INDEX        idx_cell_proposal_created_by  ON cell_proposal(created_by);

-- Append-only record of review decisions: on a contribution's own create
-- review (`proposal_id` NULL) or on one of its proposals. `decided_revision`
-- is the cell's `revision` for a create decision, the proposal's `revision`
-- for a proposal decision. `decided_by` is a provenance stamp with no FK, as
-- `cell.updated_by` is: a purge of the reviewer leaves the record standing.
-- `reason` is bounded at 2000 characters (`length`, code points): the
-- wire bound is 2000 UTF-16 code units, never fewer code points, so every
-- reason the verbs accept passes and the CHECK backstops a direct write.
CREATE TABLE cell_review_decision (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cell_id           UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  proposal_id       UUID REFERENCES cell_proposal(id) ON DELETE CASCADE,
  decided_by        UUID NOT NULL,
  verdict           TEXT NOT NULL,
  reason            TEXT,
  decided_revision  INTEGER NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT cell_review_decision_verdict_known CHECK (verdict IN ('admit', 'reject')),
  CONSTRAINT cell_review_decision_revision_nonnegative CHECK (decided_revision >= 0),
  CONSTRAINT cell_review_decision_reason_length
    CHECK (reason IS NULL OR length(reason) <= 2000)
);
CREATE INDEX idx_cell_review_decision_cell     ON cell_review_decision(cell_id, created_at);
CREATE INDEX idx_cell_review_decision_proposal ON cell_review_decision(proposal_id) WHERE proposal_id IS NOT NULL;
