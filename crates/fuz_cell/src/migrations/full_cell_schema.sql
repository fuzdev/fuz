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

CREATE TABLE cell (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  data        JSONB NOT NULL,
  kind        TEXT,
  visibility  TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'public')),
  path        TEXT,
  refs        TEXT[],
  parent_id   UUID REFERENCES cell(id) ON DELETE SET NULL,
  root_id     UUID REFERENCES cell(id) ON DELETE SET NULL,
  revision    INTEGER NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ,
  deleted_at  TIMESTAMPTZ,
  created_by  UUID REFERENCES actor(id) ON DELETE SET NULL,
  updated_by  UUID,
  -- `revision` counts the content writes applied to the cell.
  CONSTRAINT cell_revision_nonnegative CHECK (revision >= 0)
);

CREATE INDEX        idx_cell_active      ON cell(created_at) WHERE deleted_at IS NULL;
CREATE INDEX        idx_cell_kind        ON cell (kind) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX idx_cell_path_unique ON cell(path)       WHERE path IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX        idx_cell_refs        ON cell USING gin(refs) WHERE refs IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX        idx_cell_created_by  ON cell(created_by) WHERE deleted_at IS NULL;
-- Directory tree: flat-subtree feed/scope queries by governing root.
CREATE INDEX        idx_cell_root        ON cell(root_id) WHERE deleted_at IS NULL;
-- A container's children, paged in creation order.
CREATE INDEX        idx_cell_parent      ON cell(parent_id, created_at, id) WHERE deleted_at IS NULL;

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

-- `name` orders bytewise (`COLLATE "C"`), so the primary key serves the
-- forward list's order.
CREATE TABLE cell_field (
  source_id  UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  name       TEXT COLLATE "C" NOT NULL,
  target_id  UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (source_id, name)
);
CREATE INDEX idx_cell_field_target ON cell_field(target_id);

-- `position` is a fractional index, so it orders bytewise (`COLLATE "C"`),
-- where a database's locale (`en_US.UTF-8`) sorts `a` before `B`; the primary
-- key serves the forward list's order.
CREATE TABLE cell_member (
  list_id    UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  position   TEXT COLLATE "C" NOT NULL,
  member_id  UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (list_id, position)
);
CREATE INDEX idx_cell_member_member ON cell_member(member_id);
