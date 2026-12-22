-- `created_by` is the owner. `updated_by` and `cell_grant.granted_by` are
-- provenance stamps with no foreign key: each keeps the id it was written with
-- after a purge.
CREATE TABLE IF NOT EXISTS cell (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  data JSONB NOT NULL,
  kind TEXT,
  visibility TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'public')),
  path TEXT,
  refs TEXT[],
  parent_id UUID REFERENCES cell(id) ON DELETE SET NULL,
  root_id UUID REFERENCES cell(id) ON DELETE SET NULL,
  revision INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ,
  deleted_at TIMESTAMPTZ,
  created_by UUID REFERENCES actor(id) ON DELETE SET NULL,
  updated_by UUID,
  CONSTRAINT cell_revision_nonnegative CHECK (revision >= 0)
);

CREATE INDEX IF NOT EXISTS idx_cell_active
  ON cell(created_at) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_cell_kind
  ON cell(kind) WHERE deleted_at IS NULL;
-- A soft-deleted cell's path is free for reuse.
CREATE UNIQUE INDEX IF NOT EXISTS idx_cell_path_unique
  ON cell(path) WHERE path IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_cell_refs
  ON cell USING gin(refs) WHERE refs IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_cell_created_by
  ON cell(created_by) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_cell_root
  ON cell(root_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_cell_parent
  ON cell(parent_id, created_at, id) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS cell_grant (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  cell_id UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  level TEXT NOT NULL CHECK (level IN ('viewer', 'editor')),
  actor_id UUID REFERENCES actor(id) ON DELETE CASCADE,
  role TEXT,
  scope_id UUID,
  granted_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (
    (actor_id IS NOT NULL AND role IS NULL AND scope_id IS NULL)
    OR (actor_id IS NULL AND role IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_cell_grant_cell ON cell_grant(cell_id);
CREATE INDEX IF NOT EXISTS idx_cell_grant_actor
  ON cell_grant(actor_id) WHERE actor_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_cell_grant_role_scope
  ON cell_grant(role, scope_id) WHERE role IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_cell_grant_unique_actor
  ON cell_grant(cell_id, actor_id) WHERE actor_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_cell_grant_unique_role_scope
  ON cell_grant(cell_id, role, scope_id) NULLS NOT DISTINCT
  WHERE role IS NOT NULL;

-- `COLLATE "C"`: `name` orders bytewise, whatever the database's locale.
CREATE TABLE IF NOT EXISTS cell_field (
  source_id UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  name TEXT COLLATE "C" NOT NULL,
  target_id UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (source_id, name)
);

CREATE INDEX IF NOT EXISTS idx_cell_field_target ON cell_field(target_id);

-- `COLLATE "C"`: `position` is a fractional index, which orders bytewise.
CREATE TABLE IF NOT EXISTS cell_member (
  list_id UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  position TEXT COLLATE "C" NOT NULL,
  member_id UUID NOT NULL REFERENCES cell(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (list_id, position)
);

CREATE INDEX IF NOT EXISTS idx_cell_member_member ON cell_member(member_id);
