-- Coverage cells that discovery adds, each with its reason (bn-2g4x, M3.2a,
-- notes/plan.later.md §1.2, docs/adr/coverage-cells.md).
--
-- A cell is a resource class, an operation and a principal pair (owner, and
-- an actor or no login). The engagement's declared properties and principals
-- give the bounded declared cells; they are computed on every read and never
-- stored. Only a cell that discovery adds beyond them is recorded here, and
-- only with a reason.
--
-- There is no state column, on purpose: a cell's state is derived on every
-- read from leads and runs, never set by hand. Rows are append-only: a second
-- discovery of the same cell adds a second reason.
CREATE TABLE coverage_cells (
    id INTEGER PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements,
    resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
    operation TEXT NOT NULL CHECK (operation IN ('read', 'write')),
    owner TEXT NOT NULL CHECK (length(owner) BETWEEN 1 AND 64),
    -- NULL is no login (unauthenticated).
    actor TEXT CHECK (actor IS NULL OR length(actor) BETWEEN 1 AND 64),
    reason TEXT NOT NULL CHECK (
        length(trim(reason, ' ' || char(9) || char(10) || char(11) || char(12) || char(13))) BETWEEN 1 AND 4096
    ),
    added_by TEXT NOT NULL CHECK (
        length(trim(added_by, ' ' || char(9) || char(10) || char(11) || char(12) || char(13))) BETWEEN 1 AND 4096
    ),
    recorded_at TEXT NOT NULL CHECK (length(recorded_at) > 0)
) STRICT;

CREATE INDEX coverage_cells_by_engagement ON coverage_cells (engagement_id, id);

CREATE TRIGGER coverage_cell_no_update
BEFORE UPDATE ON coverage_cells
BEGIN
    SELECT RAISE(ABORT, 'a coverage cell is immutable');
END;

CREATE TRIGGER coverage_cell_no_delete
BEFORE DELETE ON coverage_cells
BEGIN
    SELECT RAISE(ABORT, 'a coverage cell is immutable');
END;
