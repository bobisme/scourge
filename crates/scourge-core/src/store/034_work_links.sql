-- Coarse work items in an external tracker (Bones) linked to a surface slice
-- or a finding (bn-2mgf, M3.6c, notes/plan.later.md §1.6, INV-29).
--
-- A link is operational metadata only: the slice or finding it names, the
-- external item's ID as given, and who linked it. It holds no copy of the
-- item's state, and no finding, lead, run or coverage read consults it, so
-- closing or deleting the item changes nothing in Scourge. Rows are
-- append-only.
CREATE TABLE work_links (
    id INTEGER PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements,
    -- A slice target is `K/N` (slice K of N); a finding target is a lead ID.
    target_kind TEXT NOT NULL CHECK (target_kind IN ('slice', 'finding')),
    target TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 256),
    item TEXT NOT NULL CHECK (length(item) BETWEEN 1 AND 512),
    linked_by TEXT NOT NULL CHECK (length(linked_by) BETWEEN 1 AND 4096),
    recorded_at TEXT NOT NULL CHECK (length(recorded_at) > 0)
) STRICT;

CREATE INDEX work_links_by_engagement ON work_links (engagement_id, id);

CREATE TRIGGER work_link_no_update
BEFORE UPDATE ON work_links
BEGIN
    SELECT RAISE(ABORT, 'a work link is immutable');
END;

CREATE TRIGGER work_link_no_delete
BEFORE DELETE ON work_links
BEGIN
    SELECT RAISE(ABORT, 'a work link is immutable');
END;
