-- A capture finalize killed after Investigation sealed the handle (bn-1qtz).
-- The handle is sealed and its finalization is not committed: Investigation
-- keeps the staging and accepts only the identical sealing request. The first
-- reconcile of such a run resends that request and records the outcome:
--
--   finished  the verifier's complete finalize was committed by the resend
--   sealed    the resend failed; the handle stays sealed, nothing published
--
-- (A resent interrupted finalize is recorded as 'interrupted', as before.)
-- Once the resend commits, reconcile removes the capture-import_*.tmp
-- leftovers the killed import wrote under Investigation's state/tmp and
-- records how many it removed, their total size, and how many held the
-- bytes of one of this capture's items. All three are null when nothing was
-- removed under a finished finalize's authority.
--
-- SQLite cannot change a column CHECK, so the table is rebuilt with its rows
-- and its immutability triggers. No table refers to it.
DROP TRIGGER run_recovery_query_no_update;
DROP TRIGGER run_recovery_query_no_delete;
ALTER TABLE run_recovery_queries RENAME TO run_recovery_queries_before_sealed;
CREATE TABLE run_recovery_queries (
    run_id TEXT PRIMARY KEY REFERENCES runs,
    observed_at TEXT NOT NULL CHECK (length(observed_at) > 0),
    units_left INTEGER CHECK (units_left IS NULL OR units_left >= 0),
    live_jobs TEXT CHECK (live_jobs IS NULL OR json_type(live_jobs) = 'array'),
    capture TEXT NOT NULL CHECK (
        capture IN ('none', 'open', 'finalized', 'interrupted', 'finished', 'sealed')
    ),
    originals_linked INTEGER NOT NULL CHECK (originals_linked >= 0),
    leftovers_removed INTEGER CHECK (leftovers_removed IS NULL OR leftovers_removed >= 0),
    leftovers_bytes INTEGER CHECK (leftovers_bytes IS NULL OR leftovers_bytes >= 0),
    leftovers_of_capture INTEGER CHECK (
        leftovers_of_capture IS NULL OR leftovers_of_capture BETWEEN 0 AND leftovers_removed
    ),
    CHECK (
        (leftovers_removed IS NULL) = (leftovers_bytes IS NULL)
        AND (leftovers_removed IS NULL) = (leftovers_of_capture IS NULL)
    ),
    CHECK (leftovers_removed IS NULL OR capture IN ('finished', 'interrupted'))
) STRICT;
INSERT INTO run_recovery_queries
    (run_id, observed_at, units_left, live_jobs, capture, originals_linked)
SELECT run_id, observed_at, units_left, live_jobs, capture, originals_linked
FROM run_recovery_queries_before_sealed;
DROP TABLE run_recovery_queries_before_sealed;

CREATE TRIGGER run_recovery_query_no_update
BEFORE UPDATE ON run_recovery_queries
BEGIN
    SELECT RAISE(ABORT, 'a recovery query is immutable');
END;

CREATE TRIGGER run_recovery_query_no_delete
BEFORE DELETE ON run_recovery_queries
BEGIN
    SELECT RAISE(ABORT, 'a recovery query is immutable');
END;
