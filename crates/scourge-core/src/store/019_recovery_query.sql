-- What `run reconcile` read from the bound instrument and the run's own
-- Investigation capture when it first reconciled an interrupted run (plan
-- §7.5: query the job, record units_left when readable, finalize with what
-- was captured). Nothing here is a charge or an outcome: units_left is the
-- pass-wide count the instrument reported at that moment, and a later reading
-- never replaces it, so no refund is ever assumed (F-13). A null reading is
-- unreadable, not zero.
CREATE TABLE run_recovery_queries (
    run_id TEXT PRIMARY KEY REFERENCES runs,
    observed_at TEXT NOT NULL CHECK (length(observed_at) > 0),
    units_left INTEGER CHECK (units_left IS NULL OR units_left >= 0),
    live_jobs TEXT CHECK (live_jobs IS NULL OR json_type(live_jobs) = 'array'),
    capture TEXT NOT NULL CHECK (capture IN ('none', 'open', 'finalized', 'interrupted')),
    originals_linked INTEGER NOT NULL CHECK (originals_linked >= 0)
) STRICT;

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
