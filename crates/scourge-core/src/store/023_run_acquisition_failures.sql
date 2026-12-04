-- Why a run's acquisition failed (bn-1hxx). A verify or retest whose
-- acquisition fails after the run was accepted leaves the run as it stood: its
-- steps, cleanup and capture handle say what happened, but not why the
-- verifier stopped. This row names the failure: the error variant path (such
-- as `Evidence.BackendTimeout`) and the error code the response carried.
--
-- The cause is identifiers only, never a payload value, so no secret, request
-- body or backend output can reach the run record through it. One row per
-- run, written by the verifier that held the run, and immutable.
CREATE TABLE run_acquisition_failures (
    run_id TEXT PRIMARY KEY REFERENCES runs,
    cause TEXT NOT NULL CHECK (
        length(cause) BETWEEN 1 AND 256
        AND cause GLOB '[A-Z]*'
        AND cause NOT GLOB '*[^A-Za-z0-9_.]*'
    ),
    code TEXT NOT NULL CHECK (
        length(code) BETWEEN 1 AND 64 AND code NOT GLOB '*[^A-Z_]*'
    ),
    recorded_at TEXT NOT NULL CHECK (length(recorded_at) > 0),
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;

CREATE TRIGGER run_acquisition_failure_no_update
BEFORE UPDATE ON run_acquisition_failures
BEGIN
    SELECT RAISE(ABORT, 'a run acquisition failure is immutable');
END;

CREATE TRIGGER run_acquisition_failure_no_delete
BEFORE DELETE ON run_acquisition_failures
BEGIN
    SELECT RAISE(ABORT, 'a run acquisition failure is immutable');
END;
