-- Per-object cleanup obligations for `engagement check` runs (INV-19,
-- INV-40). run_cleanup binds every row to verify's frozen round grammar: a
-- numeric round, a P or P2 plant step, a round*12 C step and C.primary or
-- C.control flows. A check records no RunSteps, and SQLite cannot relax those
-- CHECK constraints without rebuilding run_cleanup and every trigger on it
-- and on run_steps. A check plant is therefore recorded here, beside
-- run_cleanup, with its ownership and outcome vocabulary and its append-only
-- rules. The row is written before the plant is sent, names the object once
-- the plant's response establishes it, and is in_flight before its remove is
-- sent, so a check killed at any point leaves a durable obligation.
CREATE TABLE run_check_cleanup (
    run_id TEXT NOT NULL REFERENCES runs,
    property TEXT NOT NULL CHECK (
        length(property) BETWEEN 1 AND 64 AND property NOT GLOB '*[^a-z0-9_]*'
    ),
    object_id TEXT CHECK (
        object_id IS NULL OR
        (length(object_id) BETWEEN 1 AND 256 AND object_id NOT GLOB '*[^A-Za-z0-9_-]*')
    ),
    ownership TEXT NOT NULL CHECK (ownership IN ('pending', 'established', 'not_created', 'unknown')),
    outcome TEXT NOT NULL CHECK (outcome IN ('owed', 'in_flight', 'not_required', 'complete', 'failed', 'unknown')),
    PRIMARY KEY (run_id, property),
    CHECK ((ownership = 'established') = (object_id IS NOT NULL)),
    CHECK ((ownership IN ('pending', 'unknown') AND outcome = 'owed') OR
           (ownership = 'not_created' AND outcome = 'not_required') OR
           (ownership = 'established' AND outcome IN ('owed', 'in_flight', 'complete', 'failed', 'unknown')))
) STRICT;

-- An obligation begins as the pre-plant intent of a running check.
CREATE TRIGGER run_check_cleanup_intent
BEFORE INSERT ON run_check_cleanup
WHEN NEW.ownership IS NOT 'pending' OR NEW.outcome IS NOT 'owed' OR NOT EXISTS (
    SELECT 1 FROM runs r
    JOIN request_keys q ON q.run_id = r.id AND q.key = r.request_key
    WHERE r.id = NEW.run_id AND r.state = 'running' AND q.command = 'engagement check'
)
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup must begin as a running check''s plant intent');
END;

-- INSERT OR REPLACE would delete and recreate the authority ledger.
CREATE TRIGGER run_check_cleanup_no_replace
BEFORE INSERT ON run_check_cleanup
WHEN EXISTS (
    SELECT 1 FROM run_check_cleanup AS stored
    WHERE stored.run_id = NEW.run_id AND stored.property = NEW.property
)
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup replacement is forbidden');
END;

CREATE TRIGGER run_check_cleanup_no_delete
BEFORE DELETE ON run_check_cleanup
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup deletion is forbidden');
END;

-- The same monotonic ownership and outcome transitions as run_cleanup.
CREATE TRIGGER run_check_cleanup_monotonic
BEFORE UPDATE ON run_check_cleanup
WHEN OLD.run_id IS NOT NEW.run_id
  OR OLD.property IS NOT NEW.property
  OR NOT (OLD.object_id IS NULL OR OLD.object_id IS NEW.object_id)
  OR NOT (OLD.ownership = NEW.ownership OR
          (OLD.ownership = 'pending' AND
           NEW.ownership IN ('established', 'not_created', 'unknown')))
  OR NOT (OLD.outcome = NEW.outcome OR
          (OLD.outcome = 'owed' AND NEW.outcome IN ('in_flight', 'not_required')) OR
          (OLD.outcome = 'in_flight' AND NEW.outcome IN ('complete', 'failed', 'unknown')))
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup evidence is not monotonic');
END;

-- The operator's close of an engagement, with every unresolved cleanup
-- obligation they accepted by name (INV-19). A close is immutable.
CREATE TABLE engagement_closures (
    engagement_id TEXT PRIMARY KEY REFERENCES engagements (id),
    accepted TEXT NOT NULL CHECK (json_type(accepted) = 'array')
) STRICT;

CREATE TRIGGER engagement_closures_immutable_update
BEFORE UPDATE ON engagement_closures
BEGIN
    SELECT RAISE(ABORT, 'engagement close is immutable');
END;

CREATE TRIGGER engagement_closures_immutable_delete
BEFORE DELETE ON engagement_closures
BEGIN
    SELECT RAISE(ABORT, 'engagement close is immutable');
END;
