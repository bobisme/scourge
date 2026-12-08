-- A verified lead's reproduction (bn-23m6, docs/adr/verified-reproduction.md).
-- The final round of a verify run does not remove its primary object in step
-- C. The object is held so a third party can replay the finding. Its
-- run_cleanup row stays owed and untouched, with ownership established by the
-- plant's own response (INV-40). This table carries the hold beside it:
--
-- * the exact removal and confirming-read URLs and the owner session, fixed
--   when the object is held, so a release never derives them again;
-- * the exposure: the object key, read route, reader role and planted values.
--   It is written only after the run's record is published and its finding is
--   verified, never before;
-- * releasable: set when a reproduction report that cites the object is
--   written. Only the operator's release sends the removal;
-- * the release: the run that removed the object and its outcome. The row is
--   in_flight before the removal is sent, so a killed release leaves a named
--   obligation that engagement close lists (INV-19).
CREATE TABLE run_held_reproduction (
    run_id TEXT NOT NULL REFERENCES runs,
    round TEXT NOT NULL CHECK (
        length(round) > 0 AND round NOT GLOB '*[^0-9]*' AND
        CAST(round AS INTEGER) > 0 AND round = CAST(CAST(round AS INTEGER) AS TEXT)
    ),
    object TEXT NOT NULL CHECK (object = 'primary'),
    session TEXT NOT NULL CHECK (length(session) BETWEEN 1 AND 64),
    removal_url TEXT NOT NULL CHECK (removal_url LIKE 'http://%' OR removal_url LIKE 'https://%'),
    read_url TEXT NOT NULL CHECK (read_url LIKE 'http://%' OR read_url LIKE 'https://%'),
    exposure TEXT CHECK (exposure IS NULL OR json_type(exposure) = 'object'),
    releasable INTEGER NOT NULL DEFAULT 0 CHECK (releasable IN (0, 1)),
    release_run TEXT REFERENCES runs,
    outcome TEXT NOT NULL CHECK (outcome IN ('owed', 'in_flight', 'complete', 'failed', 'unknown')),
    response_status INTEGER CHECK (response_status IS NULL OR response_status BETWEEN 100 AND 599),
    confirm_status INTEGER CHECK (confirm_status IS NULL OR confirm_status BETWEEN 100 AND 599),
    PRIMARY KEY (run_id, round, object),
    FOREIGN KEY (run_id, round, object) REFERENCES run_cleanup (run_id, round, object),
    CHECK ((outcome = 'owed') = (release_run IS NULL))
) STRICT;

-- A hold begins owed, for an object whose creation this run established and
-- whose removal it has not started.
CREATE TRIGGER run_held_reproduction_begin
BEFORE INSERT ON run_held_reproduction
WHEN NEW.outcome IS NOT 'owed' OR NEW.exposure IS NOT NULL OR NEW.releasable IS NOT 0
  OR NOT EXISTS (
    SELECT 1 FROM run_cleanup AS cleanup
    WHERE cleanup.run_id = NEW.run_id AND cleanup.round = NEW.round
      AND cleanup.object = NEW.object AND cleanup.ownership = 'established'
      AND cleanup.outcome = 'owed' AND cleanup.cleanup_step IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'run_held_reproduction must begin as an established, owed object');
END;

CREATE TRIGGER run_held_reproduction_no_replace
BEFORE INSERT ON run_held_reproduction
WHEN EXISTS (
    SELECT 1 FROM run_held_reproduction AS stored
    WHERE stored.run_id = NEW.run_id AND stored.round = NEW.round AND stored.object = NEW.object
)
BEGIN
    SELECT RAISE(ABORT, 'run_held_reproduction replacement is forbidden');
END;

CREATE TRIGGER run_held_reproduction_no_delete
BEFORE DELETE ON run_held_reproduction
BEGIN
    SELECT RAISE(ABORT, 'run_held_reproduction deletion is forbidden');
END;

-- The removal is fixed; the exposure is written once; releasable never
-- returns to 0. The outcome only moves owed -> in_flight -> complete |
-- failed | unknown. A failed removal (the target refused it) may be released
-- again by a new release run; complete and unknown are final.
CREATE TRIGGER run_held_reproduction_monotonic
BEFORE UPDATE ON run_held_reproduction
WHEN OLD.run_id IS NOT NEW.run_id
  OR OLD.round IS NOT NEW.round
  OR OLD.object IS NOT NEW.object
  OR OLD.session IS NOT NEW.session
  OR OLD.removal_url IS NOT NEW.removal_url
  OR OLD.read_url IS NOT NEW.read_url
  OR NOT (OLD.exposure IS NULL OR OLD.exposure IS NEW.exposure)
  OR NEW.releasable < OLD.releasable
  OR NOT (OLD.release_run IS NULL OR OLD.release_run IS NEW.release_run OR
          (OLD.outcome = 'failed' AND NEW.outcome = 'in_flight'))
  OR NOT (OLD.outcome = NEW.outcome OR
          (OLD.outcome IN ('owed', 'failed') AND NEW.outcome = 'in_flight') OR
          (OLD.outcome = 'in_flight' AND NEW.outcome IN ('complete', 'failed', 'unknown')))
  OR (OLD.outcome IN ('complete', 'unknown') AND
      (OLD.response_status IS NOT NEW.response_status OR
       OLD.confirm_status IS NOT NEW.confirm_status))
BEGIN
    SELECT RAISE(ABORT, 'run_held_reproduction is not monotonic');
END;
