-- A live `engagement check` removal answered with a 2xx other than 204 is
-- complete only when its owner read answered 404 or 410, as a verify round's
-- is since migration 27 (bn-37lp). run_check_cleanup recorded neither the
-- removal's status nor the read's, so the store could not check either
-- (bn-2pfw). Each is recorded here, with the same rules as run_cleanup.
--
-- response_status is the removal's own answer and confirm_status is the
-- confirming read's. Each is written once, with the outcome that settles the
-- row, and never changes. confirm_status is present only on a row whose
-- removal answered a 2xx other than 204 and whose read settled it as
-- complete or unknown.
--
-- Rows written before this migration have neither status. A legacy row that
-- is already complete stays valid; any write that makes a removal complete,
-- or that records a status on a complete row, must carry a 204 removal with
-- no read, or a 2xx removal with a 404 or 410 read.
--
-- The release of a held reproduction (bn-23m6) has the same delete-plus-read
-- pattern and kept both statuses (migration 28) but did not check them. The
-- same rule now holds for it.

ALTER TABLE run_check_cleanup ADD COLUMN response_status TEXT CHECK (
    response_status IS NULL OR
    (length(response_status) = 3 AND response_status NOT GLOB '*[^0-9]*' AND
     CAST(response_status AS INTEGER) BETWEEN 100 AND 599)
);

ALTER TABLE run_check_cleanup ADD COLUMN confirm_status TEXT CHECK (
    confirm_status IS NULL OR COALESCE(
        (length(confirm_status) = 3 AND confirm_status NOT GLOB '*[^0-9]*' AND
         CAST(confirm_status AS INTEGER) BETWEEN 100 AND 599 AND
         outcome IN ('complete', 'unknown') AND
         CAST(response_status AS INTEGER) BETWEEN 200 AND 299 AND
         response_status != '204'), 0)
);

CREATE TRIGGER run_check_cleanup_status_insert
BEFORE INSERT ON run_check_cleanup
WHEN NEW.response_status IS NOT NULL OR NEW.confirm_status IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup begins without a removal status');
END;

CREATE TRIGGER run_check_cleanup_status_update
BEFORE UPDATE ON run_check_cleanup
WHEN (OLD.response_status IS NOT NULL AND OLD.response_status IS NOT NEW.response_status)
  OR (OLD.confirm_status IS NOT NULL AND OLD.confirm_status IS NOT NEW.confirm_status)
  OR (NEW.outcome = 'complete' AND NEW.response_status IS NOT '204'
      AND (OLD.outcome IS NOT 'complete' OR OLD.confirm_status IS NOT NEW.confirm_status)
      AND COALESCE(NEW.confirm_status NOT IN ('404', '410'), 1))
  OR (NEW.outcome = 'complete' AND NEW.response_status IS '204' AND NEW.confirm_status IS NOT NULL)
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup confirmed removal has no 404 or 410 read');
END;

CREATE TRIGGER run_held_reproduction_confirm_status
BEFORE UPDATE ON run_held_reproduction
WHEN (NEW.outcome = 'complete' AND NOT COALESCE(
        (NEW.response_status = 204 AND NEW.confirm_status IS NULL) OR
        (NEW.response_status BETWEEN 200 AND 299 AND NEW.response_status != 204 AND
         NEW.confirm_status IN (404, 410)), 0))
  OR (NEW.confirm_status IS NOT NULL AND NOT COALESCE(
        NEW.outcome IN ('complete', 'unknown') AND
        NEW.response_status BETWEEN 200 AND 299 AND NEW.response_status != 204, 0))
BEGIN
    SELECT RAISE(ABORT, 'run_held_reproduction confirmed removal has no 404 or 410 read');
END;
