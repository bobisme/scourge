-- A removal answered with a 2xx other than 204 is complete only when its
-- owner read answered 404 or 410 (bn-3e9a). Migration 25 made the store check
-- that a complete read flow follows the removal's, but the read's status was
-- only in its retained original. The row now records that status, and the
-- store checks it (bn-37lp).
--
-- confirm_status is the confirming read's status. It is present only on a
-- row whose removal answered a 2xx other than 204, and only once the read
-- settled the row as complete or unknown. Once recorded it never changes: the
-- read is never repeated.
--
-- Rows written before this migration have no confirm_status. A legacy row
-- that is already complete stays valid and may still gain its originals; any
-- write that makes a non-204 removal complete, or that records a status on a
-- complete row, must carry 404 or 410.

ALTER TABLE run_cleanup ADD COLUMN confirm_status TEXT CHECK (
    confirm_status IS NULL OR COALESCE(
        (length(confirm_status) = 3 AND confirm_status NOT GLOB '*[^0-9]*' AND
         CAST(confirm_status AS INTEGER) BETWEEN 100 AND 599 AND
         outcome IN ('complete', 'unknown') AND
         CAST(response_status AS INTEGER) BETWEEN 200 AND 299 AND
         response_status != '204'), 0)
);

CREATE TRIGGER run_cleanup_confirm_status_insert
BEFORE INSERT ON run_cleanup
WHEN NEW.outcome = 'complete' AND NEW.response_status IS NOT '204'
 AND COALESCE(NEW.confirm_status NOT IN ('404', '410'), 1)
BEGIN
    SELECT RAISE(ABORT, 'run_cleanup confirmed removal has no 404 or 410 read');
END;

CREATE TRIGGER run_cleanup_confirm_status_update
BEFORE UPDATE ON run_cleanup
WHEN (OLD.confirm_status IS NOT NULL AND OLD.confirm_status IS NOT NEW.confirm_status)
  OR (NEW.outcome = 'complete' AND NEW.response_status IS NOT '204'
      AND (OLD.outcome IS NOT 'complete' OR OLD.confirm_status IS NOT NEW.confirm_status)
      AND COALESCE(NEW.confirm_status NOT IN ('404', '410'), 1))
BEGIN
    SELECT RAISE(ABORT, 'run_cleanup confirmed removal has no 404 or 410 read');
END;
