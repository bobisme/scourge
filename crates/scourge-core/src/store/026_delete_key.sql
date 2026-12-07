-- An operator resource may declare a delete key (bn-2pvh): a second selector
-- into the create response whose value fills the delete route, for a target
-- that reads an object by its server ID but deletes it only by name or path.
-- The value is recorded with the planted object, in the same write that
-- records the object key, so a removal, recovery and engagement close use the
-- recorded value and never derive it again from the target.
--
-- A delete key is present only with the object key, and once the object key
-- is recorded the delete key never changes: it is never added later, edited
-- or removed. A row without one deletes by the object key, as before.

ALTER TABLE run_cleanup ADD COLUMN delete_key TEXT CHECK (
    delete_key IS NULL OR
    (length(delete_key) BETWEEN 1 AND 256 AND
     delete_key NOT GLOB '*[^A-Za-z0-9_.~/-]*' AND
     ('/' || delete_key || '/') NOT LIKE '%//%' AND
     ('/' || delete_key || '/') NOT LIKE '%/./%' AND
     ('/' || delete_key || '/') NOT LIKE '%/../%')
);

ALTER TABLE run_check_cleanup ADD COLUMN delete_key TEXT CHECK (
    delete_key IS NULL OR
    (length(delete_key) BETWEEN 1 AND 256 AND
     delete_key NOT GLOB '*[^A-Za-z0-9_.~/-]*' AND
     ('/' || delete_key || '/') NOT LIKE '%//%' AND
     ('/' || delete_key || '/') NOT LIKE '%/./%' AND
     ('/' || delete_key || '/') NOT LIKE '%/../%')
);

CREATE TRIGGER run_cleanup_delete_key_insert
BEFORE INSERT ON run_cleanup
WHEN NEW.delete_key IS NOT NULL AND NEW.object_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'run_cleanup delete key needs the object key');
END;

CREATE TRIGGER run_cleanup_delete_key_update
BEFORE UPDATE ON run_cleanup
WHEN (NEW.delete_key IS NOT NULL AND NEW.object_id IS NULL)
  OR (OLD.object_id IS NOT NULL AND OLD.delete_key IS NOT NEW.delete_key)
BEGIN
    SELECT RAISE(ABORT, 'run_cleanup delete key is not monotonic');
END;

CREATE TRIGGER run_check_cleanup_delete_key_insert
BEFORE INSERT ON run_check_cleanup
WHEN NEW.delete_key IS NOT NULL AND NEW.object_id IS NULL
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup delete key needs the object key');
END;

CREATE TRIGGER run_check_cleanup_delete_key_update
BEFORE UPDATE ON run_check_cleanup
WHEN (NEW.delete_key IS NOT NULL AND NEW.object_id IS NULL)
  OR (OLD.object_id IS NOT NULL AND OLD.delete_key IS NOT NEW.delete_key)
BEGIN
    SELECT RAISE(ABORT, 'run_check_cleanup delete key is not monotonic');
END;
