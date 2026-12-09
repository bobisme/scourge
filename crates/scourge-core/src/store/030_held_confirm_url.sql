-- A held reproduction's release confirms its removal on the resource's item
-- route, not on the route the run read (bn-b9xy). A lead may name a
-- documented alternate read route (an export, a page): a cached or lagging
-- alternate could still answer 200 after a real removal, or 404 before one,
-- so it must never decide whether an object this run created is gone (INV-40).
--
-- read_url stays the replay URL a third party reads. confirm_url is the item
-- route's URL, fixed when the object is held. A hold written before this
-- migration has none, and its read_url was then the confirming read.
ALTER TABLE run_held_reproduction ADD COLUMN confirm_url TEXT CHECK (
    confirm_url IS NULL OR confirm_url LIKE 'http://%' OR confirm_url LIKE 'https://%'
);

CREATE TRIGGER run_held_reproduction_confirm_url_fixed
BEFORE UPDATE ON run_held_reproduction
WHEN OLD.confirm_url IS NOT NEW.confirm_url
BEGIN
    SELECT RAISE(ABORT, 'run_held_reproduction is not monotonic');
END;
