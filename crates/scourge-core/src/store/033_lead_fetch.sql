-- A lead of the outbound-fetch class names an engagement fetch route
-- (`[fetch.LABEL]`) in place of a property (bn-24uj). Older revisions have
-- none.
ALTER TABLE lead_revisions ADD COLUMN fetch TEXT;
