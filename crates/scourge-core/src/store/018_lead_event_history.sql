-- Lead events are attributed history: dispositions, objections and their
-- withdrawals. A later event can supersede an earlier one, but no row is ever
-- changed or removed, so an objection and its withdrawal stay in every read.
CREATE TRIGGER lead_event_no_update
BEFORE UPDATE ON lead_events
BEGIN
    SELECT RAISE(ABORT, 'lead event history is immutable');
END;

CREATE TRIGGER lead_event_no_delete
BEFORE DELETE ON lead_events
BEGIN
    SELECT RAISE(ABORT, 'lead event history is immutable');
END;
