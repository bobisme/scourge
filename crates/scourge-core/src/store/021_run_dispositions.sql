-- The operator's disposition of a run whose effects stayed unknown after
-- reconciliation (plan §7.5: "Reconciliation may end with effects still
-- unknown; the operator then disposes of the run by name"). A disposition
-- records who disposed of the run, when, at which store revision and why. It
-- rewrites nothing about the run: its effects stay unknown, its steps and
-- cleanup obligations stay as recorded, and every reader still counts it. Its
-- one consequence is that the run's conflict claims are released in the same
-- transaction, so a later verification of the same pass can be admitted.
--
-- One disposition per run, immutable, and only of a finalized run: a run that
-- is declared or running must be reconciled first.
CREATE TABLE run_dispositions (
    run_id TEXT PRIMARY KEY REFERENCES runs,
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 4096),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 4096),
    disposed_at TEXT NOT NULL CHECK (length(disposed_at) > 0),
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;

CREATE TRIGGER run_disposition_finalized
BEFORE INSERT ON run_dispositions
WHEN NOT EXISTS (
    SELECT 1 FROM runs r WHERE r.id = NEW.run_id AND r.state = 'finalized'
)
BEGIN
    SELECT RAISE(ABORT, 'only a finalized run can be disposed of');
END;

CREATE TRIGGER run_disposition_no_update
BEFORE UPDATE ON run_dispositions
BEGIN
    SELECT RAISE(ABORT, 'a run disposition is immutable');
END;

CREATE TRIGGER run_disposition_no_delete
BEFORE DELETE ON run_dispositions
BEGIN
    SELECT RAISE(ABORT, 'a run disposition is immutable');
END;
