-- A run of more rounds than one record can cite is published as linked
-- records that share its run ID (docs/adr/record-round-limit.md). Each record
-- is one part: `part_index` of `part_of`. A run of one record is part 1 of 1,
-- which is every row written before this migration.
--
-- Two constraints allowed only one record per run: `verifications.run_id
-- UNIQUE` and the partial index `publication_one_live_run`. Both are replaced
-- by uniqueness on (run_id, part_index).

ALTER TABLE publication_intents ADD COLUMN part_index INTEGER NOT NULL DEFAULT 1
    CHECK (part_index >= 1);
ALTER TABLE publication_intents ADD COLUMN part_of INTEGER NOT NULL DEFAULT 1
    CHECK (part_of >= 1 AND part_index <= part_of);

DROP INDEX publication_one_live_run;
CREATE UNIQUE INDEX publication_one_live_run_part
ON publication_intents (run_id, part_index)
WHERE state IN ('pending', 'complete');

-- SQLite cannot drop a column constraint, so the chain index is rebuilt.
-- `engagements` names its head through a foreign key into this table; the
-- check is deferred to the end of the migration transaction, when every row
-- is back under the same keys.
PRAGMA defer_foreign_keys = ON;
CREATE TABLE verifications_before_parts AS SELECT * FROM verifications;
DROP TABLE verifications;
CREATE TABLE verifications (
    record_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    run_id TEXT NOT NULL,
    lead_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    record_digest TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE,
    part_index INTEGER NOT NULL DEFAULT 1 CHECK (part_index >= 1),
    part_of INTEGER NOT NULL DEFAULT 1 CHECK (part_of >= 1 AND part_index <= part_of),
    UNIQUE (engagement_id, sequence),
    UNIQUE (engagement_id, sequence, record_digest),
    UNIQUE (run_id, part_index),
    FOREIGN KEY (engagement_id, lead_id) REFERENCES leads (engagement_id, id),
    FOREIGN KEY (intent_id, engagement_id, run_id, record_id, record_digest)
        REFERENCES publication_intents (id, engagement_id, run_id, record_id, record_digest)
) STRICT;
INSERT INTO verifications
    (record_id, engagement_id, sequence, run_id, lead_id, artifact_id, record_digest, intent_id)
SELECT record_id, engagement_id, sequence, run_id, lead_id, artifact_id, record_digest, intent_id
FROM verifications_before_parts;
DROP TABLE verifications_before_parts;

-- A new intent is pending and receipt-free. Part 1 (and a run of one
-- record) names the checkpoint that exists at insertion. Every later part is
-- written in the same transaction as the parts before it and names the part
-- before it as its predecessor: that part's sequence and record digest. So
-- the intents for every part are durable before the first link, and the
-- parts can only take consecutive sequences.
DROP TRIGGER publication_intent_insert;
CREATE TRIGGER publication_intent_insert
BEFORE INSERT ON publication_intents
WHEN NEW.state <> 'pending'
  OR NEW.artifact_id IS NOT NULL
  OR NEW.candidate_required <> 1
  OR (NEW.part_index = 1 AND NOT EXISTS (
      SELECT 1 FROM engagements e
      WHERE e.id = NEW.engagement_id
        AND e.head_sequence = NEW.expected_sequence
        AND e.head_digest IS NEW.expected_digest
  ))
  OR (NEW.part_index > 1 AND NOT EXISTS (
      SELECT 1 FROM publication_intents previous
      WHERE previous.run_id = NEW.run_id
        AND previous.engagement_id = NEW.engagement_id
        AND previous.state = 'pending'
        AND previous.part_index = NEW.part_index - 1
        AND previous.part_of = NEW.part_of
        AND previous.expected_sequence + 1 = NEW.expected_sequence
        AND previous.record_digest IS NEW.expected_digest
  ))
BEGIN
    SELECT RAISE(ABORT, 'invalid publication intent');
END;

-- As in migration 12, with the part fixed like every other identity field.
DROP TRIGGER publication_intent_transition;
CREATE TRIGGER publication_intent_transition
BEFORE UPDATE ON publication_intents
WHEN OLD.id <> NEW.id
  OR OLD.engagement_id <> NEW.engagement_id
  OR OLD.run_id <> NEW.run_id
  OR OLD.record_id <> NEW.record_id
  OR OLD.record_digest <> NEW.record_digest
  OR OLD.expected_sequence <> NEW.expected_sequence
  OR OLD.expected_digest IS NOT NEW.expected_digest
  OR OLD.candidate_required <> NEW.candidate_required
  OR OLD.part_index <> NEW.part_index
  OR OLD.part_of <> NEW.part_of
  OR OLD.state <> 'pending'
  OR NEW.state NOT IN ('complete', 'superseded')
  OR OLD.artifact_id IS NOT NULL
  OR NEW.artifact_id IS NULL
  OR (NEW.state = 'complete' AND NOT EXISTS (
      SELECT 1 FROM verifications v
      WHERE v.intent_id = NEW.id
        AND v.engagement_id = NEW.engagement_id
        AND v.run_id = NEW.run_id
        AND v.record_id = NEW.record_id
        AND v.record_digest = NEW.record_digest
        AND v.artifact_id = NEW.artifact_id
        AND v.part_index = NEW.part_index
        AND v.part_of = NEW.part_of
  ))
  OR (NEW.state = 'superseded' AND EXISTS (
      SELECT 1 FROM verifications v WHERE v.intent_id = NEW.id
  ))
BEGIN
    SELECT RAISE(ABORT, 'invalid publication transition');
END;

-- A chain row can be inserted only while its matching intent is pending and
-- still names the current predecessor, as in migration 12, and only as the
-- part its intent declared. A part after the first links only on top of the
-- part before it, so no other record can come between two parts.
CREATE TRIGGER verification_insert
BEFORE INSERT ON verifications
WHEN NOT EXISTS (
    SELECT 1
    FROM publication_intents i
    JOIN engagements e ON e.id = i.engagement_id
    WHERE i.id = NEW.intent_id
      AND i.state = 'pending'
      AND i.artifact_id IS NULL
      AND i.engagement_id = NEW.engagement_id
      AND i.run_id = NEW.run_id
      AND i.record_id = NEW.record_id
      AND i.record_digest = NEW.record_digest
      AND i.part_index = NEW.part_index
      AND i.part_of = NEW.part_of
      AND i.expected_sequence + 1 = NEW.sequence
      AND e.head_sequence = i.expected_sequence
      AND e.head_digest IS i.expected_digest
)
  OR (NEW.part_index > 1 AND NOT EXISTS (
      SELECT 1 FROM verifications previous
      WHERE previous.engagement_id = NEW.engagement_id
        AND previous.run_id = NEW.run_id
        AND previous.part_index = NEW.part_index - 1
        AND previous.part_of = NEW.part_of
        AND previous.sequence + 1 = NEW.sequence
  ))
BEGIN
    SELECT RAISE(ABORT, 'invalid verification publication');
END;

CREATE TRIGGER verification_no_update
BEFORE UPDATE ON verifications
BEGIN
    SELECT RAISE(ABORT, 'verification index is immutable');
END;

CREATE TRIGGER verification_no_delete
BEFORE DELETE ON verifications
BEGIN
    SELECT RAISE(ABORT, 'verification index is immutable');
END;
