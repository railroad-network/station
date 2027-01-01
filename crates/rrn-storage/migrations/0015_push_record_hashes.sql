-- A push carries a delivery sealed to its peer (ADR-0047), so this station
-- cannot tell which records are in it.
ALTER TABLE dtn_pushes DROP COLUMN record_hashes;

-- A push still unanswered and unsealed would be re-sent as it is. A delivery
-- starts 0x01.
DELETE FROM dtn_pushes WHERE receipt IS NULL AND substr(bundle, 1, 1) <> X'01';
