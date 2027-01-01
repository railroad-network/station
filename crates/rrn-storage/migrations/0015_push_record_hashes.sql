-- A push carries a delivery sealed to its peer (ADR-0047), so this station
-- cannot tell which records are in it.
ALTER TABLE dtn_pushes DROP COLUMN record_hashes;
