-- Whose entry each outcome of a stored receipt answers, as 32 bytes for each
-- outcome (zero where the entry's signature did not verify), and the delivery it
-- answered. The station reads both to hand each author an answer of their own.
ALTER TABLE issued_receipts ADD COLUMN outcome_authors BLOB NOT NULL DEFAULT x'';
ALTER TABLE issued_receipts ADD COLUMN delivery_id BLOB;
