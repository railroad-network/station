-- The prune removes every stored receipt no delivery row points to. Without an
-- index on the referring column, the foreign-key check scans
-- `receipt_deliveries` once for each receipt deleted.
CREATE INDEX IF NOT EXISTS receipt_deliveries_by_receipt
    ON receipt_deliveries (receipt_presentation);
