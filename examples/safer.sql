ALTER TABLE customers ADD COLUMN tax_id TEXT;

CREATE INDEX CONCURRENTLY idx_orders_created_at ON orders(created_at);

-- Backfill in bounded batches from application code before enforcing the constraint.
ALTER TABLE customers
    ADD CONSTRAINT customers_tax_id_present
    CHECK (tax_id IS NOT NULL) NOT VALID;

ALTER TABLE customers VALIDATE CONSTRAINT customers_tax_id_present;
