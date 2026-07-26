ALTER TABLE customers ADD COLUMN tax_id TEXT NOT NULL;

CREATE INDEX idx_orders_created_at ON orders(created_at);

UPDATE invoices SET status = 'overdue';

ALTER TABLE payments ALTER COLUMN amount TYPE NUMERIC(18, 4);
