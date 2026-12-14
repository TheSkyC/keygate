DROP INDEX IF EXISTS idx_licenses_batch;
ALTER TABLE licenses DROP COLUMN IF EXISTS batch_id;
DROP INDEX IF EXISTS idx_license_batches_idempotency;
DROP INDEX IF EXISTS idx_license_batches_product_created;
DROP TABLE IF EXISTS license_batches;
