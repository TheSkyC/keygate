-- Administrator-created license batches. License rows keep a nullable
-- batch_id so licenses created before this migration need no backfill.
CREATE TABLE license_batches (
    id          TEXT PRIMARY KEY,
    product_id  TEXT NOT NULL REFERENCES products(id),
    plan_id     TEXT NOT NULL REFERENCES plans(id),
    actor_type  TEXT NOT NULL DEFAULT '',
    actor_id    TEXT NOT NULL DEFAULT '',
    key_mode    TEXT NOT NULL CHECK (key_mode IN ('random', 'exact', 'template')),
    count       INTEGER NOT NULL CHECK (count BETWEEN 1 AND 500),
    notes       TEXT NOT NULL DEFAULT '',
    idempotency_key_hash     TEXT NOT NULL DEFAULT '',
    idempotency_request_hash TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_license_batches_product_created
    ON license_batches(product_id, created_at DESC);

CREATE UNIQUE INDEX idx_license_batches_idempotency
    ON license_batches(idempotency_key_hash) WHERE idempotency_key_hash <> '';

ALTER TABLE licenses
    ADD COLUMN IF NOT EXISTS batch_id TEXT REFERENCES license_batches(id) ON DELETE SET NULL;

CREATE INDEX idx_licenses_batch
    ON licenses(batch_id) WHERE batch_id IS NOT NULL;
