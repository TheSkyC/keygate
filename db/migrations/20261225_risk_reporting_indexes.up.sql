-- Indexes for the aggregate-only risk operations report.
--
-- Report queries are bounded to a chosen range (at most 366 days) and
-- never need raw evidence. These indexes keep the cohort counts and
-- product-scoped filters from scanning full historical tables.

CREATE INDEX IF NOT EXISTS idx_risk_events_created_at
    ON risk_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_events_product_created_at
    ON risk_events(product_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_risk_cases_opened_at
    ON risk_cases(opened_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_cases_product_opened_at
    ON risk_cases(product_id, opened_at DESC);

CREATE INDEX IF NOT EXISTS idx_risk_restrictions_source_created_at
    ON risk_restrictions(source, created_at DESC);
