-- Migration 262: Allow keyless JWT-authenticated Berth Edge marketplace rentals
-- to record immutable quota usage and usage-revenue rows (api_key_id IS NULL)
-- without violating api_keys(id) foreign keys, while preserving uniqueness for
-- both keyed and keyless request_ids.

ALTER TABLE berth_marketplace_order_usage
    ALTER COLUMN api_key_id DROP NOT NULL;

ALTER TABLE berth_marketplace_usage_revenue
    ALTER COLUMN api_key_id DROP NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS berth_marketplace_order_usage_keyless_req_uidx
    ON berth_marketplace_order_usage (request_id)
    WHERE api_key_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS berth_marketplace_usage_revenue_keyless_req_uidx
    ON berth_marketplace_usage_revenue (request_id)
    WHERE api_key_id IS NULL;
