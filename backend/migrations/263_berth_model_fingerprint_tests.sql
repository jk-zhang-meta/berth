-- Migration 263: Replace legacy Pelican drawing test with per-account Dubias (lmfpd) model fingerprint diagnostics.
-- Keeps historical migrations 238 and 254 immutable. Adds fresh zero-initialized fingerprint telemetry columns
-- on berth_concurrency_bucket_hourly instead of renaming historical Pelican counters so legacy measurements
-- can never contaminate fingerprint telemetry.

CREATE TABLE IF NOT EXISTS berth_fingerprint_tests (
    id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    triggered_by_user_id BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    idempotency_key VARCHAR(128) NULL,

    -- Lifecycle state is stored independently from the statistical verdict.
    status VARCHAR(32) NOT NULL DEFAULT 'running'
        CHECK (status IN ('running', 'completed', 'failed', 'cancelled')),
    trigger_source VARCHAR(32) NOT NULL DEFAULT 'manual'
        CHECK (trigger_source IN ('manual', 'scheduled', 'system')),

    -- Three-identity model preservation: requested -> mapped upstream -> expected Dubias reference identity.
    requested_model VARCHAR(128) NOT NULL,
    upstream_model VARCHAR(128) NOT NULL DEFAULT '',
    expected_identity VARCHAR(128) NOT NULL DEFAULT '',

    -- Dubias (lmfpd) prediction and statistical verdict.
    predicted_model VARCHAR(128) NOT NULL DEFAULT '',
    predicted_display_name VARCHAR(160) NOT NULL DEFAULT '',
    predicted_family VARCHAR(64) NOT NULL DEFAULT '',
    predicted_family_name VARCHAR(128) NOT NULL DEFAULT '',
    decision VARCHAR(32) NOT NULL DEFAULT ''
        CHECK (decision IN ('', 'scored', 'partial', 'unscorable', 'not_model', 'error')),
    verdict VARCHAR(32) NOT NULL DEFAULT ''
        CHECK (verdict IN (
            '', 'matched', 'suspected_substitution', 'suspicious_sequence',
            'inconclusive', 'unlisted_reference', 'unscorable', 'failed', 'cancelled'
        )),
    verdict_reason VARCHAR(128) NOT NULL DEFAULT '',

    -- Calibrated probabilities (nullable: missing calibration must stay NULL, never coerced to 0).
    confidence DOUBLE PRECISION NULL
        CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    requested_model_probability DOUBLE PRECISION NULL
        CHECK (requested_model_probability IS NULL OR (requested_model_probability >= 0.0 AND requested_model_probability <= 1.0)),
    requested_model_rank INT NULL
        CHECK (requested_model_rank IS NULL OR requested_model_rank >= 1),
    ranking_score DOUBLE PRECISION NULL,
    probability_status VARCHAR(64) NOT NULL DEFAULT '',
    probability_scope VARCHAR(64) NOT NULL DEFAULT '',

    used_outputs SMALLINT NOT NULL DEFAULT 0 CHECK (used_outputs >= 0 AND used_outputs <= 16),
    total_outputs SMALLINT NOT NULL DEFAULT 3 CHECK (total_outputs >= 0 AND total_outputs <= 16),
    model_in_bank BOOLEAN NOT NULL DEFAULT FALSE,
    model_like BOOLEAN NULL,

    -- Execution provenance and reproducibility metadata.
    sdk_version VARCHAR(64) NOT NULL DEFAULT '',
    bank_built_at VARCHAR(64) NOT NULL DEFAULT '',
    detector_sha256 VARCHAR(128) NOT NULL DEFAULT '',
    bank_sha256 VARCHAR(128) NOT NULL DEFAULT '',
    verdict_policy_version VARCHAR(32) NOT NULL DEFAULT 'v1',
    protocol VARCHAR(64) NOT NULL DEFAULT '',
    prompt_profile VARCHAR(64) NOT NULL DEFAULT '',
    observed_concurrency SMALLINT NOT NULL DEFAULT 0 CHECK (observed_concurrency >= 0),

    -- Advisor eligibility isolation: manual diagnostics default ineligible for automated concurrency gating.
    advisor_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    advisor_exclusion_reason VARCHAR(128) NOT NULL DEFAULT 'manual_trigger',

    -- Bounded structured evidence (no raw upstream text dumps).
    top_candidates_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    samples_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    sequence_json JSONB NULL,

    error_message TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS berth_fp_account_latest_idx
    ON berth_fingerprint_tests (account_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS berth_fp_account_model_latest_idx
    ON berth_fingerprint_tests (account_id, requested_model, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS berth_fp_created_idx
    ON berth_fingerprint_tests (created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS berth_fp_account_idempotency_uidx
    ON berth_fingerprint_tests (account_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND idempotency_key <> '';

-- Database-enforced single active run per account across all replicas (prevents dual-insert races).
CREATE UNIQUE INDEX IF NOT EXISTS berth_fp_account_running_uidx
    ON berth_fingerprint_tests (account_id)
    WHERE status = 'running';

-- Fresh zero-initialized advisory fingerprint telemetry columns (never renamed from Pelican counters).
ALTER TABLE berth_concurrency_bucket_hourly
    ADD COLUMN IF NOT EXISTS fingerprint_total INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS fingerprint_substituted INTEGER NOT NULL DEFAULT 0;

ALTER TABLE berth_concurrency_bucket_hourly
    DROP COLUMN IF EXISTS pelican_total,
    DROP COLUMN IF EXISTS pelican_failed;

-- Purge stale cached recommendations that were previously capped by the removed Pelican gate.
DELETE FROM berth_concurrency_recommendations
WHERE limiting_factor = 'pelican';

COMMENT ON COLUMN berth_concurrency_recommendations.limiting_factor IS
    '403_rate|429_rate|529_rate|ttft_knee|min_samples|hard_max|proxy_max_concurrency|proxy_max_rpm';

DROP TABLE IF EXISTS pelican_tests;
