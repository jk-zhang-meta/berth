//go:build unit

package service

import (
	"context"
	"database/sql/driver"
	"math"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/stretchr/testify/require"
)

type floatApproxArg struct {
	want float64
	tol  float64
}

func (a floatApproxArg) Match(v driver.Value) bool {
	f, ok := v.(float64)
	return ok && math.Abs(f-a.want) <= a.tol
}

func TestNormalizeAccountPlanTier(t *testing.T) {
	require.Equal(t, "max_20x", NormalizeAccountPlanTier(PlatformAnthropic, AccountTypeOAuth, nil, map[string]any{"rate_limit_tier": "default_claude_max_20x"}))
	require.Equal(t, "max_5x", NormalizeAccountPlanTier(PlatformAnthropic, AccountTypeOAuth, nil, map[string]any{"rate_limit_tier": "default_claude_max_5x"}))
	require.Equal(t, "pro", NormalizeAccountPlanTier(PlatformAnthropic, AccountTypeOAuth, map[string]any{"subscription_type": "claude_pro"}, nil))
	require.Equal(t, "team", NormalizeAccountPlanTier(PlatformOpenAI, AccountTypeOAuth, map[string]any{"chatgpt_plan_type": "team"}, nil))
	require.Equal(t, "plus", NormalizeAccountPlanTier(PlatformOpenAI, AccountTypeOAuth, map[string]any{"plan_type": "plus"}, nil))
	require.Equal(t, "free", NormalizeAccountPlanTier(PlatformGrok, AccountTypeOAuth, map[string]any{"plan_type": "free"}, nil))
	require.Equal(t, "supergrok", NormalizeAccountPlanTier(PlatformGrok, AccountTypeOAuth, map[string]any{"plan_type": "SuperGrok"}, nil))
	require.Equal(t, "coding", NormalizeAccountPlanTier(PlatformKimi, AccountTypeAPIKey, map[string]any{"account_mode": "coding"}, nil))
	require.Equal(t, "default", NormalizeAccountPlanTier(PlatformAnthropic, AccountTypeAPIKey, nil, nil))
}

func TestColdStartConcurrencyPrior(t *testing.T) {
	require.Equal(t, 3, ColdStartConcurrencyPrior(PlatformAnthropic, AccountTypeOAuth, "max_5x").Prior)
	require.Equal(t, 5, ColdStartConcurrencyPrior(PlatformAnthropic, AccountTypeOAuth, "max_20x").Prior)
	require.Equal(t, 2, ColdStartConcurrencyPrior(PlatformAnthropic, AccountTypeOAuth, "pro").Prior)
	require.Equal(t, 3, ColdStartConcurrencyPrior(PlatformOpenAI, AccountTypeOAuth, "team").Prior)
	require.Equal(t, 2, ColdStartConcurrencyPrior(PlatformOpenAI, AccountTypeOAuth, "plus").Prior)
	require.Equal(t, 1, ColdStartConcurrencyPrior(PlatformGrok, AccountTypeOAuth, "free").Prior)
	require.Equal(t, 1, ColdStartConcurrencyPrior(PlatformGrok, AccountTypeOAuth, "unknown").Prior)
	require.GreaterOrEqual(t, ColdStartConcurrencyPrior(PlatformAnthropic, AccountTypeAPIKey, "default").Prior, 8)
	require.GreaterOrEqual(t, ColdStartConcurrencyPrior(PlatformOpenAI, AccountTypeAPIKey, "default").Prior, 8)
}

func TestWilsonUCB95_Properties(t *testing.T) {
	smallSample := WilsonUCB95(0, 10, 0.02)
	largeSample := WilsonUCB95(0, 500, 0.02)
	require.Greater(t, smallSample, largeSample, "more clean samples must shrink upper confidence bound")
	require.Greater(t, WilsonUCB95(20, 100, 0.02), 0.15)
}

func TestEvaluateBucketTelemetry_ColdStartAndMinSampleGate(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	bucket := ConcurrencyBucket{Platform: PlatformAnthropic, AccountType: AccountTypeOAuth, PlanTier: "max_5x"}
	prior := ColdStartConcurrencyPrior(bucket.Platform, bucket.AccountType, bucket.PlanTier)

	// Empty rows -> cold_start with prior.
	emptyRes := EvaluateBucketTelemetry(bucket, prior, nil, now)
	require.Equal(t, "cold_start", emptyRes.Confidence)
	require.Equal(t, 3, emptyRes.Recommended)
	require.Equal(t, "prior", emptyRes.LimitingFactor)

	// Below minimum sample gate (only 40 clean requests at concurrency=6 across 2 accounts):
	// MUST NOT promote above c_prior=3!
	fewRows := []ConcurrencyHourlyRow{
		{
			BucketHour:       now.Add(-1 * time.Hour),
			Platform:         bucket.Platform,
			AccountType:      bucket.AccountType,
			PlanTier:         bucket.PlanTier,
			ConcurrencyLevel: 6,
			TotalRequests:    40,
			DistinctAccounts: 2,
			TTFTSampleCount:  40,
			TTFTRatioP50:     floatPtr(1.02),
			TTFTRatioP90:     floatPtr(1.05),
		},
	}
	gatedRes := EvaluateBucketTelemetry(bucket, prior, fewRows, now)
	require.LessOrEqual(t, gatedRes.Recommended, 3, "min sample gate must prevent premature promotion above cold-start prior")
}

func TestEvaluateBucketTelemetry_FastDownGuardrail(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	bucket := ConcurrencyBucket{Platform: PlatformAnthropic, AccountType: AccountTypeOAuth, PlanTier: "max_5x"}
	prior := ColdStartConcurrencyPrior(bucket.Platform, bucket.AccountType, bucket.PlanTier)

	// Heavy 429 burst at concurrency=3 (>=100 fast-down samples) must reduce below prior (3 -> <=2).
	rows := []ConcurrencyHourlyRow{
		{
			BucketHour:       now.Add(-1 * time.Hour),
			Platform:         bucket.Platform,
			AccountType:      bucket.AccountType,
			PlanTier:         bucket.PlanTier,
			ConcurrencyLevel: 1,
			TotalRequests:    250,
			DistinctAccounts: 4,
			TTFTSampleCount:  250,
			TTFTRatioP50:     floatPtr(1.02),
			TTFTRatioP90:     floatPtr(1.05),
		},
		{
			BucketHour:       now.Add(-1 * time.Hour),
			Platform:         bucket.Platform,
			AccountType:      bucket.AccountType,
			PlanTier:         bucket.PlanTier,
			ConcurrencyLevel: 3,
			TotalRequests:    120,
			DistinctAccounts: 3,
			Err429Count:      50,
			TTFTSampleCount:  70,
			TTFTRatioP50:     floatPtr(1.05),
			TTFTRatioP90:     floatPtr(1.10),
		},
	}
	res := EvaluateBucketTelemetry(bucket, prior, rows, now)
	require.Less(t, res.Recommended, 3, "fast-down guardrail must reduce below prior when 429 rate breaches threshold")
	require.Equal(t, "429_rate", res.LimitingFactor)
}

func TestEvaluateBucketTelemetry_EmpiricalPromotionAndTTFTKnee(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	// Use anthropic/apikey/tier_1 (Prior=5, HardMax=15, SafetyFactor=0.80):
	// Contiguous levels 2..10 clean (>=1000 requests each across 5 accounts), level 11 trips TTFT knee (p90=2.20 > 1.65)
	// -> c_star = 10, safety factor 0.80 -> floor(10 * 0.80) = 8 > prior(5), limiting_factor = "ttft_knee".
	bucket := ConcurrencyBucket{Platform: PlatformAnthropic, AccountType: AccountTypeAPIKey, PlanTier: "tier_1"}
	prior := ColdStartConcurrencyPrior(bucket.Platform, bucket.AccountType, bucket.PlanTier)

	var rows []ConcurrencyHourlyRow
	for _, level := range []int{2, 3, 4, 5, 6, 7, 8, 9, 10} {
		for h := 1; h <= 6; h++ {
			rows = append(rows, ConcurrencyHourlyRow{
				BucketHour:       now.Add(-time.Duration(h) * time.Hour),
				Platform:         bucket.Platform,
				AccountType:      bucket.AccountType,
				PlanTier:         bucket.PlanTier,
				ConcurrencyLevel: level,
				TotalRequests:    200,
				DistinctAccounts: 5,
				TTFTSampleCount:  200,
				TTFTRatioP50:     floatPtr(1.05),
				TTFTRatioP90:     floatPtr(1.15),
			})
		}
	}
	for h := 1; h <= 6; h++ {
		rows = append(rows, ConcurrencyHourlyRow{
			BucketHour:       now.Add(-time.Duration(h) * time.Hour),
			Platform:         bucket.Platform,
			AccountType:      bucket.AccountType,
			PlanTier:         bucket.PlanTier,
			ConcurrencyLevel: 11,
			TotalRequests:    200,
			DistinctAccounts: 5,
			TTFTSampleCount:  200,
			TTFTRatioP50:     floatPtr(1.60),
			TTFTRatioP90:     floatPtr(2.20),
		})
	}

	res := EvaluateBucketTelemetry(bucket, prior, rows, now)
	require.NotNil(t, res.CStarEmpirical)
	require.Equal(t, 10, *res.CStarEmpirical)
	// cSafe = floor(10 * 0.80) = 8; empirical-Bayes shrinkage with N0=500 at n_eff~=1200 blends prior(5) and cSafe(8) -> 7.
	require.Equal(t, 7, res.Recommended)
	require.Greater(t, res.Recommended, prior.Prior)
	require.Equal(t, "ttft_knee", res.LimitingFactor)
	require.Contains(t, []string{"high", "medium"}, res.Confidence)
}

func TestEvaluateBucketTelemetry_FingerprintAdvisoryOnly(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	bucket := ConcurrencyBucket{Platform: PlatformAnthropic, AccountType: AccountTypeOAuth, PlanTier: "max_20x"}
	prior := ColdStartConcurrencyPrior(bucket.Platform, bucket.AccountType, bucket.PlanTier)

	rows := []ConcurrencyHourlyRow{
		{
			BucketHour:             now.Add(-1 * time.Hour),
			Platform:               bucket.Platform,
			AccountType:            bucket.AccountType,
			PlanTier:               bucket.PlanTier,
			ConcurrencyLevel:       1,
			TotalRequests:          500,
			DistinctAccounts:       5,
			TTFTSampleCount:        500,
			TTFTRatioP50:           floatPtr(1.00),
			TTFTRatioP90:           floatPtr(1.05),
			FingerprintTotal:       5, // < 15 -> insufficient_evidence
			FingerprintSubstituted: 0,
		},
		{
			BucketHour:             now.Add(-1 * time.Hour),
			Platform:               bucket.Platform,
			AccountType:            bucket.AccountType,
			PlanTier:               bucket.PlanTier,
			ConcurrencyLevel:       2,
			TotalRequests:          500,
			DistinctAccounts:       5,
			TTFTSampleCount:        500,
			TTFTRatioP50:           floatPtr(1.02),
			TTFTRatioP90:           floatPtr(1.08),
			FingerprintTotal:       20,
			FingerprintSubstituted: 0, // pass
		},
		{
			BucketHour:             now.Add(-1 * time.Hour),
			Platform:               bucket.Platform,
			AccountType:            bucket.AccountType,
			PlanTier:               bucket.PlanTier,
			ConcurrencyLevel:       3,
			TotalRequests:          500,
			DistinctAccounts:       5,
			TTFTSampleCount:        500,
			TTFTRatioP50:           floatPtr(1.05),
			TTFTRatioP90:           floatPtr(1.10),
			FingerprintTotal:       40,
			FingerprintSubstituted: 12, // 30% -> advisory_warning, must NOT downgrade production recommendation
		},
	}
	res := EvaluateBucketTelemetry(bucket, prior, rows, now)
	require.NotEqual(t, "pelican", res.LimitingFactor)
	require.NotNil(t, res.CStarEmpirical)
	require.Equal(t, 3, *res.CStarEmpirical)
	require.Len(t, res.Levels, 3)
	require.Equal(t, "insufficient_evidence", res.Levels[0].FingerprintAdvisoryStatus)
	require.Equal(t, "pass", res.Levels[1].FingerprintAdvisoryStatus)
	require.Equal(t, "advisory_warning", res.Levels[2].FingerprintAdvisoryStatus)
	require.True(t, res.Levels[2].Passed)
}

func TestApplyProxyCapacityCoupling(t *testing.T) {
	// Proxy MaxConcurrency=6, 3 active accounts -> floor(6/3)=2; caps 5 down to 2.
	rec := &ConcurrencyRecommendation{BucketRecommended: 5, RecommendedConcurrency: 5}
	ApplyProxyCapacityCoupling(rec, 6, 0, 3, 18.0)
	require.Equal(t, 2, rec.RecommendedConcurrency)
	require.NotNil(t, rec.ProxyCoupledCap)
	require.Equal(t, 2, *rec.ProxyCoupledCap)
	require.False(t, rec.ProxyOversubscribed)
	require.Equal(t, "proxy_max_concurrency", rec.LimitingFactor)

	// Oversubscribed proxy: MaxConcurrency=2, 6 active accounts -> floor(2/6)=0 -> clamp 1 + ProxyOversubscribed=true.
	recOver := &ConcurrencyRecommendation{BucketRecommended: 3, RecommendedConcurrency: 3}
	ApplyProxyCapacityCoupling(recOver, 2, 0, 6, 18.0)
	require.Equal(t, 1, recOver.RecommendedConcurrency)
	require.True(t, recOver.ProxyOversubscribed)

	// Unlimited proxy (0, 0) -> uncapped.
	recUnlim := &ConcurrencyRecommendation{BucketRecommended: 4, RecommendedConcurrency: 4}
	ApplyProxyCapacityCoupling(recUnlim, 0, 0, 10, 18.0)
	require.Equal(t, 4, recUnlim.RecommendedConcurrency)
	require.Nil(t, recUnlim.ProxyCoupledCap)
	require.False(t, recUnlim.ProxyOversubscribed)
}

func TestBerthConcurrencyAdvisor_RecommendForAccountWithSQLMock(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	advisor := NewBerthConcurrencyAdvisor(db)
	proxyID := int64(42)

	mock.ExpectQuery(`FROM berth_concurrency_recommendations`).
		WithArgs(PlatformAnthropic, AccountTypeOAuth, "max_20x").
		WillReturnRows(sqlmock.NewRows([]string{
			"recommended_concurrency", "c_star_empirical", "c_prior", "c_hard_max",
			"safety_factor", "effective_samples", "distinct_accounts", "confidence",
			"limiting_factor", "avg_request_duration_ms",
		}).AddRow(6, 9, 5, 10, 0.70, 500.0, 6, "high", "429_rate", 15000))

	mock.ExpectQuery(`SELECT p\.max_concurrency, p\.max_rpm`).
		WithArgs(proxyID).
		WillReturnRows(sqlmock.NewRows([]string{"max_concurrency", "max_rpm", "active_count"}).AddRow(6, 0, 3))

	rec := advisor.RecommendForAccount(context.Background(), PlatformAnthropic, AccountTypeOAuth, "max_20x", &proxyID)
	require.NotNil(t, rec)
	require.Equal(t, 2, rec.RecommendedConcurrency, "proxy cap floor(6/3)=2 must constrain bucket recommendation 6")
	require.NotNil(t, rec.ProxyCoupledCap)
	require.Equal(t, 2, *rec.ProxyCoupledCap)
	require.False(t, rec.ProxyOversubscribed)
	require.Equal(t, "high", rec.Confidence)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthConcurrencyAdvisor_T18Fixes(t *testing.T) {
	t.Run("rollup_sql_computes_base_ttft_p90_and_normalizes_plan_tiers", func(t *testing.T) {
		require.Contains(t, berthConcurrencyHourlyRollupSQL, "AS base_ttft_p50")
		require.Contains(t, berthConcurrencyHourlyRollupSQL, "AS base_ttft_p90")
		require.Contains(t, berthConcurrencyHourlyRollupSQL, "e.first_token_ms / NULLIF(b.base_ttft_p90, 0)")
		require.Contains(t, berthConcurrencyHourlyRollupSQL, "chatgpt_plan_type")
		require.Contains(t, berthConcurrencyHourlyRollupSQL, "WHEN raw_tier LIKE '%20x%' THEN 'max_20x'")
		require.Contains(t, berthConcurrencyHourlyRollupSQL, "WHEN 'google_ai_pro' THEN 'ai_pro'")
	})

	t.Run("evaluate_skips_ttft_knee_fast_down_at_c1_baseline", func(t *testing.T) {
		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		bucket := ConcurrencyBucket{Platform: PlatformAnthropic, AccountType: AccountTypeOAuth, PlanTier: "max_5x"}
		prior := ColdStartConcurrencyPrior(bucket.Platform, bucket.AccountType, bucket.PlanTier)

		// Even if legacy/noisy c=1 rows have TTFTRatioP90 > 1.65, c=1 IS the baseline
		// and MUST NOT trigger Gate3TTFTKnee fast-down to 1!
		rows := []ConcurrencyHourlyRow{
			{
				BucketHour:       now.Add(-1 * time.Hour),
				Platform:         bucket.Platform,
				AccountType:      bucket.AccountType,
				PlanTier:         bucket.PlanTier,
				ConcurrencyLevel: 1,
				TotalRequests:    300,
				DistinctAccounts: 4,
				TTFTSampleCount:  300,
				TTFTRatioP50:     floatPtr(1.05),
				TTFTRatioP90:     floatPtr(2.40),
			},
		}
		res := EvaluateBucketTelemetry(bucket, prior, rows, now)
		require.NotEqual(t, "ttft_knee", res.LimitingFactor, "c=1 baseline must never trigger ttft_knee fast-down")
		require.True(t, res.Levels[0].Gate3TTFTKnee)
		require.GreaterOrEqual(t, res.Recommended, 2)

		// At c=2, a genuine TTFT knee MUST still trigger fast-down to c-1 = 1!
		rowsWithC2Knee := append(rows, ConcurrencyHourlyRow{
			BucketHour:       now.Add(-1 * time.Hour),
			Platform:         bucket.Platform,
			AccountType:      bucket.AccountType,
			PlanTier:         bucket.PlanTier,
			ConcurrencyLevel: 2,
			TotalRequests:    150,
			DistinctAccounts: 3,
			TTFTSampleCount:  150,
			TTFTRatioP50:     floatPtr(1.50),
			TTFTRatioP90:     floatPtr(2.20),
		})
		resKnee := EvaluateBucketTelemetry(bucket, prior, rowsWithC2Knee, now)
		require.Equal(t, "ttft_knee", resKnee.LimitingFactor)
		require.Equal(t, 1, resKnee.Recommended)
	})

	t.Run("recompute_normalizes_historical_raw_plan_tiers", func(t *testing.T) {
		require.Equal(t, "max_20x", normalizeRawPlanTier(PlatformAnthropic, AccountTypeOAuth, "default_claude_max_20x"))
		require.Equal(t, "ai_pro", normalizeRawPlanTier(PlatformGemini, AccountTypeOAuth, "google_ai_pro"))
		require.Equal(t, "ai_ultra", normalizeRawPlanTier(PlatformGemini, AccountTypeOAuth, "google_ai_ultra"))
		require.Equal(t, "free", normalizeRawPlanTier(PlatformGemini, AccountTypeOAuth, "google_one_free"))
		require.Equal(t, "supergrok_heavy", normalizeRawPlanTier(PlatformGrok, AccountTypeOAuth, "SuperGrok_Heavy"))
		require.Equal(t, "team", normalizeRawPlanTier(PlatformOpenAI, AccountTypeOAuth, "team"))

		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		advisor := NewBerthConcurrencyAdvisor(db)
		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

		cols := []string{
			"bucket_hour", "platform", "account_type", "plan_tier", "concurrency_level",
			"total_requests", "distinct_accounts", "err_429_count", "err_403_count",
			"err_529_count", "err_5xx_count", "stream_disconnects",
			"ttft_sample_count", "ttft_ratio_p50", "ttft_ratio_p90", "avg_duration_ms",
			"fingerprint_total", "fingerprint_substituted",
		}
		mock.ExpectQuery(`FROM berth_concurrency_bucket_hourly`).
			WillReturnRows(sqlmock.NewRows(cols).AddRow(
				now.Add(-time.Hour), PlatformAnthropic, AccountTypeOAuth, "default_claude_max_20x", 1,
				50, 2, 0, 0, 0, 0, 0, 50, 1.0, 1.0, 10000.0, 0, 0,
			))
		mock.ExpectExec(`INSERT INTO berth_concurrency_recommendations`).
			WithArgs(PlatformAnthropic, AccountTypeOAuth, "max_20x",
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`INSERT INTO berth_concurrency_recommendations`).
			WithArgs(PlatformAnthropic, AccountTypeOAuth, "*",
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))

		require.NoError(t, advisor.RecomputeAllRecommendations(context.Background(), now))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("rollup_hourly_window_deletes_and_inserts_in_single_tx", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		advisor := NewBerthConcurrencyAdvisor(db)

		from := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
		to := time.Date(2026, 12, 22, 12, 15, 0, 0, time.UTC)

		mock.ExpectBegin()
		mock.ExpectExec(`DELETE FROM berth_concurrency_bucket_hourly\s+WHERE bucket_hour >= date_trunc\('hour', \$1::timestamptz\)\s+AND bucket_hour < \$2::timestamptz`).
			WithArgs(from, to).
			WillReturnResult(sqlmock.NewResult(0, 4))
		mock.ExpectExec(`INSERT INTO berth_concurrency_bucket_hourly`).
			WithArgs(from, to).
			WillReturnResult(sqlmock.NewResult(0, 4))
		mock.ExpectCommit()

		require.NoError(t, advisor.RollupHourlyWindow(context.Background(), from, to))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("recompute_deduplicates_coexisting_raw_and_canonical_rows_preferring_canonical", func(t *testing.T) {
		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		slotHour := now.Add(-time.Hour)
		cols := []string{
			"bucket_hour", "platform", "account_type", "plan_tier", "concurrency_level",
			"total_requests", "distinct_accounts", "err_429_count", "err_403_count",
			"err_529_count", "err_5xx_count", "stream_disconnects",
			"ttft_sample_count", "ttft_ratio_p50", "ttft_ratio_p90", "avg_duration_ms",
			"fingerprint_total", "fingerprint_substituted",
		}

		for _, canonicalFirst := range []bool{false, true} {
			db, mock, err := sqlmock.New()
			require.NoError(t, err)
			advisor := NewBerthConcurrencyAdvisor(db)

			rs := sqlmock.NewRows(cols)
			if canonicalFirst {
				rs.AddRow(slotHour, PlatformAnthropic, AccountTypeOAuth, "max_20x", 2,
					250, 4, 0, 0, 0, 0, 0, 250, 1.0, 1.05, 10000.0, 0, 0)
				rs.AddRow(slotHour, PlatformAnthropic, AccountTypeOAuth, "default_claude_max_20x", 2,
					150, 3, 0, 0, 0, 0, 0, 150, 1.0, 1.05, 10000.0, 0, 0)
			} else {
				rs.AddRow(slotHour, PlatformAnthropic, AccountTypeOAuth, "default_claude_max_20x", 2,
					150, 3, 0, 0, 0, 0, 0, 150, 1.0, 1.05, 10000.0, 0, 0)
				rs.AddRow(slotHour, PlatformAnthropic, AccountTypeOAuth, "max_20x", 2,
					250, 4, 0, 0, 0, 0, 0, 250, 1.0, 1.05, 10000.0, 0, 0)
			}
			mock.ExpectQuery(`FROM berth_concurrency_bucket_hourly`).WillReturnRows(rs)

			// Both the bucket row (max_20x) and parent row (*) must see effective_samples ~= 250.0
			// (canonical row ONLY, NOT 400.0 double-summed!) and distinct_accounts == 4.
			approx250 := floatApproxArg{want: 250.0, tol: 1e-6}
			mock.ExpectExec(`INSERT INTO berth_concurrency_recommendations`).
				WithArgs(
					PlatformAnthropic, AccountTypeOAuth, "max_20x",
					sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
					sqlmock.AnyArg(), approx250, 4,
					sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
					sqlmock.AnyArg(), sqlmock.AnyArg(),
				).
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectExec(`INSERT INTO berth_concurrency_recommendations`).
				WithArgs(
					PlatformAnthropic, AccountTypeOAuth, "*",
					sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
					sqlmock.AnyArg(), approx250, 4,
					sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
					sqlmock.AnyArg(), sqlmock.AnyArg(),
				).
				WillReturnResult(sqlmock.NewResult(0, 1))

			require.NoError(t, advisor.RecomputeAllRecommendations(context.Background(), now))
			require.NoError(t, mock.ExpectationsWereMet())
			_ = db.Close()
		}
	})
}
