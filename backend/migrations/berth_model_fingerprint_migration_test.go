package migrations

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBerthModelFingerprintMigration(t *testing.T) {
	b, err := os.ReadFile("263_berth_model_fingerprint_tests.sql")
	require.NoError(t, err)
	sql := string(b)
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS berth_fingerprint_tests",
		"berth_fp_account_latest_idx",
		"berth_fp_account_model_latest_idx",
		"berth_fp_account_idempotency_uidx",
		"berth_fp_account_running_uidx",
		"ADD COLUMN IF NOT EXISTS fingerprint_total INTEGER NOT NULL DEFAULT 0",
		"ADD COLUMN IF NOT EXISTS fingerprint_substituted INTEGER NOT NULL DEFAULT 0",
		"DROP COLUMN IF EXISTS pelican_total",
		"DROP COLUMN IF EXISTS pelican_failed",
		"DELETE FROM berth_concurrency_recommendations",
		"DROP TABLE IF EXISTS pelican_tests;",
	} {
		require.True(t, strings.Contains(sql, want), "migration 263 missing %q", want)
	}
	// Historical Pelican counters must NEVER be renamed into fingerprint counters.
	require.False(t, strings.Contains(strings.ToUpper(sql), "RENAME COLUMN"),
		"migration 263 must not rename legacy Pelican counters into fingerprint counters")
}
