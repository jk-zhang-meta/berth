//go:build unit

package repository

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"regexp"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/DATA-DOG/go-sqlmock"
	dbent "github.com/jk-zhang-meta/berth/ent"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

type captureStringArg struct {
	val string
}

func (c *captureStringArg) Match(v driver.Value) bool {
	switch s := v.(type) {
	case string:
		c.val = s
		return true
	case []byte:
		c.val = string(s)
		return true
	default:
		return false
	}
}

func TestBulkUpdate_LockedCredentialDeltasAndPendingSyncPersistence(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	t.Cleanup(func() { _ = client.Close() })

	repo := newAccountRepositoryWithSQL(client, db, nil)

	mock.ExpectBegin()
	// Locked read inside BulkUpdate tx observes:
	// - account 101: refresh_token changed (rt-old -> rt-new), prior synced seq=2 -> persist seq=3, pending=true!
	// - account 102: concurrent writer already rotated DB to rt-new, seq=1 pending=false -> unchanged, NO extra update!
	// - account 103: already has rt-new AND carries durable pending sync seq=4 pending=true -> report pending seq=4 without overwriting!
	rtNewFP := service.ComputeRefreshTokenFingerprint("", "rt-new")
	mock.ExpectQuery(`SELECT id, platform, credentials, COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)\s+FROM accounts\s+WHERE id = ANY\(\$1\)\s+AND deleted_at IS NULL\s+AND parent_account_id IS NULL\s+ORDER BY id ASC\s+FOR NO KEY UPDATE`).
		WithArgs(`{101,102,103}`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "platform", "credentials", "pending"}).
			AddRow(int64(101), service.PlatformAnthropic, []byte(`{"refresh_token":"rt-old"}`), []byte(`{"seq":2,"pending":false}`)).
			AddRow(int64(102), service.PlatformAnthropic, []byte(`{"refresh_token":"rt-new"}`), []byte(`{"seq":1,"pending":false}`)).
			AddRow(int64(103), service.PlatformOpenAI, []byte(`{"refresh_token":"rt-new"}`), []byte(`{"seq":4,"pending":true,"oauth_reauth":true,"oauth_seq":4,"rt_fp":"`+rtNewFP+`","auth_key":"refresh_token","auth_fp":"`+rtNewFP+`"}`)))

	mock.ExpectExec(`(?s)UPDATE accounts SET credentials = .*WHERE id = ANY\(\$2\) AND deleted_at IS NULL`).
		WithArgs(sqlmock.AnyArg(), `{101,102,103}`).
		WillReturnResult(sqlmock.NewResult(0, 3))

	// Only account 101 had a changed pending marker -> single atomic jsonb_set for 101 inside the same tx!
	var persisted101 captureStringArg
	mock.ExpectExec(`UPDATE accounts\s+SET extra = jsonb_set\(COALESCE\(extra, '\{\}'::jsonb\), '\{_berth_cage_cred_sync\}', \$2::jsonb, true\)\s+WHERE id = \$1 AND deleted_at IS NULL`).
		WithArgs(int64(101), &persisted101).
		WillReturnResult(sqlmock.NewResult(0, 1))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO scheduler_outbox")).
		WithArgs(service.SchedulerOutboxEventAccountBulkChanged, nil, nil, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	var report service.AccountBulkCredentialDeltaReport
	rows, err := repo.BulkUpdate(context.Background(), []int64{101, 102, 103}, service.AccountBulkUpdate{
		Credentials:             map[string]any{"refresh_token": "rt-new"},
		TrackCageCredentialSync: true,
		LockedCredentialDeltas:  &report,
	})
	require.NoError(t, err)
	require.Equal(t, int64(3), rows)
	require.True(t, report.Applied)

	require.True(t, report.Targets[101].AuthChanged)
	require.True(t, report.Targets[101].OAuthReauthUpdated)
	require.True(t, report.Targets[101].PendingSync.IsPending())
	require.Equal(t, int64(3), report.Targets[101].PendingSync.Seq)
	require.Equal(t, service.ComputeRefreshTokenFingerprint("", "rt-new"), report.Targets[101].PendingSync.RefreshTokenFP)
	parsed101 := service.ParsePendingCageCredentialSync([]byte(persisted101.val))
	require.True(t, report.Targets[101].PendingSync.Equal(parsed101),
		"persisted JSON %s must equal computed PendingSync", persisted101.val)

	require.False(t, report.Targets[102].AuthChanged)
	require.False(t, report.Targets[102].PendingSync.IsPending())
	require.Equal(t, int64(1), report.Targets[102].PendingSync.Seq)

	require.False(t, report.Targets[103].AuthChanged)
	require.True(t, report.Targets[103].PendingSync.IsPending())
	require.Equal(t, int64(4), report.Targets[103].PendingSync.Seq)
	require.True(t, report.Targets[103].PendingSync.OAuthReauth)

	require.NoError(t, mock.ExpectationsWereMet())
}

func TestClearPendingCageCredentialSync_ConditionalOnMonotonicSeq(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	repo := newAccountRepositoryWithSQL(nil, db, nil)
	mock.ExpectExec(`UPDATE accounts\s+SET extra = jsonb_set\(\s+COALESCE\(extra, '\{\}'::jsonb\),\s+'\{_berth_cage_cred_sync\}',\s+jsonb_build_object\('seq', \$2::bigint, 'pending', false\),\s+true\s+\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(\(extra -> '_berth_cage_cred_sync' ->> 'seq'\)::bigint, 0\) = \$2\s+AND COALESCE\(\(extra -> '_berth_cage_cred_sync' ->> 'pending'\)::boolean, false\) = true`).
		WithArgs(int64(77), int64(5)).
		WillReturnResult(sqlmock.NewResult(0, 1))

	require.NoError(t, repo.ClearPendingCageCredentialSync(context.Background(), 77, 5))
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestPrepareLockedCredentialSync_SingleAccountLockedDeltaAndPreservation(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	t.Cleanup(func() { _ = client.Close() })

	// 1. Metadata-only edit (PreserveCredentials=true, TrackCageCredentialSync=true) preserves
	//    existing durable _berth_cage_cred_sync (including matching OAuthReauth) from locked DB row without mutating credentials.
	lockedRTFP := service.ComputeRefreshTokenFingerprint("", "rt-locked")
	mock.ExpectQuery(`SELECT credentials, COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)\s+FROM accounts\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR NO KEY UPDATE`).
		WithArgs(int64(88)).
		WillReturnRows(sqlmock.NewRows([]string{"credentials", "pending"}).
			AddRow(
				[]byte(`{"refresh_token":"rt-locked","grok_refresh_token":"grt-locked"}`),
				[]byte(`{"seq":7,"pending":true,"oauth_reauth":true,"oauth_seq":7,"rt_fp":"`+lockedRTFP+`","auth_key":"refresh_token","auth_fp":"`+lockedRTFP+`"}`),
			))

	acc := &service.Account{
		ID:       88,
		Platform: service.PlatformGrok,
	}
	var report service.AccountCredentialChangeReport
	pending, err := prepareLockedCredentialSync(context.Background(), client, acc, service.AccountBillingSettingsUpdate{
		PreserveCredentials:     true,
		TrackCageCredentialSync: true,
		LockedCredentialDelta:   &report,
	})
	require.NoError(t, err)
	require.True(t, report.Applied)
	require.False(t, report.AuthChanged)
	require.True(t, pending.IsPending())
	require.Equal(t, int64(7), pending.Seq)
	require.True(t, pending.OAuthReauth)

	// 2. Credential edit omitting grok_refresh_token preserves locked grok_refresh_token,
	//    detects new refresh_token against locked row, and advances monotonic seq 3 -> 4 with rt_fp.
	mock.ExpectQuery(`SELECT credentials, COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)\s+FROM accounts\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR NO KEY UPDATE`).
		WithArgs(int64(89)).
		WillReturnRows(sqlmock.NewRows([]string{"credentials", "pending"}).
			AddRow([]byte(`{"refresh_token":"rt-old","grok_refresh_token":"grt-locked"}`), []byte(`{"seq":3,"pending":false}`)))

	acc2 := &service.Account{
		ID:          89,
		Platform:    service.PlatformGrok,
		Credentials: map[string]any{"refresh_token": "rt-fresh", "base_url": "https://api.x.ai"},
	}
	var report2 service.AccountCredentialChangeReport
	pending2, err := prepareLockedCredentialSync(context.Background(), client, acc2, service.AccountBillingSettingsUpdate{
		PreserveLockedSensitiveCreds: true,
		TrackCageCredentialSync:      true,
		ExplicitSensitiveKeys:        map[string]struct{}{"refresh_token": {}},
		LockedCredentialDelta:        &report2,
	})
	require.NoError(t, err)
	require.True(t, report2.Applied)
	require.True(t, report2.AuthChanged)
	require.True(t, report2.OAuthReauthUpdated)
	require.Equal(t, "grt-locked", acc2.Credentials["grok_refresh_token"])
	require.Equal(t, "rt-fresh", acc2.Credentials["refresh_token"])
	require.True(t, pending2.IsPending())
	require.Equal(t, int64(4), pending2.Seq)
	require.True(t, pending2.OAuthReauth)
	require.Equal(t, service.ComputeRefreshTokenFingerprint("", "rt-fresh"), pending2.RefreshTokenFP)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBulkUpdate_PendingSyncPersistenceValidatesRowsAffected(t *testing.T) {
	rowsErrBoom := errors.New("rows affected boom")
	for _, tc := range []struct {
		name            string
		result          driver.Result
		wantErrIs       error
		wantErrContains string
	}{
		{
			name:            "zero rows affected rolls back",
			result:          sqlmock.NewResult(0, 0),
			wantErrContains: "expected 1 row, got 0",
		},
		{
			name:      "rows affected driver error rolls back",
			result:    sqlmock.NewErrorResult(rowsErrBoom),
			wantErrIs: rowsErrBoom,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
			t.Cleanup(func() { _ = client.Close() })

			repo := newAccountRepositoryWithSQL(client, db, nil)

			mock.ExpectBegin()
			mock.ExpectQuery(`SELECT id, platform, credentials, COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)`).
				WithArgs(`{201}`).
				WillReturnRows(sqlmock.NewRows([]string{"id", "platform", "credentials", "pending"}).
					AddRow(int64(201), service.PlatformAnthropic, []byte(`{"refresh_token":"rt-old"}`), []byte(`null`)))
			mock.ExpectExec(`(?s)UPDATE accounts SET credentials = .*WHERE id = ANY\(\$2\) AND deleted_at IS NULL`).
				WithArgs(sqlmock.AnyArg(), `{201}`).
				WillReturnResult(sqlmock.NewResult(0, 1))
			mock.ExpectExec(`UPDATE accounts\s+SET extra = jsonb_set\(COALESCE\(extra, '\{\}'::jsonb\), '\{_berth_cage_cred_sync\}', \$2::jsonb, true\)\s+WHERE id = \$1 AND deleted_at IS NULL`).
				WithArgs(int64(201), sqlmock.AnyArg()).
				WillReturnResult(tc.result)
			mock.ExpectRollback()

			var report service.AccountBulkCredentialDeltaReport
			_, err = repo.BulkUpdate(context.Background(), []int64{201}, service.AccountBulkUpdate{
				Credentials:             map[string]any{"refresh_token": "rt-new"},
				TrackCageCredentialSync: true,
				LockedCredentialDeltas:  &report,
			})
			require.Error(t, err)
			if tc.wantErrIs != nil {
				require.ErrorIs(t, err, tc.wantErrIs)
			}
			if tc.wantErrContains != "" {
				require.ErrorContains(t, err, tc.wantErrContains)
			}
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

func TestBulkUpdate_PersistsRevokedPendingOAuthMarkerWhenAuthUnchanged(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	t.Cleanup(func() { _ = client.Close() })

	repo := newAccountRepositoryWithSQL(client, db, nil)

	// Account 301 has pending OAuth authorization bound to (cid-old, rt-1).
	// A bulk patch updating ONLY client_id -> cid-new leaves authChanged == false,
	// yet revokes carried OAuthReauth on the pending marker; the revoked marker
	// MUST be persisted to accounts.extra and match report.Targets[301].PendingSync.
	// Account 302 already has client_id == cid-new so its pending marker is unchanged
	// and MUST NOT trigger a redundant jsonb_set write.
	// Account 303 has pending=false so its marker is unchanged and MUST NOT write.
	fpOld301 := service.ComputeRefreshTokenFingerprint("cid-old", "rt-1")
	fpNew302 := service.ComputeRefreshTokenFingerprint("cid-new", "rt-2")

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT id, platform, credentials, COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)\s+FROM accounts\s+WHERE id = ANY\(\$1\)\s+AND deleted_at IS NULL\s+AND parent_account_id IS NULL\s+ORDER BY id ASC\s+FOR NO KEY UPDATE`).
		WithArgs(`{301,302,303}`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "platform", "credentials", "pending"}).
			AddRow(int64(301), service.PlatformAnthropic, []byte(`{"refresh_token":"rt-1","client_id":"cid-old"}`), []byte(`{"seq":5,"pending":true,"oauth_reauth":true,"oauth_seq":5,"rt_fp":"`+fpOld301+`","auth_key":"refresh_token","auth_fp":"`+fpOld301+`"}`)).
			AddRow(int64(302), service.PlatformAnthropic, []byte(`{"refresh_token":"rt-2","client_id":"cid-new"}`), []byte(`{"seq":6,"pending":true,"oauth_reauth":true,"oauth_seq":6,"rt_fp":"`+fpNew302+`","auth_key":"refresh_token","auth_fp":"`+fpNew302+`"}`)).
			AddRow(int64(303), service.PlatformAnthropic, []byte(`{"refresh_token":"rt-3","client_id":"cid-old"}`), []byte(`{"seq":2,"pending":false}`)))

	mock.ExpectExec(`(?s)UPDATE accounts SET credentials = .*WHERE id = ANY\(\$2\) AND deleted_at IS NULL`).
		WithArgs(sqlmock.AnyArg(), `{301,302,303}`).
		WillReturnResult(sqlmock.NewResult(0, 3))

	var persisted301 captureStringArg
	mock.ExpectExec(`UPDATE accounts\s+SET extra = jsonb_set\(COALESCE\(extra, '\{\}'::jsonb\), '\{_berth_cage_cred_sync\}', \$2::jsonb, true\)\s+WHERE id = \$1 AND deleted_at IS NULL`).
		WithArgs(int64(301), &persisted301).
		WillReturnResult(sqlmock.NewResult(0, 1))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO scheduler_outbox")).
		WithArgs(service.SchedulerOutboxEventAccountBulkChanged, nil, nil, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectCommit()

	var report service.AccountBulkCredentialDeltaReport
	rows, err := repo.BulkUpdate(context.Background(), []int64{301, 302, 303}, service.AccountBulkUpdate{
		Credentials:             map[string]any{"client_id": "cid-new"},
		TrackCageCredentialSync: true,
		LockedCredentialDeltas:  &report,
	})
	require.NoError(t, err)
	require.Equal(t, int64(3), rows)
	require.True(t, report.Applied)

	// Account 301: authChanged == false, yet revoked marker is both computed and persisted identically.
	require.False(t, report.Targets[301].AuthChanged)
	require.False(t, report.Targets[301].OAuthReauthUpdated)
	require.NotNil(t, report.Targets[301].PendingSync)
	require.Equal(t, &service.PendingCageCredentialSync{
		Seq:     5,
		Pending: true,
	}, report.Targets[301].PendingSync)

	parsed301 := service.ParsePendingCageCredentialSync([]byte(persisted301.val))
	require.True(t, report.Targets[301].PendingSync.Equal(parsed301),
		"persisted marker %s must match computed marker %+v", persisted301.val, report.Targets[301].PendingSync)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal([]byte(persisted301.val), &rawMap))
	require.Equal(t, map[string]any{
		"seq":     float64(5),
		"pending": true,
	}, rawMap, "revoked pending marker must strip oauth_reauth, oauth_seq, rt_fp, auth_key, and auth_fp")

	// Account 302 & 303: unchanged markers, zero extra DB writes (enforced by sqlmock expectations).
	require.False(t, report.Targets[302].AuthChanged)
	require.True(t, report.Targets[302].PendingSync.IsPending())
	require.True(t, report.Targets[302].PendingSync.OAuthReauth)
	require.Equal(t, int64(6), report.Targets[302].PendingSync.Seq)

	require.False(t, report.Targets[303].AuthChanged)
	require.False(t, report.Targets[303].PendingSync.IsPending())
	require.Equal(t, int64(2), report.Targets[303].PendingSync.Seq)

	require.NoError(t, mock.ExpectationsWereMet())
}
