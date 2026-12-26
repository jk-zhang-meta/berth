//go:build unit

package service

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
	"github.com/jk-zhang-meta/berth/internal/pkg/antigravity"
	"github.com/jk-zhang-meta/berth/internal/pkg/cage"
	"github.com/jk-zhang-meta/berth/internal/pkg/claude"
	"github.com/jk-zhang-meta/berth/internal/pkg/xai"
	"github.com/stretchr/testify/require"
)

func TestDeriveGeoIdentity_NeverHardcodesZhCN(t *testing.T) {
	us := DeriveGeoIdentity("US", "America/New_York")
	require.Equal(t, "America/New_York", us.Timezone)
	require.Equal(t, "en_US.UTF-8", us.Locale)
	require.Equal(t, "en-US,en;q=0.9", us.AcceptLanguage)
	require.Equal(t, "en-US", us.OAILanguage)

	jp := DeriveGeoIdentity("jp", "")
	require.Equal(t, "Asia/Tokyo", jp.Timezone)
	require.Equal(t, "ja_JP.UTF-8", jp.Locale)
	require.Contains(t, jp.AcceptLanguage, "ja-JP")
	require.Equal(t, "ja-JP", jp.OAILanguage)

	unknown := DeriveGeoIdentity("", "")
	require.Equal(t, "UTC", unknown.Timezone)
	require.Equal(t, "en-US", unknown.OAILanguage)
	require.NotContains(t, unknown.AcceptLanguage, "zh-CN")
	require.NotEqual(t, "zh-CN", unknown.OAILanguage)

	// DeriveOAILanguageFromAccount uses proxy exit country/timezone.
	acc := &Account{Proxy: &Proxy{ExitCountryCode: "DE", ExitTimezone: "Europe/Berlin"}}
	oaiLang, acceptLang := DeriveOAILanguageFromAccount(acc)
	require.Equal(t, "de-DE", oaiLang)
	require.Contains(t, acceptLang, "de-DE")
}

func TestCageDeterministicIdentityAndHostnameSanity(t *testing.T) {
	seed, err := GenerateConvergenceSeed()
	require.NoError(t, err)
	require.Len(t, seed, 32)

	claudeDev := DeriveClaudeDeviceID(seed)
	require.Len(t, claudeDev, 64)
	require.Equal(t, claudeDev, DeriveClaudeDeviceID(seed))
	for _, r := range claudeDev {
		require.True(t, (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'), "must be lowercase hex")
	}

	codexID := DeriveCodexInstallationID(seed)
	parsedCodex, err := uuid.Parse(codexID)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(4), parsedCodex.Version())
	require.Equal(t, codexID, DeriveCodexInstallationID(seed))

	xaiID := DeriveXAIClientIdentifier(seed)
	parsedXAI, err := uuid.Parse(xaiID)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(4), parsedXAI.Version())
	require.NotEqual(t, codexID, xaiID)

	for _, osName := range []string{"MacOS", "Windows", "Linux"} {
		alias := DeriveHostnameAlias(seed, osName)
		require.NotEmpty(t, alias)
		lower := strings.ToLower(alias)
		require.NotContains(t, lower, "berth")
		require.NotContains(t, lower, "cage")
		require.NotContains(t, lower, "proxy")
		require.NotContains(t, lower, "sub2api")
	}
}

func TestCheckExitDrift_PoliciesAndIPv4Enforcement(t *testing.T) {
	anchor := &AccountCageExitAnchor{
		ExitIP:          "198.51.100.10",
		ExitCountryCode: "US",
		ExitCity:        "Los Angeles",
		ExitASN:         "AS7922",
	}

	// Same IPv4 matches all policies.
	same := &ProxyExitInfo{IP: "198.51.100.10", CountryCode: "US", City: "Los Angeles", ASN: "AS7922"}
	for _, pol := range []string{CageDriftPolicySameIP, CageDriftPolicySameASNCity, CageDriftPolicySameCountry} {
		drifted, _ := CheckExitDrift(anchor, same, pol)
		require.False(t, drifted, "policy %s should not drift", pol)
	}

	// Different IP in same city+ASN drifts under same_ip, passes under same_asn_city & same_country.
	diffIP := &ProxyExitInfo{IP: "198.51.100.11", CountryCode: "US", City: "Los Angeles", ASN: "AS7922"}
	drifted, reason := CheckExitDrift(anchor, diffIP, CageDriftPolicySameIP)
	require.True(t, drifted)
	require.Contains(t, reason, "exit_ip_drifted")

	drifted, _ = CheckExitDrift(anchor, diffIP, CageDriftPolicySameASNCity)
	require.False(t, drifted)

	// Different city drifts under same_asn_city, passes under same_country.
	diffCity := &ProxyExitInfo{IP: "198.51.100.12", CountryCode: "US", City: "Seattle", ASN: "AS7922"}
	drifted, reason = CheckExitDrift(anchor, diffCity, CageDriftPolicySameASNCity)
	require.True(t, drifted)
	require.Contains(t, reason, "exit_city_drifted")

	drifted, _ = CheckExitDrift(anchor, diffCity, CageDriftPolicySameCountry)
	require.False(t, drifted)

	// Different country drifts under same_country.
	diffCountry := &ProxyExitInfo{IP: "203.0.113.5", CountryCode: "JP", City: "Tokyo", ASN: "AS2516"}
	drifted, reason = CheckExitDrift(anchor, diffCountry, CageDriftPolicySameCountry)
	require.True(t, drifted)
	require.Contains(t, reason, "exit_country_drifted")

	// IPv6 exit observation ALWAYS fails closed.
	ipv6Obs := &ProxyExitInfo{IP: "2606:4700:4700::1111", CountryCode: "US", City: "Los Angeles", ASN: "AS7922"}
	drifted, reason = CheckExitDrift(anchor, ipv6Obs, CageDriftPolicySameCountry)
	require.True(t, drifted)
	require.Contains(t, reason, "non_ipv4_exit_observed")
}

func TestBerthAccountCageService_ProvisionAnchorAndQuarantineOnDrift(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	pool := cage.NewCageTransportPool()
	svc := NewBerthAccountCageService(db, pool)
	now := time.Now().UTC()

	// 1. Provision requires proxy_id > 0.
	_, err = svc.ProvisionCage(context.Background(), ProvisionCageInput{AccountID: 10, Platform: PlatformAnthropic, ProxyID: 0})
	require.ErrorIs(t, err, ErrCageProxyRequired)

	// 2. Provision succeeds with 32-byte seed & derived fields.
	mock.ExpectQuery(`INSERT INTO account_cages`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "gate_state", "gate_epoch", "credential_version", "created_at", "updated_at"}).
			AddRow(int64(77), "closed", int64(1), int64(1), now, now))

	provisioned, err := svc.ProvisionCage(context.Background(), ProvisionCageInput{
		AccountID:       10,
		Platform:        PlatformAnthropic,
		ProxyID:         5,
		ExitCountryCode: "JP",
		ExitTimezone:    "Asia/Tokyo",
	})
	require.NoError(t, err)
	require.Equal(t, int64(77), provisioned.ID)
	require.Equal(t, "Asia/Tokyo", provisioned.Timezone)
	require.Equal(t, "ja-JP", provisioned.OAILanguage)
	require.Len(t, provisioned.ConvergenceSeed, 32)
	require.Len(t, provisioned.ClaudeDeviceID, 64)

	// 3. First-use exit anchor locks cage and opens live gate.
	mock.ExpectBegin()
	mock.ExpectQuery(`INSERT INTO account_cage_exit_anchors`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "anchored_at"}).AddRow(int64(900), now))
	mock.ExpectExec(`UPDATE account_cages`).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	anchor, err := svc.AnchorFirstUseExit(context.Background(), 77, 5, &ProxyExitInfo{
		IP:          "198.51.100.20",
		CountryCode: "JP",
		City:        "Tokyo",
		Timezone:    "Asia/Tokyo",
		ASN:         "AS2516",
		ISP:         "KDDI",
	}, "ipwho.is")
	require.NoError(t, err)
	require.Equal(t, "198.51.100.20", anchor.ExitIP)
	require.Equal(t, cage.GateOpen, svc.LiveGate(77).Snapshot().State)

	// 4. Drift check detects IP jump -> quarantines DB + bumps live gate epoch!
	cageCols := []string{
		"id", "account_id", "proxy_id",
		"landing_binding_mode", "egress_policy", "allow_ipv6", "allow_udp", "dns_mode", "drift_policy",
		"timezone", "locale", "accept_language", "oai_language",
		"tls_oauth_profile_id", "tls_inference_profile_id",
		"client_os", "client_os_version", "client_arch", "client_runtime", "client_runtime_version",
		"client_app_version", "user_agent_oauth", "user_agent_inference", "originator", "hostname_alias",
		"convergence_seed", "claude_device_id", "codex_installation_id", "xai_client_identifier", "extra_identity",
		"gate_state", "gate_epoch", "lease_expires_at", "last_verified_at", "last_error",
		"credential_version", "locked_at", "created_at", "updated_at",
	}
	mock.ExpectQuery(`SELECT id, account_id, proxy_id`).
		WithArgs(int64(77)).
		WillReturnRows(sqlmock.NewRows(cageCols).AddRow(
			int64(77), int64(10), int64(5),
			"exclusive_1to1", "strict_proxy_only", false, false, "proxy_doh_ipv4_only", "same_ip",
			"Asia/Tokyo", "ja_JP.UTF-8", "ja-JP,ja;q=0.9", "ja-JP",
			nil, nil,
			"MacOS", "15.3.1", "arm64", "node", "v24.11.0",
			"2.1.220", "axios/1.15.2", "claude-cli/2.1.220 (external, cli)", "", "MacBook-Pro-a1b2",
			provisioned.ConvergenceSeed, provisioned.ClaudeDeviceID, provisioned.CodexInstallationID, provisioned.XAIClientIdentifier, []byte(`{}`),
			"open", int64(1), now.Add(90*time.Second), now, "",
			int64(1), now, now, now,
		))

	anchorCols := []string{
		"id", "cage_id", "anchor_version", "is_active", "proxy_id",
		"host", "exit_country_code", "exit_region", "exit_city", "exit_timezone",
		"exit_asn", "exit_isp", "probe_source", "reason", "anchored_by", "anchored_at",
	}
	mock.ExpectQuery(`SELECT id, cage_id, anchor_version`).
		WithArgs(int64(77)).
		WillReturnRows(sqlmock.NewRows(anchorCols).AddRow(
			int64(900), int64(77), 1, true, int64(5),
			"198.51.100.20", "JP", "Tokyo", "Tokyo", "Asia/Tokyo",
			"AS2516", "KDDI", "ipwho.is", "first_use", "system", now,
		))

	mock.ExpectQuery(`UPDATE account_cages\s+SET gate_state = 'quarantined'`).
		WithArgs(int64(77), "exit_ip_drifted:198.51.100.20->203.0.113.99").
		WillReturnRows(sqlmock.NewRows([]string{"gate_epoch"}).AddRow(int64(2)))

	prevEpoch := svc.LiveGate(77).Snapshot().Epoch
	drifted, reason, err := svc.VerifyExitAndCheckDrift(context.Background(), 77, &ProxyExitInfo{
		IP:          "203.0.113.99",
		CountryCode: "JP",
		City:        "Tokyo",
		ASN:         "AS2516",
	})
	require.NoError(t, err)
	require.True(t, drifted)
	require.Equal(t, "exit_ip_drifted:198.51.100.20->203.0.113.99", reason)
	require.Equal(t, cage.GateQuarantined, svc.LiveGate(77).Snapshot().State)
	require.Equal(t, prevEpoch+1, svc.LiveGate(77).Snapshot().Epoch)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthAccountCageService_SyncStaleAppVersions(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())

	wantClaudeVer := strings.TrimSpace(claude.CLIVersion())
	if wantClaudeVer == "" {
		wantClaudeVer = claude.CLICurrentVersion
	}
	wantCodexVer := maxNonEmptySemver(CodexCanonicalClientVersion(), codexUpstreamMinVersion)
	wantAGVer := strings.TrimSpace(antigravity.GetDefaultUserAgentVersion())
	if wantAGVer == "" {
		wantAGVer = antigravity.DefaultUserAgentVersion
	}
	wantGrokVer := strings.TrimSpace(xai.ResolveCLIVersion())
	if wantGrokVer == "" {
		wantGrokVer = xai.CLIClientVersion
	}

	cols := []string{"id", "platform", "client_app_version", "client_os", "client_os_version", "client_arch"}
	mock.ExpectQuery(`SELECT c\.id, LOWER\(a\.platform\), COALESCE\(c\.client_app_version, ''\)`).
		WillReturnRows(sqlmock.NewRows(cols).
			AddRow(int64(1), "anthropic", "2.1.220", "MacOS", "15.3.1", "arm64").
			AddRow(int64(2), "openai", "0.110.0", "MacOS", "15.3.1", "arm64").
			AddRow(int64(3), "antigravity", "1.19.0", "Linux", "6.8", "x86_64").
			AddRow(int64(4), "grok", "0.0.1", "Windows", "11", "x86_64").
			AddRow(int64(5), "anthropic", wantClaudeVer, "MacOS", "15.3.1", "arm64").
			AddRow(int64(6), "openai", "99.0.0", "Linux", "6.8", "x86_64").
			AddRow(int64(7), "anthropic", "", "Linux", "6.8", "x86_64").
			AddRow(int64(8), "openai", "0.109.0", "Linux", "6.8", "x86_64"))

	// 1. Anthropic: updates ONLY client_app_version + user_agent_inference with CAS on observed version.
	mock.ExpectExec(`UPDATE account_cages\s+SET client_app_version = \$2,\s+user_agent_inference = \$3,\s+updated_at = NOW\(\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(client_app_version, ''\) = \$4`).
		WithArgs(int64(1), wantClaudeVer, "claude-cli/"+wantClaudeVer+" (external, cli)", "2.1.220").
		WillReturnResult(sqlmock.NewResult(0, 1))

	// 2. OpenAI: updates client_app_version + inference UA + OAuth UA preserving MacOS/15.3.1/arm64 with CAS.
	wantCodexUA := "codex_cli_rs/" + wantCodexVer + " (Mac OS 15.3.1; arm64)"
	mock.ExpectExec(`UPDATE account_cages\s+SET client_app_version = \$2,\s+user_agent_inference = \$3,\s+user_agent_oauth = \$4,\s+updated_at = NOW\(\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(client_app_version, ''\) = \$5`).
		WithArgs(int64(2), wantCodexVer, wantCodexUA, wantCodexUA, "0.110.0").
		WillReturnResult(sqlmock.NewResult(0, 1))

	// 3. Antigravity: preserves Linux/x86_64 -> linux/amd64 with CAS.
	wantAGUA := "antigravity/hub/" + wantAGVer + " linux/amd64"
	mock.ExpectExec(`UPDATE account_cages\s+SET client_app_version = \$2,\s+user_agent_inference = \$3,\s+user_agent_oauth = \$4,\s+updated_at = NOW\(\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(client_app_version, ''\) = \$5`).
		WithArgs(int64(3), wantAGVer, wantAGUA, wantAGUA, "1.19.0").
		WillReturnResult(sqlmock.NewResult(0, 1))

	// 4. Grok: preserves Windows/x86_64 -> windows; x86_64 with CAS.
	wantGrokUA := "grok-pager/" + wantGrokVer + " grok-shell/" + wantGrokVer + " (windows; x86_64)"
	mock.ExpectExec(`UPDATE account_cages\s+SET client_app_version = \$2,\s+user_agent_inference = \$3,\s+user_agent_oauth = \$4,\s+updated_at = NOW\(\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(client_app_version, ''\) = \$5`).
		WithArgs(int64(4), wantGrokVer, wantGrokUA, wantGrokUA, "0.0.1").
		WillReturnResult(sqlmock.NewResult(0, 1))

	// 5 & 6 skipped (equal and strictly newer).
	// 7. Empty client_app_version gets populated upward with CAS matching ''.
	mock.ExpectExec(`UPDATE account_cages\s+SET client_app_version = \$2,\s+user_agent_inference = \$3,\s+updated_at = NOW\(\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(client_app_version, ''\) = \$4`).
		WithArgs(int64(7), wantClaudeVer, "claude-cli/"+wantClaudeVer+" (external, cli)", "").
		WillReturnResult(sqlmock.NewResult(0, 1))

	// 8. Concurrent newer process already bumped version -> CAS predicate matches 0 rows (no downgrade).
	wantCodexLinuxUA := "codex_cli_rs/" + wantCodexVer + " (Ubuntu 24.04; x86_64)"
	mock.ExpectExec(`UPDATE account_cages\s+SET client_app_version = \$2,\s+user_agent_inference = \$3,\s+user_agent_oauth = \$4,\s+updated_at = NOW\(\)\s+WHERE id = \$1\s+AND deleted_at IS NULL\s+AND COALESCE\(client_app_version, ''\) = \$5`).
		WithArgs(int64(8), wantCodexVer, wantCodexLinuxUA, wantCodexLinuxUA, "0.109.0").
		WillReturnResult(sqlmock.NewResult(0, 0))

	updated, err := svc.SyncStaleAppVersions(context.Background())
	require.NoError(t, err)
	require.Equal(t, 5, updated)
	require.NoError(t, mock.ExpectationsWereMet())
}

type captureTimeArg struct {
	got time.Time
}

func (c *captureTimeArg) Match(v driver.Value) bool {
	t, ok := v.(time.Time)
	if !ok {
		return false
	}
	c.got = t
	return true
}

func expectCageLookup(mock sqlmock.Sqlmock, accountID, cageID int64) {
	mock.ExpectQuery(`SELECT id\s+FROM account_cages\s+WHERE account_id = \$1 AND deleted_at IS NULL`).
		WithArgs(accountID).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(cageID))
}

func expectAuthoritativeAccountSync(mock sqlmock.Sqlmock, accountID int64, rawCredsJSON, rawSyncJSON string) {
	mock.ExpectQuery(`SELECT COALESCE\(credentials, '\{\}'::jsonb\),\s+COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)\s+FROM accounts\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR SHARE`).
		WithArgs(accountID).
		WillReturnRows(sqlmock.NewRows([]string{"credentials", "pending"}).AddRow([]byte(rawCredsJSON), []byte(rawSyncJSON)))
}

func expectCageLockedRow(mock sqlmock.Sqlmock, cageID int64, gateState, lastError string, lastSyncSeq int64) {
	mock.ExpectQuery(`SELECT id,\s+COALESCE\(gate_state, ''\),\s+COALESCE\(last_error, ''\),\s+COALESCE\(NULLIF\(extra_identity ->> 'last_cred_sync_seq', ''\)::bigint, 0\)\s+FROM account_cages\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR UPDATE`).
		WithArgs(cageID).
		WillReturnRows(sqlmock.NewRows([]string{"id", "gate_state", "last_error", "last_sync_seq"}).
			AddRow(cageID, gateState, lastError, lastSyncSeq))
}

func TestBerthAccountCageService_BumpCredentialVersionLegacyIsIncrementOnly(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
	svc.LiveGate(5).Quarantine("oauth_refresh_unknown_quarantined")

	expectCageLookup(mock, 42, 5)
	mock.ExpectBegin()
	expectCageLockedRow(mock, 5, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400 invalid_grant", 0)
	// Legacy unsequenced BumpCredentialVersionForAccount MUST ONLY increment credential_version
	// and NEVER reopen DB or LiveGate (even on oauth_refresh_ quarantine).
	mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ 1,\s+updated_at = NOW\(\)\s+WHERE id = \$1 AND deleted_at IS NULL`).
		WithArgs(int64(5)).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	require.NoError(t, svc.BumpCredentialVersionForAccount(context.Background(), 42))
	require.Equal(t, cage.GateQuarantined, svc.LiveGate(5).Snapshot().State)
	require.Equal(t, "oauth_refresh_unknown_quarantined: 400 invalid_grant", svc.LiveGate(5).Snapshot().LastReason)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthAccountCageService_SyncCredentialVersionAutoReopensOAuthQuarantine(t *testing.T) {
	t.Run("reopens oauth_refresh_unknown_quarantined in DB and LiveGate", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		svc.LiveGate(5).Quarantine("oauth_refresh_unknown_quarantined")
		require.Equal(t, cage.GateQuarantined, svc.LiveGate(5).Snapshot().State)

		atFreshFP := computeCredentialValueFingerprint("at-fresh")
		expectCageLookup(mock, 42, 5)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 42, `{"access_token":"at-fresh"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"auth_key":"access_token","auth_fp":"`+atFreshFP+`"}`)
		expectCageLockedRow(mock, 5, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400 invalid_grant", 0)
		mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open',\s+gate_epoch = gate_epoch \+ 1,\s+lease_expires_at = \$2,\s+last_error = NULL,[\s\S]*last_oauth_reauth_cred_ver[\s\S]*WHERE id = \$1\s+AND deleted_at IS NULL\s+AND gate_state = 'quarantined'\s+AND LEFT\(COALESCE\(last_error, ''\), 14\) = 'oauth_refresh_'`).
			WithArgs(int64(5), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		err = svc.SyncCredentialVersionForAccount(context.Background(), 42, PlatformAnthropic, &PendingCageCredentialSync{
			Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1, AuthCredKey: "access_token", AuthCredFP: atFreshFP,
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateOpen, svc.LiveGate(5).Snapshot().State)
		require.Empty(t, svc.LiveGate(5).Snapshot().LastReason)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("reopens oauth_refresh_stale_pending in DB and LiveGate", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		svc.LiveGate(9).Quarantine("oauth_refresh_stale_pending")

		atFreshFP := computeCredentialValueFingerprint("at-fresh")
		expectCageLookup(mock, 43, 9)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 43, `{"access_token":"at-fresh"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"auth_key":"access_token","auth_fp":"`+atFreshFP+`"}`)
		expectCageLockedRow(mock, 9, CageGateStateQuarantined, "oauth_refresh_stale_pending: pending refresh timed out", 0)
		mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open'`).
			WithArgs(int64(9), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		err = svc.SyncCredentialVersionForAccount(context.Background(), 43, PlatformOpenAI, &PendingCageCredentialSync{
			Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1, AuthCredKey: "access_token", AuthCredFP: atFreshFP,
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateOpen, svc.LiveGate(9).Snapshot().State)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("reopens post-restart closed LiveGate when DB row was oauth_refresh quarantined", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		require.Equal(t, cage.GateClosed, svc.LiveGate(12).Snapshot().State)

		atFreshFP := computeCredentialValueFingerprint("at-fresh")
		expectCageLookup(mock, 44, 12)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 44, `{"access_token":"at-fresh"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"auth_key":"access_token","auth_fp":"`+atFreshFP+`"}`)
		expectCageLockedRow(mock, 12, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: EOF", 0)
		mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open'`).
			WithArgs(int64(12), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		err = svc.SyncCredentialVersionForAccount(context.Background(), 44, PlatformAnthropic, &PendingCageCredentialSync{
			Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1, AuthCredKey: "access_token", AuthCredFP: atFreshFP,
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateOpen, svc.LiveGate(12).Snapshot().State)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("non-OAuth quarantines, leading whitespace, and closed cages stay strictly fail-closed", func(t *testing.T) {
		cases := []struct {
			name          string
			cageID        int64
			gateState     string
			lastError     string
			liveReason    string
			expectedState cage.GateState
		}{
			{
				name:          "ip drift quarantine stays quarantined",
				cageID:        21,
				gateState:     CageGateStateQuarantined,
				lastError:     "exit_ip_drifted:198.51.100.1->203.0.113.99",
				liveReason:    "exit_ip_drifted:198.51.100.1->203.0.113.99",
				expectedState: cage.GateQuarantined,
			},
			{
				name:          "manual admin quarantine stays quarantined",
				cageID:        22,
				gateState:     CageGateStateQuarantined,
				lastError:     "manual_admin_lock",
				liveReason:    "manual_admin_lock",
				expectedState: cage.GateQuarantined,
			},
			{
				name:          "leading whitespace before prefix stays quarantined",
				cageID:        25,
				gateState:     CageGateStateQuarantined,
				lastError:     " oauth_refresh_unknown_quarantined: spoof",
				liveReason:    " oauth_refresh_unknown_quarantined",
				expectedState: cage.GateQuarantined,
			},
			{
				name:          "empty last_error quarantine stays quarantined",
				cageID:        23,
				gateState:     CageGateStateQuarantined,
				lastError:     "",
				liveReason:    "",
				expectedState: cage.GateQuarantined,
			},
			{
				name:          "closed cage never auto-opens even with oauth_refresh last_error",
				cageID:        24,
				gateState:     CageGateStateClosed,
				lastError:     "oauth_refresh_unknown_quarantined: stale",
				liveReason:    "",
				expectedState: cage.GateClosed,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db, mock, err := sqlmock.New()
				require.NoError(t, err)
				defer func() { _ = db.Close() }()

				svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
				if tc.expectedState == cage.GateQuarantined {
					svc.LiveGate(tc.cageID).Quarantine(tc.liveReason)
				}

				atFreshFP := computeCredentialValueFingerprint("at-fresh")
				expectCageLookup(mock, 100+tc.cageID, tc.cageID)
				mock.ExpectBegin()
				expectAuthoritativeAccountSync(mock, 100+tc.cageID, `{"access_token":"at-fresh"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"auth_key":"access_token","auth_fp":"`+atFreshFP+`"}`)
				expectCageLockedRow(mock, tc.cageID, tc.gateState, tc.lastError, 0)
				mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3,[\s\S]*last_oauth_reauth_cred_ver`).
					WithArgs(tc.cageID, int64(1), int64(1)).
					WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectCommit()

				err = svc.SyncCredentialVersionForAccount(context.Background(), 100+tc.cageID, PlatformAnthropic, &PendingCageCredentialSync{
					Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1, AuthCredKey: "access_token", AuthCredFP: atFreshFP,
				})
				require.NoError(t, err)
				require.Equal(t, tc.expectedState, svc.LiveGate(tc.cageID).Snapshot().State)
				require.NoError(t, mock.ExpectationsWereMet())
			})
		}
	})

	t.Run("LiveGate IP-drift quarantine preserves durable DB quarantine (zero split-brain)", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		svc.LiveGate(30).Quarantine("exit_ip_drifted:1.2.3.4->5.6.7.8")

		atFreshFP := computeCredentialValueFingerprint("at-fresh")
		expectCageLookup(mock, 300, 30)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 300, `{"access_token":"at-fresh"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"auth_key":"access_token","auth_fp":"`+atFreshFP+`"}`)
		expectCageLockedRow(mock, 30, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: old", 0)
		// Must ONLY increment credential_version and NEVER flip DB gate_state to 'open'!
		mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3,[\s\S]*last_oauth_reauth_cred_ver`).
			WithArgs(int64(30), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		err = svc.SyncCredentialVersionForAccount(context.Background(), 300, PlatformAnthropic, &PendingCageCredentialSync{
			Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1, AuthCredKey: "access_token", AuthCredFP: atFreshFP,
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, svc.LiveGate(30).Snapshot().State)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("unsupported caller sequence ahead of or missing authoritative marker never advances last_cred_sync_seq, and zero-row increment fails closed", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())

		// 1. Authoritative marker missing (null) -> leaves unacknowledged, never touches account_cages!
		expectCageLookup(mock, 301, 31)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 301, `{}`, `null`)
		mock.ExpectRollback()
		seq, ack, err := svc.syncCredentialVersionForAccountWithResult(context.Background(), 301, PlatformAnthropic, &PendingCageCredentialSync{
			Seq: 5, Pending: true, OAuthReauth: true, OAuthReauthSeq: 5,
		})
		require.NoError(t, err)
		require.False(t, ack)
		require.Zero(t, seq)

		// 2. Caller supplied seq=5 ahead of authoritative seq=3 -> leaves unacknowledged, never advances watermark to 5!
		expectCageLookup(mock, 302, 32)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 302, `{}`, `{"seq":3,"pending":false}`)
		mock.ExpectRollback()
		seq, ack, err = svc.syncCredentialVersionForAccountWithResult(context.Background(), 302, PlatformAnthropic, &PendingCageCredentialSync{
			Seq: 5, Pending: true,
		})
		require.NoError(t, err)
		require.False(t, ack)
		require.Zero(t, seq)

		// 3. Increment-only UPDATE returning 0 affected rows returns error and rolls back without acknowledging.
		expectCageLookup(mock, 303, 33)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 303, `{}`, `{"seq":1,"pending":true}`)
		expectCageLockedRow(mock, 33, CageGateStateOpen, "", 0)
		mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3`).
			WithArgs(int64(33), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectRollback()
		_, ack, err = svc.syncCredentialVersionForAccountWithResult(context.Background(), 303, PlatformAnthropic, &PendingCageCredentialSync{
			Seq: 1, Pending: true,
		})
		require.Error(t, err)
		require.False(t, ack)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("sync immediately reconciles observed durable quarantine or closure into LiveGate on both update and already-applied branches", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())

		// 1. Ordinary non-reopening update observes durable OAuth quarantine while LiveGate was GateOpen -> immediately quarantines LiveGate!
		_, err = svc.LiveGate(34).Open(cage.DefaultGateLease)
		require.NoError(t, err)
		expectCageLookup(mock, 304, 34)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 304, `{"api_key":"sk-2"}`, `{"seq":1,"pending":true}`)
		expectCageLockedRow(mock, 34, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: peer", 0)
		mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3`).
			WithArgs(int64(34), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		require.NoError(t, svc.SyncCredentialVersionForAccount(context.Background(), 304, PlatformAnthropic, &PendingCageCredentialSync{Seq: 1, Pending: true}))
		require.Equal(t, cage.GateQuarantined, svc.LiveGate(34).Snapshot().State,
			"LiveGate MUST immediately reflect observed durable quarantine on non-reopening update")

		// 2. Already-applied sequence (syncSeq <= lastSyncSeq) observes durable IP-drift quarantine while LiveGate was GateOpen -> immediately quarantines LiveGate!
		_, err = svc.LiveGate(35).Open(cage.DefaultGateLease)
		require.NoError(t, err)
		expectCageLookup(mock, 305, 35)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 305, `{"refresh_token":"rt-1"}`, `{"seq":2,"pending":true}`)
		expectCageLockedRow(mock, 35, CageGateStateQuarantined, "exit_ip_drifted:1.1.1.1->2.2.2.2", 2)
		mock.ExpectRollback()

		seq, ack, err := svc.syncCredentialVersionForAccountWithResult(context.Background(), 305, PlatformAnthropic, &PendingCageCredentialSync{Seq: 2, Pending: true})
		require.NoError(t, err)
		require.True(t, ack)
		require.Equal(t, int64(2), seq)
		require.Equal(t, cage.GateQuarantined, svc.LiveGate(35).Snapshot().State,
			"LiveGate MUST immediately reflect observed durable quarantine on already-applied branch")
		require.Equal(t, "exit_ip_drifted:1.1.1.1->2.2.2.2", svc.LiveGate(35).Snapshot().LastReason)

		// 3. Already-applied sequence observes durable closure while LiveGate was GateOpen -> immediately closes LiveGate (without downgrading local quarantine on another cage)!
		_, err = svc.LiveGate(36).Open(cage.DefaultGateLease)
		require.NoError(t, err)
		expectCageLookup(mock, 306, 36)
		mock.ExpectBegin()
		expectAuthoritativeAccountSync(mock, 306, `{}`, `{"seq":1,"pending":true}`)
		expectCageLockedRow(mock, 36, CageGateStateClosed, "admin_proxy_rebind", 1)
		mock.ExpectRollback()

		_, ack, err = svc.syncCredentialVersionForAccountWithResult(context.Background(), 306, PlatformAnthropic, &PendingCageCredentialSync{Seq: 1, Pending: true})
		require.NoError(t, err)
		require.True(t, ack)
		require.Equal(t, cage.GateClosed, svc.LiveGate(36).Snapshot().State)
		require.Equal(t, "admin_proxy_rebind", svc.LiveGate(36).Snapshot().LastReason)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("pending OAuth authorization is rejected when authoritative locked credentials (including client_id) no longer match", func(t *testing.T) {
		p1 := int64(10)
		// Sequence 1 authorized rt-fresh under client_id="cid-1".
		credsCID1 := map[string]any{
			"client_id":     "cid-1",
			"refresh_token": "rt-fresh",
		}
		fpCID1 := ComputeRefreshTokenFingerprint("cid-1", "rt-fresh")
		pending1 := NextPendingCageCredentialSync(nil, DetectAccountCredentialChangesDelta(map[string]any{
			"client_id":     "cid-1",
			"refresh_token": "rt-old",
		}, credsCID1), credsCID1)
		require.True(t, pending1.OAuthReauth)
		require.Equal(t, "refresh_token", pending1.AuthCredKey)
		require.Equal(t, fpCID1, pending1.AuthCredFP)

		// A metadata edit changes client_id to "cid-2" (authChanged=false!): NextPendingCageCredentialSync MUST revoke carried OAuthReauth!
		afterClientIDChange := NextPendingCageCredentialSync(pending1, AccountCredentialChangeDelta{}, map[string]any{
			"client_id":     "cid-2",
			"refresh_token": "rt-fresh",
		})
		require.True(t, afterClientIDChange.IsPending())
		require.False(t, afterClientIDChange.OAuthReauth, "client_id change invalidates pending OAuth fingerprint")
		require.Empty(t, afterClientIDChange.AuthCredFP)

		// Even if persisted accounts.extra still carried the stale pending1 marker while locked accounts.credentials
		// now has client_id="cid-2", syncCredentialVersionForAccount MUST validate against locked credentials,
		// refuse to reopen or advance last_oauth_reauth_cred_ver, and still advance credential_version + last_cred_sync_seq!
		persistedAccounts := map[int64]*Account{
			599: {
				ID: 599, Name: "cid-mismatch", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"client_id": "cid-2", "refresh_token": "rt-fresh"},
				Extra:       map[string]any{BerthCageCredSyncExtraKey: pending1.ToMap()},
				ProxyID:     &p1, Concurrency: 2,
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{{
				ID: 99, AccountID: 599, GateState: CageGateStateQuarantined, GateEpoch: 2,
				LastError: "oauth_refresh_unknown_quarantined: 400", CredentialVersion: 1,
			}},
			nil,
		)
		defer func() { _ = db.Close() }()

		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		cageSvc.LiveGate(99).Quarantine("oauth_refresh_unknown_quarantined")

		require.NoError(t, cageSvc.SyncCredentialVersionForAccount(context.Background(), 599, PlatformAnthropic, pending1))
		after := st.snapshotCage(99)
		require.Equal(t, int64(2), after.CredentialVersion, "ordinary credential_version sync must still commit")
		require.Equal(t, int64(1), after.LastSyncSeq)
		require.Zero(t, after.LastOAuthReauthCredVer, "mismatched client_id MUST NOT advance last_oauth_reauth_cred_ver")
		require.Equal(t, CageGateStateQuarantined, after.GateState, "mismatched client_id MUST NOT reopen quarantine")
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(99).Snapshot().State)
	})
}

type cageUpdateTestAccountRepo struct {
	*b1AccountRepoStub
	clearErrByAccount  map[int64]error
	beforeBulkWriteMut func(accounts map[int64]*Account)
}

func (r *cageUpdateTestAccountRepo) ClearPendingCageCredentialSync(_ context.Context, accountID int64, seq int64) error {
	if r.clearErrByAccount != nil {
		if err := r.clearErrByAccount[accountID]; err != nil {
			return err
		}
	}
	acc := r.accounts[accountID]
	if acc == nil || acc.Extra == nil {
		return nil
	}
	cur := ParsePendingCageCredentialSyncFromExtra(acc.Extra)
	if cur != nil && cur.Seq == seq && cur.Pending {
		acc.Extra[BerthCageCredSyncExtraKey] = (&PendingCageCredentialSync{
			Seq:     seq,
			Pending: false,
		}).ToMap()
	}
	return nil
}

func (r *cageUpdateTestAccountRepo) BulkUpdate(ctx context.Context, ids []int64, updates AccountBulkUpdate) (int64, error) {
	if r.beforeBulkWriteMut != nil {
		r.beforeBulkWriteMut(r.accounts)
	}
	var targets map[int64]AccountBulkCredentialSyncTarget
	if updates.TrackCageCredentialSync && len(updates.Credentials) > 0 {
		targets = make(map[int64]AccountBulkCredentialSyncTarget, len(ids))
	}
	n, err := r.b1AccountRepoStub.BulkUpdate(ctx, ids, updates)
	if err != nil {
		return n, err
	}
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		acc := r.accounts[id]
		if acc == nil || len(updates.Credentials) == 0 {
			continue
		}
		prevPending := ParsePendingCageCredentialSyncFromExtra(acc.Extra)
		delta, mergedCreds := DetectBulkAccountCredentialChangesDelta(acc.Credentials, updates.Credentials)
		acc.Credentials = mergedCreds
		if targets != nil {
			nextPending := NextPendingCageCredentialSync(prevPending, delta, mergedCreds)
			if nextPending != nil && !nextPending.Equal(prevPending) {
				if acc.Extra == nil {
					acc.Extra = make(map[string]any, 1)
				}
				acc.Extra[BerthCageCredSyncExtraKey] = nextPending.ToMap()
			}
			targets[id] = AccountBulkCredentialSyncTarget{
				AccountID:          id,
				Platform:           acc.Platform,
				AuthChanged:        delta.AuthChanged,
				OAuthReauthUpdated: delta.OAuthReauthUpdated,
				PendingSync:        nextPending,
			}
		}
	}
	if updates.LockedCredentialDeltas != nil && targets != nil {
		updates.LockedCredentialDeltas.Applied = true
		updates.LockedCredentialDeltas.Targets = targets
	}
	return n, nil
}

// persistedCageRow models an account_cages row in the in-memory SQL test driver.
type persistedCageRow struct {
	ID                     int64
	AccountID              int64
	GateState              string
	GateEpoch              int64
	LastError              string
	CredentialVersion      int64
	LastSyncSeq            int64
	LastOAuthReauthCredVer int64
	LeaseExpiresAt         time.Time
}

type persistedJournalRow struct {
	ID                    int64
	AccountID             int64
	CageID                int64
	Platform              string
	TokenFingerprint      string
	Stage                 string
	BaseCredentialVersion int64
	UpdatedAt             time.Time
}

// persistedTestCageDB is an isolated database/sql/driver-backed state machine
// for accounts + account_cages + oauth_refresh_journal with copy-on-write
// transactional staging (Commit applies atomically; Rollback discards).
type persistedTestCageDB struct {
	mu                    sync.Mutex
	accounts              map[int64]*Account
	cages                 map[int64]*persistedCageRow
	journals              map[int64]*persistedJournalRow
	failNextBeginErr      error
	failNextCommitErr     error
	onBeforeUpdateCage    func(cageID int64, isReopen bool)
	onBeforeJournalUpdate func(journalID int64)
	updateCageCalls       int
}

func newPersistedTestCageDB(accounts map[int64]*Account, cages []*persistedCageRow, journals []*persistedJournalRow) (*persistedTestCageDB, *sql.DB) {
	st := &persistedTestCageDB{
		accounts: accounts,
		cages:    make(map[int64]*persistedCageRow, len(cages)),
		journals: make(map[int64]*persistedJournalRow, len(journals)),
	}
	for _, c := range cages {
		cp := *c
		st.cages[cp.ID] = &cp
	}
	for _, j := range journals {
		cp := *j
		st.journals[cp.ID] = &cp
	}
	db := sql.OpenDB(&persistedTestConnector{state: st})
	return st, db
}

func (st *persistedTestCageDB) snapshotCage(cageID int64) persistedCageRow {
	st.mu.Lock()
	defer st.mu.Unlock()
	if c, ok := st.cages[cageID]; ok {
		return *c
	}
	return persistedCageRow{}
}

func (st *persistedTestCageDB) snapshotJournal(journalID int64) persistedJournalRow {
	st.mu.Lock()
	defer st.mu.Unlock()
	if j, ok := st.journals[journalID]; ok {
		return *j
	}
	return persistedJournalRow{}
}

type persistedTestConnector struct{ state *persistedTestCageDB }

func (c *persistedTestConnector) Connect(context.Context) (driver.Conn, error) {
	return &persistedTestConn{state: c.state}, nil
}
func (c *persistedTestConnector) Driver() driver.Driver { return persistedTestDriver{} }

type persistedTestDriver struct{}

func (persistedTestDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use sql.OpenDB")
}

type persistedTestConn struct {
	state           *persistedTestCageDB
	tx              *persistedTestTx
}

func (c *persistedTestConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *persistedTestConn) Close() error                        { return nil }
func (c *persistedTestConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *persistedTestConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.state.mu.Lock()
	err := c.state.failNextBeginErr
	c.state.failNextBeginErr = nil
	if err != nil {
		c.state.mu.Unlock()
		return nil, err
	}
	stagedCages := make(map[int64]*persistedCageRow, len(c.state.cages))
	for k, v := range c.state.cages {
		cp := *v
		stagedCages[k] = &cp
	}
	stagedJournals := make(map[int64]*persistedJournalRow, len(c.state.journals))
	for k, v := range c.state.journals {
		cp := *v
		stagedJournals[k] = &cp
	}
	c.state.mu.Unlock()

	tx := &persistedTestTx{
		conn:     c,
		cages:    stagedCages,
		journals: stagedJournals,
	}
	c.tx = tx
	return tx, nil
}

type persistedTestTx struct {
	conn           *persistedTestConn
	cages          map[int64]*persistedCageRow
	journals       map[int64]*persistedJournalRow
	dirtyCages     map[int64]struct{}
	dirtyJournals  map[int64]struct{}
	cageWriteCount int
}

func (t *persistedTestTx) Commit() error {
	st := t.conn.state
	t.conn.tx = nil
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.failNextCommitErr != nil {
		err := st.failNextCommitErr
		st.failNextCommitErr = nil
		return err
	}
	for id := range t.dirtyCages {
		cp := *t.cages[id]
		st.cages[id] = &cp
	}
	for id := range t.dirtyJournals {
		cp := *t.journals[id]
		st.journals[id] = &cp
	}
	st.updateCageCalls += t.cageWriteCount
	return nil
}

func (t *persistedTestTx) Rollback() error {
	t.conn.tx = nil
	return nil
}

type persistedTestRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *persistedTestRows) Columns() []string { return r.cols }
func (r *persistedTestRows) Close() error      { return nil }
func (r *persistedTestRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func (c *persistedTestConn) activeMapsLocked() (map[int64]*persistedCageRow, map[int64]*persistedJournalRow) {
	if c.tx != nil {
		return c.tx.cages, c.tx.journals
	}
	return c.state.cages, c.state.journals
}

func (c *persistedTestConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q := strings.Join(strings.Fields(query), " ")
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	cages, journals := c.activeMapsLocked()

	switch {
	case strings.Contains(q, "COALESCE(credentials, '{}'::jsonb), COALESCE(extra -> '_berth_cage_cred_sync', 'null'::jsonb) FROM accounts WHERE id = $1"):
		accountID := args[0].Value.(int64)
		acc, ok := c.state.accounts[accountID]
		if !ok || acc == nil {
			return &persistedTestRows{cols: []string{"credentials", "pending"}}, nil
		}
		rawCreds := []byte("{}")
		if len(acc.Credentials) > 0 {
			if b, err := json.Marshal(acc.Credentials); err == nil {
				rawCreds = b
			}
		}
		rawSync := []byte("null")
		if syncState := ParsePendingCageCredentialSyncFromExtra(acc.Extra); syncState != nil {
			if b, err := json.Marshal(syncState.ToMap()); err == nil {
				rawSync = b
			}
		}
		return &persistedTestRows{cols: []string{"credentials", "pending"}, data: [][]driver.Value{{rawCreds, rawSync}}}, nil

	case strings.Contains(q, "SELECT id FROM account_cages WHERE account_id = $1"):
		accountID := args[0].Value.(int64)
		for _, row := range cages {
			if row.AccountID == accountID {
				return &persistedTestRows{cols: []string{"id"}, data: [][]driver.Value{{row.ID}}}, nil
			}
		}
		return &persistedTestRows{cols: []string{"id"}}, nil

	case strings.Contains(q, "last_oauth_reauth_cred_ver") && strings.Contains(q, "FROM account_cages WHERE account_id = $1"):
		accountID := args[0].Value.(int64)
		for _, row := range cages {
			if row.AccountID == accountID {
				return &persistedTestRows{
					cols: []string{"id", "last_oauth_reauth_cred_ver", "gate_state", "last_error"},
					data: [][]driver.Value{{row.ID, row.LastOAuthReauthCredVer, row.GateState, row.LastError}},
				}, nil
			}
		}
		return &persistedTestRows{cols: []string{"id", "last_oauth_reauth_cred_ver", "gate_state", "last_error"}}, nil

	case strings.Contains(q, "SELECT id, credential_version FROM account_cages WHERE account_id = $1"):
		accountID := args[0].Value.(int64)
		for _, row := range cages {
			if row.AccountID == accountID {
				return &persistedTestRows{
					cols: []string{"id", "credential_version"},
					data: [][]driver.Value{{row.ID, row.CredentialVersion}},
				}, nil
			}
		}
		return &persistedTestRows{cols: []string{"id", "credential_version"}}, nil

	case strings.Contains(q, "SELECT COALESCE(gate_state, ''), COALESCE(last_error, '') FROM account_cages WHERE id = $1"):
		cageID := args[0].Value.(int64)
		if row, ok := cages[cageID]; ok {
			return &persistedTestRows{
				cols: []string{"gate_state", "last_error"},
				data: [][]driver.Value{{row.GateState, row.LastError}},
			}, nil
		}
		return &persistedTestRows{cols: []string{"gate_state", "last_error"}}, nil

	case strings.Contains(q, "FROM account_cages c JOIN accounts a ON a.id = c.account_id WHERE c.account_id = $1"):
		accountID := args[0].Value.(int64)
		acc := c.state.accounts[accountID]
		for _, row := range cages {
			if row.AccountID == accountID && acc != nil {
				rt := credentialTrimmedString(acc.Credentials, "refresh_token")
				if rt == "" {
					rt = credentialTrimmedString(acc.Credentials, "grok_refresh_token")
				}
				cid := credentialTrimmedString(acc.Credentials, "client_id")
				return &persistedTestRows{
					cols: []string{"id", "credential_version", "refresh_token", "client_id"},
					data: [][]driver.Value{{row.ID, row.CredentialVersion, rt, cid}},
				}, nil
			}
		}
		return &persistedTestRows{cols: []string{"id", "credential_version", "refresh_token", "client_id"}}, nil

	case strings.Contains(q, "last_cred_sync_seq") && strings.Contains(q, "FROM account_cages WHERE id = $1"):
		cageID := args[0].Value.(int64)
		if row, ok := cages[cageID]; ok {
			return &persistedTestRows{
				cols: []string{"id", "gate_state", "last_error", "last_sync_seq"},
				data: [][]driver.Value{{row.ID, row.GateState, row.LastError, row.LastSyncSeq}},
			}, nil
		}
		return &persistedTestRows{cols: []string{"id", "gate_state", "last_error", "last_sync_seq"}}, nil

	case strings.Contains(q, "SELECT EXISTS(") && strings.Contains(q, "FROM oauth_refresh_journal"):
		platform := args[0].Value.(string)
		fp := args[1].Value.(string)
		found := false
		for _, j := range journals {
			if j.Platform == platform && j.TokenFingerprint == fp && (j.Stage == RefreshJournalStagePending || j.Stage == RefreshJournalStageUnknownQuarantined) {
				found = true
				break
			}
		}
		return &persistedTestRows{cols: []string{"exists"}, data: [][]driver.Value{{found}}}, nil

	case strings.Contains(q, "FROM oauth_refresh_journal WHERE platform = $1 AND token_fingerprint = $2"):
		platform := args[0].Value.(string)
		fp := args[1].Value.(string)
		var latest *persistedJournalRow
		for _, j := range journals {
			if j.Platform == platform && j.TokenFingerprint == fp && (latest == nil || j.ID > latest.ID) {
				latest = j
			}
		}
		cols := []string{"id", "account_id", "cage_id", "platform", "token_fingerprint", "attempt_id", "stage", "base_credential_version", "new_credential_version", "new_token_fingerprint", "error_class", "error_detail", "retry_after_until", "created_at", "updated_at"}
		if latest == nil {
			return &persistedTestRows{cols: cols}, nil
		}
		ts := latest.UpdatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		return &persistedTestRows{
			cols: cols,
			data: [][]driver.Value{{
				latest.ID, latest.AccountID, latest.CageID, latest.Platform, latest.TokenFingerprint,
				"attempt-1", latest.Stage, latest.BaseCredentialVersion, nil, "", "", "", nil, ts, ts,
			}},
		}, nil
	}
	return nil, errors.New("unexpected persistedTestCageDB query: " + q)
}

func (c *persistedTestConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.Join(strings.Fields(query), " ")

	switch {
	case strings.HasPrefix(q, "UPDATE oauth_refresh_journal SET stage = 'pre_send_aborted'"):
		journalID := args[0].Value.(int64)
		c.state.mu.Lock()
		defer c.state.mu.Unlock()
		_, journals := c.activeMapsLocked()
		j, ok := journals[journalID]
		if !ok || j.Stage != RefreshJournalStagePending {
			return driver.RowsAffected(0), nil
		}
		j.Stage = RefreshJournalStagePreSendAborted
		if c.tx != nil {
			if c.tx.dirtyJournals == nil {
				c.tx.dirtyJournals = make(map[int64]struct{})
			}
			c.tx.dirtyJournals[journalID] = struct{}{}
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "UPDATE oauth_refresh_journal SET stage = 'unknown_quarantined'"):
		journalID := args[0].Value.(int64)
		c.state.mu.Lock()
		hook := c.state.onBeforeJournalUpdate
		c.state.mu.Unlock()
		if hook != nil {
			hook(journalID)
		}
		c.state.mu.Lock()
		defer c.state.mu.Unlock()
		_, journals := c.activeMapsLocked()
		j, ok := journals[journalID]
		if !ok || j.Stage != RefreshJournalStagePending {
			return driver.RowsAffected(0), nil
		}
		j.Stage = RefreshJournalStageUnknownQuarantined
		if c.tx != nil {
			if c.tx.dirtyJournals == nil {
				c.tx.dirtyJournals = make(map[int64]struct{})
			}
			c.tx.dirtyJournals[journalID] = struct{}{}
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "UPDATE account_cages SET gate_state = 'quarantined'"):
		cageID := args[0].Value.(int64)
		lastErr := args[1].Value.(string)
		journalID := args[2].Value.(int64)
		c.state.mu.Lock()
		defer c.state.mu.Unlock()
		cages, journals := c.activeMapsLocked()
		row, ok := cages[cageID]
		j, jok := journals[journalID]
		if !ok || !jok || row.LastOAuthReauthCredVer > j.BaseCredentialVersion {
			return driver.RowsAffected(0), nil
		}
		if !isOAuthQuarantineEligibleCageState(row.GateState, row.LastError) {
			return driver.RowsAffected(0), nil
		}
		row.GateState = CageGateStateQuarantined
		row.GateEpoch++
		row.LeaseExpiresAt = time.Time{}
		row.LastError = lastErr
		if c.tx != nil {
			if c.tx.dirtyCages == nil {
				c.tx.dirtyCages = make(map[int64]struct{})
			}
			c.tx.dirtyCages[cageID] = struct{}{}
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "UPDATE account_cages SET credential_version = credential_version + $4, gate_state = 'open'"):
		cageID := args[0].Value.(int64)
		leaseUntil := args[1].Value.(time.Time)
		syncSeq := args[2].Value.(int64)
		delta := args[3].Value.(int64)
		c.state.mu.Lock()
		hook := c.state.onBeforeUpdateCage
		c.state.mu.Unlock()
		if hook != nil {
			hook(cageID, true)
		}
		c.state.mu.Lock()
		defer c.state.mu.Unlock()
		cages, _ := c.activeMapsLocked()
		row, ok := cages[cageID]
		if !ok || row.GateState != CageGateStateQuarantined || !strings.HasPrefix(row.LastError, oauthRefreshQuarantineErrorPrefix) {
			return driver.RowsAffected(0), nil
		}
		row.CredentialVersion += delta
		row.GateState = CageGateStateOpen
		row.GateEpoch++
		row.LeaseExpiresAt = leaseUntil
		row.LastError = ""
		row.LastSyncSeq = syncSeq
		row.LastOAuthReauthCredVer = row.CredentialVersion
		if c.tx != nil {
			if c.tx.dirtyCages == nil {
				c.tx.dirtyCages = make(map[int64]struct{})
			}
			c.tx.dirtyCages[cageID] = struct{}{}
			c.tx.cageWriteCount++
		} else {
			c.state.updateCageCalls++
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(q, "UPDATE account_cages SET credential_version = credential_version + $3, extra_identity ="):
		cageID := args[0].Value.(int64)
		syncSeq := args[1].Value.(int64)
		delta := args[2].Value.(int64)
		setsOAuthVer := strings.Contains(q, "last_oauth_reauth_cred_ver")
		c.state.mu.Lock()
		hook := c.state.onBeforeUpdateCage
		c.state.mu.Unlock()
		if hook != nil {
			hook(cageID, false)
		}
		c.state.mu.Lock()
		defer c.state.mu.Unlock()
		cages, _ := c.activeMapsLocked()
		row, ok := cages[cageID]
		if !ok {
			return driver.RowsAffected(0), nil
		}
		row.CredentialVersion += delta
		row.LastSyncSeq = syncSeq
		if setsOAuthVer {
			row.LastOAuthReauthCredVer = row.CredentialVersion
		}
		if c.tx != nil {
			if c.tx.dirtyCages == nil {
				c.tx.dirtyCages = make(map[int64]struct{})
			}
			c.tx.dirtyCages[cageID] = struct{}{}
			c.tx.cageWriteCount++
		} else {
			c.state.updateCageCalls++
		}
		return driver.RowsAffected(1), nil
	}
	return nil, errors.New("unexpected persistedTestCageDB exec: " + q)
}

func TestAdminUpdateAccount_CredentialBumpAndOAuthQuarantineReopen(t *testing.T) {
	newService := func(t *testing.T, accounts ...*Account) (*adminServiceImpl, *BerthAccountCageService, *cageUpdateTestAccountRepo, sqlmock.Sqlmock, func()) {
		t.Helper()
		cageDB, cageMock, err := sqlmock.New()
		require.NoError(t, err)
		cageSvc := NewBerthAccountCageService(cageDB, cage.NewCageTransportPool())
		var events []string
		acctMap := make(map[int64]*Account, len(accounts))
		var maxID int64
		for _, a := range accounts {
			acctMap[a.ID] = a
			if a.ID > maxID {
				maxID = a.ID
			}
		}
		acctRepo := &cageUpdateTestAccountRepo{
			b1AccountRepoStub: &b1AccountRepoStub{
				accounts: acctMap,
				nextID:   maxID,
				events:   &events,
			},
		}
		svc := &adminServiceImpl{
			accountRepo: acctRepo,
			accountCage: cageSvc,
		}
		return svc, cageSvc, acctRepo, cageMock, func() { _ = cageDB.Close() }
	}

	t.Run("metadata-only edits including Grok token omission never touch account_cages", func(t *testing.T) {
		p1 := int64(10)
		acc := &Account{
			ID: 501, Name: "orig", Platform: PlatformGrok, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{
				"refresh_token":      "rt-old",
				"grok_refresh_token": "grt-old",
				"access_token":       "at-old",
				"base_url":           "https://api.x.ai",
			},
			ProxyID: &p1, Concurrency: 2, Priority: 10,
		}
		svc, cageSvc, acctRepo, cageMock, cleanup := newService(t, acc)
		defer cleanup()
		cageSvc.LiveGate(50).Quarantine("oauth_refresh_unknown_quarantined")

		// Because syncAccountCageCredentialVersion propagates DB errors, ANY
		// unexpected query against cageDB (0 expectations) fails require.NoError.

		// 1. Pure metadata edit (name & priority, nil credentials).
		newPriority := 20
		_, err := svc.UpdateAccount(context.Background(), 501, &UpdateAccountInput{
			Name:     "renamed",
			Priority: &newPriority,
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(50).Snapshot().State)

		// 2. Full-object PUT with non-secret credentials fields only (tokens + grok_refresh_token omitted).
		_, err = svc.UpdateAccount(context.Background(), 501, &UpdateAccountInput{
			Name: "renamed-2",
			Credentials: map[string]any{
				"base_url":                  "https://api.x.ai",
				"intercept_warmup_requests": true,
			},
		})
		require.NoError(t, err)
		require.Equal(t, "grt-old", acctRepo.accounts[501].Credentials["grok_refresh_token"],
			"grok_refresh_token MUST be preserved on metadata-only PUT")
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(50).Snapshot().State)

		// 3. BulkUpdateAccounts with non-auth credential field only.
		_, err = svc.BulkUpdateAccounts(context.Background(), &BulkUpdateAccountsInput{
			AccountIDs:  []int64{501},
			Credentials: map[string]any{"intercept_warmup_requests": false},
		})
		require.NoError(t, err)
		require.Equal(t, false, acctRepo.accounts[501].Credentials["intercept_warmup_requests"])
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(50).Snapshot().State)
		require.NoError(t, cageMock.ExpectationsWereMet())
	})

	t.Run("manual refresh_token and access_token-only updates auto-reopen oauth_refresh quarantine", func(t *testing.T) {
		p1 := int64(10)
		acc1 := &Account{
			ID: 502, Name: "oauth-rt", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-expired", "access_token": "at-old"},
			ProxyID:     &p1, Concurrency: 2,
		}
		acc2 := &Account{
			ID: 503, Name: "oauth-at", Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-old", "access_token": "at-old"},
			ProxyID:     &p1, Concurrency: 2,
		}
		svc, cageSvc, acctRepo, cageMock, cleanup := newService(t, acc1, acc2)
		defer cleanup()
		cageSvc.LiveGate(51).Quarantine("oauth_refresh_unknown_quarantined")
		cageSvc.LiveGate(52).Quarantine("oauth_refresh_stale_pending")

		// 1. New refresh_token reopens oauth_refresh_unknown_quarantined after verifying WAL is clear.
		freshFP := ComputeRefreshTokenFingerprint("", "rt-fresh")
		expectCageLookup(cageMock, 502, 51)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 502, `{"refresh_token":"rt-fresh","access_token":"at-old"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"rt_fp":"`+freshFP+`","auth_key":"refresh_token","auth_fp":"`+freshFP+`"}`)
		expectCageLockedRow(cageMock, 51, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400 invalid_grant", 0)
		cageMock.ExpectQuery(`SELECT EXISTS\(`).
			WithArgs(PlatformAnthropic, freshFP).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open'[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(51), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err := svc.UpdateAccount(context.Background(), 502, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-fresh"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(51).Snapshot().State)
		sync502 := ParsePendingCageCredentialSyncFromExtra(acctRepo.accounts[502].Extra)
		require.NotNil(t, sync502)
		require.Equal(t, int64(1), sync502.Seq)
		require.False(t, sync502.IsPending(), "pending flag must clear while preserving monotonic seq")

		// 2. Access-token-only update reopens oauth_refresh_stale_pending without WAL RT lookup.
		atFreshFP := computeCredentialValueFingerprint("at-fresh")
		expectCageLookup(cageMock, 503, 52)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 503, `{"refresh_token":"rt-old","access_token":"at-fresh"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"auth_key":"access_token","auth_fp":"`+atFreshFP+`"}`)
		expectCageLockedRow(cageMock, 52, CageGateStateQuarantined, "oauth_refresh_stale_pending: abandoned", 0)
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open'[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(52), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err = svc.UpdateAccount(context.Background(), 503, &UpdateAccountInput{
			Credentials: map[string]any{"access_token": "at-fresh"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(52).Snapshot().State)
		require.NoError(t, cageMock.ExpectationsWereMet())
	})

	t.Run("durable retry recovery across full service reconstruction (quarantined, open OAuth, and open non-OAuth) plus rollback isolation", func(t *testing.T) {
		p1 := int64(10)
		persistedAccounts := map[int64]*Account{
			504: {
				ID: 504, Name: "retry-quarantined", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"refresh_token": "rt-expired", "access_token": "at-old"},
				ProxyID:     &p1, Concurrency: 2,
			},
			511: {
				ID: 511, Name: "retry-open-oauth", Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"refresh_token": "rt-open-old"},
				ProxyID:     &p1, Concurrency: 2,
			},
			512: {
				ID: 512, Name: "retry-open-apikey", Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "sk-old"},
				ProxyID:     &p1, Concurrency: 2,
			},
		}
		st, cageDB := newPersistedTestCageDB(persistedAccounts, []*persistedCageRow{
			{ID: 53, AccountID: 504, GateState: CageGateStateQuarantined, GateEpoch: 2, LastError: "oauth_refresh_unknown_quarantined: 400", CredentialVersion: 1},
			{ID: 61, AccountID: 511, GateState: CageGateStateOpen, GateEpoch: 1, CredentialVersion: 5},
			{ID: 62, AccountID: 512, GateState: CageGateStateOpen, GateEpoch: 1, CredentialVersion: 3},
		}, nil)
		defer func() { _ = cageDB.Close() }()

		buildFreshService := func(clearErr map[int64]error) (*adminServiceImpl, *BerthAccountCageService) {
			var events []string
			repo := &cageUpdateTestAccountRepo{
				b1AccountRepoStub: &b1AccountRepoStub{
					accounts: persistedAccounts,
					nextID:   600,
					events:   &events,
				},
				clearErrByAccount: clearErr,
			}
			cageSvc := NewBerthAccountCageService(cageDB, cage.NewCageTransportPool())
			return &adminServiceImpl{accountRepo: repo, accountCage: cageSvc}, cageSvc
		}

		// A. Quarantined OAuth account: service instance #1 fails at Commit AFTER SQL UPDATE -> uncommitted mutation MUST roll back!
		svc1, cageSvc1 := buildFreshService(nil)
		cageSvc1.LiveGate(53).Quarantine("oauth_refresh_unknown_quarantined")
		st.failNextCommitErr = sql.ErrTxDone
		_, err := svc1.UpdateAccount(context.Background(), 504, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-fresh"},
		})
		require.ErrorIs(t, err, sql.ErrTxDone)
		require.Equal(t, int64(1), st.snapshotCage(53).CredentialVersion, "failed commit must not leak uncommitted increment")
		require.Equal(t, CageGateStateQuarantined, st.snapshotCage(53).GateState)
		require.Equal(t, cage.GateQuarantined, cageSvc1.LiveGate(53).Snapshot().State)
		require.True(t, ParsePendingCageCredentialSyncFromExtra(persistedAccounts[504].Extra).IsPending())

		// Reconstruct brand-new service instance #2 (simulates full server restart; fresh LiveGate starts GateClosed).
		svc2, cageSvc2 := buildFreshService(nil)
		_, err = svc2.UpdateAccount(context.Background(), 504, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-fresh"},
		})
		require.NoError(t, err)
		c53 := st.snapshotCage(53)
		require.Equal(t, int64(2), c53.CredentialVersion)
		require.Equal(t, int64(1), c53.LastSyncSeq)
		require.Equal(t, CageGateStateOpen, c53.GateState)
		require.Equal(t, cage.GateOpen, cageSvc2.LiveGate(53).Snapshot().State)
		require.False(t, ParsePendingCageCredentialSyncFromExtra(persistedAccounts[504].Extra).IsPending())

		// Reconstruct brand-new service instance #3: repeating identical credentials is a zero-write no-op!
		writesBefore := st.updateCageCalls
		svc3, _ := buildFreshService(nil)
		_, err = svc3.UpdateAccount(context.Background(), 504, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-fresh"},
		})
		require.NoError(t, err)
		require.Equal(t, writesBefore, st.updateCageCalls)
		require.Equal(t, int64(2), st.snapshotCage(53).CredentialVersion)

		// B. ALREADY-OPEN OAuth account: fail cage sync -> reconstruct -> commit cage sync while clear fails -> reconstruct -> idempotent no-op!
		svcOpen1, _ := buildFreshService(nil)
		st.failNextBeginErr = sql.ErrConnDone
		_, err = svcOpen1.UpdateAccount(context.Background(), 511, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-open-new"},
		})
		require.ErrorIs(t, err, sql.ErrConnDone)
		require.Equal(t, int64(5), st.snapshotCage(61).CredentialVersion)

		svcOpen2, _ := buildFreshService(map[int64]error{511: errors.New("clear transient failure")})
		_, err = svcOpen2.UpdateAccount(context.Background(), 511, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-open-new"},
		})
		require.NoError(t, err)
		require.Equal(t, int64(6), st.snapshotCage(61).CredentialVersion)
		require.Equal(t, int64(1), st.snapshotCage(61).LastSyncSeq)
		require.True(t, ParsePendingCageCredentialSyncFromExtra(persistedAccounts[511].Extra).IsPending(), "clear failed transiently")

		writesBeforeIdempotent := st.updateCageCalls
		svcOpen3, _ := buildFreshService(nil)
		_, err = svcOpen3.UpdateAccount(context.Background(), 511, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-open-new"},
		})
		require.NoError(t, err)
		require.Equal(t, writesBeforeIdempotent, st.updateCageCalls, "matching last_cred_sync_seq must NOT double-increment")
		require.Equal(t, int64(6), st.snapshotCage(61).CredentialVersion)
		require.False(t, ParsePendingCageCredentialSyncFromExtra(persistedAccounts[511].Extra).IsPending())

		// C. Non-OAuth api_key account while OPEN: fail cage sync -> reconstruct -> retry repairs credential_version!
		svcKey1, _ := buildFreshService(nil)
		st.failNextBeginErr = sql.ErrConnDone
		_, err = svcKey1.UpdateAccount(context.Background(), 512, &UpdateAccountInput{
			Credentials: map[string]any{"api_key": "sk-new"},
		})
		require.ErrorIs(t, err, sql.ErrConnDone)
		require.Equal(t, int64(3), st.snapshotCage(62).CredentialVersion)

		svcKey2, _ := buildFreshService(nil)
		_, err = svcKey2.UpdateAccount(context.Background(), 512, &UpdateAccountInput{
			Credentials: map[string]any{"api_key": "sk-new"},
		})
		require.NoError(t, err)
		require.Equal(t, int64(4), st.snapshotCage(62).CredentialVersion)
		require.Equal(t, int64(1), st.snapshotCage(62).LastSyncSeq)
		require.False(t, ParsePendingCageCredentialSyncFromExtra(persistedAccounts[512].Extra).IsPending())
	})

	t.Run("overlapping credential updates are strictly arrival-order independent for BOTH version AND gate state", func(t *testing.T) {
		runScenario := func(t *testing.T, arriveOrder []int, seq2ClearsOAuth bool) (persistedCageRow, cage.GateState) {
			t.Helper()
			// Simulate two overlapping committed account writes (seq=1 then seq=2) persisted BEFORE either cage sync runs:
			creds1 := map[string]any{"refresh_token": "rt-1", "access_token": "at-old"}
			seq1 := NextPendingCageCredentialSync(nil, DetectAccountCredentialChangesDelta(map[string]any{"refresh_token": "rt-0", "access_token": "at-old"}, creds1), creds1)
			require.Equal(t, int64(1), seq1.Seq)
			var seq2 *PendingCageCredentialSync
			var finalCreds map[string]any
			if seq2ClearsOAuth {
				finalCreds = map[string]any{"refresh_token": "", "access_token": "at-old"}
				seq2 = NextPendingCageCredentialSync(seq1, DetectAccountCredentialChangesDelta(creds1, finalCreds), finalCreds)
				require.False(t, seq2.OAuthReauth, "clearing newly supplied refresh_token MUST revoke carried OAuthReauth even when pre-existing at-old remains")
				require.Empty(t, seq2.RefreshTokenFP)
			} else {
				finalCreds = map[string]any{"refresh_token": "rt-1", "access_token": "at-old", "api_key": "sk-2"}
				seq2 = NextPendingCageCredentialSync(seq1, DetectAccountCredentialChangesDelta(creds1, finalCreds), finalCreds)
				require.True(t, seq2.OAuthReauth, "unchanged newly supplied refresh_token preserves OAuthReauth across non-OAuth edit")
			}
			require.Equal(t, int64(2), seq2.Seq)

			// Authoritative committed accounts row holds seq=2!
			persistedAccounts := map[int64]*Account{
				580: {
					ID: 580, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
					Credentials: finalCreds,
					Extra:       map[string]any{BerthCageCredSyncExtraKey: seq2.ToMap()},
				},
			}
			st, cageDB := newPersistedTestCageDB(persistedAccounts, []*persistedCageRow{
				{
					ID:                80,
					AccountID:         580,
					GateState:         CageGateStateQuarantined,
					GateEpoch:         1,
					LastError:         "oauth_refresh_unknown_quarantined: 400",
					CredentialVersion: 10,
				},
			}, nil)
			defer func() { _ = cageDB.Close() }()

			cageSvc := NewBerthAccountCageService(cageDB, cage.NewCageTransportPool())
			cageSvc.LiveGate(80).Quarantine("oauth_refresh_unknown_quarantined")

			pendingByStep := map[int]*PendingCageCredentialSync{1: seq1, 2: seq2}
			for _, step := range arriveOrder {
				require.NoError(t, cageSvc.SyncCredentialVersionForAccount(context.Background(), 580, PlatformAnthropic, pendingByStep[step]))
			}
			// Replay both seq=1 and seq=2 again (delayed retries) -> must remain strictly idempotent!
			require.NoError(t, cageSvc.SyncCredentialVersionForAccount(context.Background(), 580, PlatformAnthropic, seq1))
			require.NoError(t, cageSvc.SyncCredentialVersionForAccount(context.Background(), 580, PlatformAnthropic, seq2))
			return st.snapshotCage(80), cageSvc.LiveGate(80).Snapshot().State
		}

		// Case 1: Update 1 (OAuth reauth) + Update 2 (api_key keeping rt-1):
		// BOTH (1 -> 2) and (2 -> 1) converge to identical version=12, last_sync_seq=2, DB=open, LiveGate=open!
		inOrderRow, inOrderLive := runScenario(t, []int{1, 2}, false)
		outOrderRow, outOrderLive := runScenario(t, []int{2, 1}, false)
		require.Equal(t, int64(12), inOrderRow.CredentialVersion)
		require.Equal(t, inOrderRow.CredentialVersion, outOrderRow.CredentialVersion)
		require.Equal(t, int64(2), inOrderRow.LastSyncSeq)
		require.Equal(t, inOrderRow.LastSyncSeq, outOrderRow.LastSyncSeq)
		require.Equal(t, CageGateStateOpen, inOrderRow.GateState)
		require.Equal(t, CageGateStateOpen, outOrderRow.GateState)
		require.Equal(t, cage.GateOpen, inOrderLive)
		require.Equal(t, cage.GateOpen, outOrderLive)

		// Case 2: Update 1 (OAuth reauth) + Update 2 (clearing refresh_token while old access_token remains):
		// BOTH (1 -> 2) AND (2 -> 1) MUST converge to version=12, last_sync_seq=2, DB=quarantined, LiveGate=quarantined!
		clearedInOrderRow, clearedInOrderLive := runScenario(t, []int{1, 2}, true)
		clearedOutOrderRow, clearedOutOrderLive := runScenario(t, []int{2, 1}, true)
		for _, pair := range []struct {
			name string
			row  persistedCageRow
			live cage.GateState
		}{
			{"order 1->2", clearedInOrderRow, clearedInOrderLive},
			{"order 2->1", clearedOutOrderRow, clearedOutOrderLive},
		} {
			require.Equal(t, int64(12), pair.row.CredentialVersion, pair.name)
			require.Equal(t, int64(2), pair.row.LastSyncSeq, pair.name)
			require.Equal(t, CageGateStateQuarantined, pair.row.GateState, pair.name)
			require.Equal(t, cage.GateQuarantined, pair.live, pair.name)
		}

		// Case 3: Access-token-only authorization followed by clearing access_token while old refresh_token remains MUST NOT carry OAuthReauth.
		atPrev := map[string]any{"refresh_token": "rt-old", "access_token": "at-old"}
		atCreds1 := map[string]any{"refresh_token": "rt-old", "access_token": "at-fresh"}
		at1 := NextPendingCageCredentialSync(nil, DetectAccountCredentialChangesDelta(atPrev, atCreds1), atCreds1)
		require.True(t, at1.OAuthReauth)
		require.Equal(t, "access_token", at1.AuthCredKey)
		atCreds2 := map[string]any{"refresh_token": "rt-old", "access_token": ""}
		at2 := NextPendingCageCredentialSync(at1, DetectAccountCredentialChangesDelta(atCreds1, atCreds2), atCreds2)
		require.False(t, at2.OAuthReauth)
		require.Empty(t, at2.AuthCredKey)
		require.Empty(t, at2.AuthCredFP)

		// Case 4: Identical refresh_token and grok_refresh_token values bind strictly to whichever key actually changed.
		sameTok := "shared-token-value"
		sameFP := ComputeRefreshTokenFingerprint("", sameTok)
		// 4a: refresh_token already held sameTok; ONLY grok_refresh_token changed to sameTok.
		grokPrev := map[string]any{"refresh_token": sameTok, "grok_refresh_token": "grok-old"}
		grokNext := map[string]any{"refresh_token": sameTok, "grok_refresh_token": sameTok}
		grokDelta := DetectAccountCredentialChangesDelta(grokPrev, grokNext)
		require.True(t, grokDelta.OAuthReauthUpdated)
		require.Equal(t, "grok_refresh_token", grokDelta.AuthCredKey)
		require.Equal(t, sameFP, grokDelta.AuthCredFP)
		require.Equal(t, sameFP, grokDelta.ChangedRefreshTokenFP)
		grokPending1 := NextPendingCageCredentialSync(nil, grokDelta, grokNext)
		require.Equal(t, "grok_refresh_token", grokPending1.AuthCredKey)
		// Clearing grok_refresh_token MUST revoke carried OAuthReauth even though unchanged refresh_token still holds sameTok!
		grokCleared := map[string]any{"refresh_token": sameTok, "grok_refresh_token": ""}
		grokPending2 := NextPendingCageCredentialSync(grokPending1, DetectAccountCredentialChangesDelta(grokNext, grokCleared), grokCleared)
		require.False(t, grokPending2.OAuthReauth, "clearing newly supplied grok_refresh_token must revoke OAuthReauth even when unchanged refresh_token has same value")
		require.Empty(t, grokPending2.AuthCredKey)
		require.Empty(t, grokPending2.AuthCredFP)

		// 4b: grok_refresh_token already held sameTok; ONLY refresh_token changed to sameTok.
		rtPrev := map[string]any{"refresh_token": "rt-old", "grok_refresh_token": sameTok}
		rtNext := map[string]any{"refresh_token": sameTok, "grok_refresh_token": sameTok}
		rtDelta := DetectAccountCredentialChangesDelta(rtPrev, rtNext)
		require.True(t, rtDelta.OAuthReauthUpdated)
		require.Equal(t, "refresh_token", rtDelta.AuthCredKey)
		require.Equal(t, sameFP, rtDelta.AuthCredFP)
		rtPending1 := NextPendingCageCredentialSync(nil, rtDelta, rtNext)
		require.Equal(t, "refresh_token", rtPending1.AuthCredKey)
		rtCleared := map[string]any{"refresh_token": "", "grok_refresh_token": sameTok}
		rtPending2 := NextPendingCageCredentialSync(rtPending1, DetectAccountCredentialChangesDelta(rtNext, rtCleared), rtCleared)
		require.False(t, rtPending2.OAuthReauth, "clearing newly supplied refresh_token must revoke OAuthReauth even when unchanged grok_refresh_token has same value")
		require.Empty(t, rtPending2.AuthCredKey)
		require.Empty(t, rtPending2.AuthCredFP)
	})

	t.Run("WAL quarantine preserves stronger security quarantines and closed states across delayed failures and service reconstruction", func(t *testing.T) {
		cases := []struct {
			name             string
			initialGateState string
			initialLastError string
			initialLiveSetup func(g *cage.CageGate)
			expectedDBState  string
			expectedDBReason string
			expectedLive     cage.GateState
			reconstruct      bool
		}{
			{
				name:             "IP drift -> delayed WAL failure -> OAuth reauth stays quarantined",
				initialGateState: CageGateStateQuarantined,
				initialLastError: "exit_ip_drifted:198.51.100.1->203.0.113.9",
				initialLiveSetup: func(g *cage.CageGate) { g.Quarantine("exit_ip_drifted:198.51.100.1->203.0.113.9") },
				expectedDBState:  CageGateStateQuarantined,
				expectedDBReason: "exit_ip_drifted:198.51.100.1->203.0.113.9",
				expectedLive:     cage.GateQuarantined,
			},
			{
				name:             "manual quarantine -> delayed WAL failure -> OAuth reauth stays quarantined",
				initialGateState: CageGateStateQuarantined,
				initialLastError: "manual_admin_lock",
				initialLiveSetup: func(g *cage.CageGate) { g.Quarantine("manual_admin_lock") },
				expectedDBState:  CageGateStateQuarantined,
				expectedDBReason: "manual_admin_lock",
				expectedLive:     cage.GateQuarantined,
			},
			{
				name:             "closed cage -> delayed WAL failure -> OAuth reauth stays closed",
				initialGateState: CageGateStateClosed,
				initialLastError: "admin_proxy_rebind",
				initialLiveSetup: func(g *cage.CageGate) { g.CloseGate("admin_proxy_rebind") },
				expectedDBState:  CageGateStateClosed,
				expectedDBReason: "admin_proxy_rebind",
				expectedLive:     cage.GateClosed,
			},
			{
				name:             "IP drift -> delayed WAL failure -> service reconstruction -> OAuth reauth stays quarantined",
				initialGateState: CageGateStateQuarantined,
				initialLastError: "exit_ip_drifted:198.51.100.1->203.0.113.9",
				initialLiveSetup: func(g *cage.CageGate) { g.Quarantine("exit_ip_drifted:198.51.100.1->203.0.113.9") },
				expectedDBState:  CageGateStateQuarantined,
				expectedDBReason: "exit_ip_drifted:198.51.100.1->203.0.113.9",
				expectedLive:     cage.GateQuarantined, // reconstructed LiveGate reconciles observed durable IP-drift quarantine!
				reconstruct:      true,
			},
		}

		for idx, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				acctID := int64(590 + idx)
				cageID := int64(90 + idx)
				journalID := int64(900 + idx)
				oldFP := ComputeRefreshTokenFingerprint("", "rt-old")
				p1 := int64(10)
				persistedAccounts := map[int64]*Account{
					acctID: {
						ID: acctID, Name: "prec-acc", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
						Credentials: map[string]any{"refresh_token": "rt-old"},
						ProxyID:     &p1, Concurrency: 2,
					},
				}
				st, db := newPersistedTestCageDB(
					persistedAccounts,
					[]*persistedCageRow{{
						ID: cageID, AccountID: acctID, GateState: tc.initialGateState,
						GateEpoch: 2, LastError: tc.initialLastError, CredentialVersion: 1,
					}},
					[]*persistedJournalRow{{
						ID: journalID, AccountID: acctID, CageID: cageID, Platform: PlatformAnthropic,
						TokenFingerprint: oldFP, Stage: RefreshJournalStagePending, BaseCredentialVersion: 1,
					}},
				)
				defer func() { _ = db.Close() }()

				cageSvc1 := NewBerthAccountCageService(db, cage.NewCageTransportPool())
				tc.initialLiveSetup(cageSvc1.LiveGate(cageID))
				wal := NewBerthOAuthRefreshWAL(NewPostgresOAuthRefreshWALStore(db), cageSvc1)

				// 1. Delayed WAL unknown outcome arrives while credential_version is STILL 1.
				_, qErr := wal.quarantineUnknownOutcome(
					context.Background(),
					WALRefreshRequest{AccountID: acctID, Platform: PlatformAnthropic, RefreshToken: "rt-old"},
					oldFP,
					journalID,
					cageID,
					"outcome_unknown",
					"400 invalid_grant",
					"oauth_refresh_unknown_quarantined",
					errors.New("400 invalid_grant"),
				)
				require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)
				// Journal transitioned independently to unknown_quarantined, while cage kept stronger restriction!
				require.Equal(t, RefreshJournalStageUnknownQuarantined, st.snapshotJournal(journalID).Stage)
				afterWAL := st.snapshotCage(cageID)
				require.Equal(t, tc.expectedDBState, afterWAL.GateState)
				require.Equal(t, tc.expectedDBReason, afterWAL.LastError)

				// 2. Legitimate OAuth reauthorization runs (optionally on a freshly reconstructed service instance).
				cageSvc2 := cageSvc1
				if tc.reconstruct {
					cageSvc2 = NewBerthAccountCageService(db, cage.NewCageTransportPool())
				}
				var events []string
				repo := &cageUpdateTestAccountRepo{
					b1AccountRepoStub: &b1AccountRepoStub{
						accounts: persistedAccounts,
						nextID:   700,
						events:   &events,
					},
				}
				adminSvc := &adminServiceImpl{accountRepo: repo, accountCage: cageSvc2}
				_, err := adminSvc.UpdateAccount(context.Background(), acctID, &UpdateAccountInput{
					Credentials: map[string]any{"refresh_token": "rt-fresh-valid"},
				})
				require.NoError(t, err)

				afterReauth := st.snapshotCage(cageID)
				require.Equal(t, int64(2), afterReauth.CredentialVersion, "credential_version still advances")
				require.Equal(t, tc.expectedDBState, afterReauth.GateState, "stronger DB state MUST be preserved")
				require.Equal(t, tc.expectedDBReason, afterReauth.LastError, "stronger DB reason MUST be preserved")
				require.Equal(t, tc.expectedLive, cageSvc2.LiveGate(cageID).Snapshot().State, "LiveGate MUST NOT reopen")
			})
		}
	})

	t.Run("VerifyExitAndCheckDrift fails closed on zero-row or error lease renewal and aligns exact deadline", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		svc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		_, err = svc.LiveGate(85).Open(5 * time.Minute)
		require.NoError(t, err)

		expectActiveCageAndAnchor := func(cageID int64) {
			now := time.Now().UTC()
			mock.ExpectQuery(`SELECT id, account_id, proxy_id`).
				WithArgs(cageID).
				WillReturnRows(sqlmock.NewRows([]string{
					"id", "account_id", "proxy_id", "landing_binding_mode", "egress_policy",
					"allow_ipv6", "allow_udp", "dns_mode", "drift_policy",
					"timezone", "locale", "accept_language", "oai_language",
					"tls_oauth_profile_id", "tls_inference_profile_id",
					"client_os", "client_os_version", "client_arch",
					"client_runtime", "client_runtime_version", "client_app_version",
					"user_agent_oauth", "user_agent_inference", "originator", "hostname_alias",
					"convergence_seed", "claude_device_id", "codex_installation_id", "xai_client_identifier", "extra_identity",
					"gate_state", "gate_epoch", "lease_expires_at", "last_verified_at", "last_error",
					"credential_version", "locked_at", "created_at", "updated_at",
				}).AddRow(
					cageID, int64(585), int64(10), CageBindingModeSharedCapped, CageEgressPolicyStrictProxyOnly,
					false, false, CageDNSModeProxyDoHIPv4Only, CageDriftPolicySameIP,
					"UTC", "en_US.UTF-8", "en-US", "en-US",
					nil, nil,
					"macos", "15.0", "arm64", "node", "v24.11.0", "1.0.0",
					"ua-o", "ua-i", "", "",
					make([]byte, 32), "", "", "", []byte(`{}`),
					CageGateStateOpen, int64(1), nil, nil, "",
					int64(1), nil, now, now,
				))
			mock.ExpectQuery(`FROM account_cage_exit_anchors`).
				WithArgs(cageID).
				WillReturnRows(sqlmock.NewRows([]string{
					"id", "cage_id", "anchor_version", "is_active", "proxy_id",
					"exit_ip", "exit_country_code", "exit_region", "exit_city", "exit_timezone",
					"exit_asn", "exit_isp", "probe_source", "reason", "anchored_by", "anchored_at",
				}).AddRow(
					int64(1), cageID, 1, true, int64(10),
					"198.51.100.10", "US", "", "", "UTC",
					"", "", "test", "first_use", "system", now,
				))
		}

		// 1. 0 rows affected (DB quarantined/closed by another replica) -> fails closed locally!
		expectActiveCageAndAnchor(85)
		mock.ExpectExec(`UPDATE account_cages\s+SET lease_expires_at = \$2`).
			WithArgs(int64(85), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		drifted, _, rErr := svc.VerifyExitAndCheckDrift(context.Background(), 85, &ProxyExitInfo{IP: "198.51.100.10"})
		require.False(t, drifted)
		require.ErrorIs(t, rErr, cage.ErrCageClosed)
		require.Equal(t, cage.GateClosed, svc.LiveGate(85).Snapshot().State)

		// 2. RowsAffected() error propagates without extending LiveGate.
		_, err = svc.LiveGate(86).Open(cage.DefaultGateLease)
		require.NoError(t, err)
		expectActiveCageAndAnchor(86)
		rowsBoom := errors.New("rows affected boom")
		mock.ExpectExec(`UPDATE account_cages\s+SET lease_expires_at = \$2`).
			WithArgs(int64(86), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewErrorResult(rowsBoom))
		_, _, rErr = svc.VerifyExitAndCheckDrift(context.Background(), 86, &ProxyExitInfo{IP: "198.51.100.10"})
		require.ErrorIs(t, rErr, rowsBoom)

		// 3. 1 row affected aligns LiveGate lease deadline bit-for-bit to the exact SQL lease_expires_at argument.
		_, err = svc.LiveGate(87).Open(5 * time.Minute)
		require.NoError(t, err)
		expectActiveCageAndAnchor(87)
		capturedLease := &captureTimeArg{}
		mock.ExpectExec(`UPDATE account_cages\s+SET lease_expires_at = \$2`).
			WithArgs(int64(87), capturedLease).
			WillReturnResult(sqlmock.NewResult(0, 1))
		drifted, _, rErr = svc.VerifyExitAndCheckDrift(context.Background(), 87, &ProxyExitInfo{IP: "198.51.100.10"})
		require.NoError(t, rErr)
		require.False(t, drifted)
		require.False(t, capturedLease.got.IsZero())
		require.Zero(t, capturedLease.got.Nanosecond()%1000, "SQL lease_expires_at must be normalized to PostgreSQL microsecond precision")
		require.Equal(t, capturedLease.got, svc.LiveGate(87).Snapshot().LeaseExpiresAt,
			"LiveGate lease deadline must exactly match committed SQL lease_expires_at")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("unrelated authentication edit never suppresses WAL quarantine of an unchanged failed refresh token (direct and reconciled)", func(t *testing.T) {
		for _, reconciledMode := range []bool{false, true} {
			name := "direct_wal_quarantine"
			if reconciledMode {
				name = "reconciled_wal_quarantine"
			}
			t.Run(name, func(t *testing.T) {
				p1 := int64(10)
				oldFP := ComputeRefreshTokenFingerprint("", "rt-A")
				persistedAccounts := map[int64]*Account{
					598: {
						ID: 598, Name: "unrelated-edit", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
						Credentials: map[string]any{"refresh_token": "rt-A", "api_key": "sk-old"},
						ProxyID:     &p1, Concurrency: 2,
					},
				}
				st, db := newPersistedTestCageDB(
					persistedAccounts,
					[]*persistedCageRow{{
						ID: 98, AccountID: 598, GateState: CageGateStateOpen, GateEpoch: 1, CredentialVersion: 1,
					}},
					[]*persistedJournalRow{{
						ID: 980, AccountID: 598, CageID: 98, Platform: PlatformAnthropic,
						TokenFingerprint: oldFP, Stage: RefreshJournalStagePending, BaseCredentialVersion: 1,
					}},
				)
				defer func() { _ = db.Close() }()

				var events []string
				repo := &cageUpdateTestAccountRepo{
					b1AccountRepoStub: &b1AccountRepoStub{
						accounts: persistedAccounts,
						nextID:   700,
						events:   &events,
					},
				}
				cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
				_, err := cageSvc.LiveGate(98).Open(cage.DefaultGateLease)
				require.NoError(t, err)
				adminSvc := &adminServiceImpl{accountRepo: repo, accountCage: cageSvc}

				// In reconciled mode, peer worker A has already durably quarantined
				// both oauth_refresh_journal AND account_cages in PostgreSQL while
				// this process's local LiveGate(98) is still GateOpen!
				if reconciledMode {
					peerOutcome, peerErr := NewPostgresOAuthRefreshWALStore(db).MarkUnknownQuarantinedWithOutcome(
						context.Background(), 980, 98, "outcome_unknown", "peer 400 invalid_grant",
					)
					require.NoError(t, peerErr)
					require.True(t, peerOutcome.CageQuarantined)
					require.Equal(t, CageGateStateQuarantined, st.snapshotCage(98).GateState)
					require.Equal(t, cage.GateOpen, cageSvc.LiveGate(98).Snapshot().State, "local LiveGate not yet reconciled")
				}

				// Step 1: Administrator changes ONLY unrelated api_key while rt-A refresh is unresolved.
				// credential_version advances 1 -> 2, while last_oauth_reauth_cred_ver stays 0!
				_, err = adminSvc.UpdateAccount(context.Background(), 598, &UpdateAccountInput{
					Credentials: map[string]any{"api_key": "sk-new"},
				})
				require.NoError(t, err)
				mid := st.snapshotCage(98)
				require.Equal(t, int64(2), mid.CredentialVersion)
				require.Zero(t, mid.LastOAuthReauthCredVer)
				if reconciledMode {
					// Credential sync itself MUST immediately reconcile observed durable quarantine into LiveGate!
					require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(98).Snapshot().State,
						"credential sync must immediately restrict LiveGate upon observing durable quarantine")
				}

				// Step 2: Unknown WAL refresh outcome for rt-A (base_credential_version=1) arrives on a worker
				// whose local LiveGate is still open. Direct mode transitions journal + DB cage + LiveGate;
				// reconciled mode observes peer's unknown_quarantined journal + last_oauth_reauth_cred_ver(0) <= base(1)
				// and quarantines its local LiveGate. BOTH paths MUST end with BOTH durable DB and local LiveGate quarantined!
				walCageSvc := cageSvc
				if reconciledMode {
					walCageSvc = NewBerthAccountCageService(db, cage.NewCageTransportPool())
					_, err = walCageSvc.LiveGate(98).Open(cage.DefaultGateLease)
					require.NoError(t, err)
				}
				wal := NewBerthOAuthRefreshWAL(NewPostgresOAuthRefreshWALStore(db), walCageSvc)
				_, qErr := wal.quarantineUnknownOutcome(
					context.Background(),
					WALRefreshRequest{AccountID: 598, Platform: PlatformAnthropic, RefreshToken: "rt-A"},
					oldFP,
					980,
					98,
					"outcome_unknown",
					"400 invalid_grant",
					"oauth_refresh_unknown_quarantined",
					errors.New("400 invalid_grant"),
				)
				require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)
				require.Equal(t, RefreshJournalStageUnknownQuarantined, st.snapshotJournal(980).Stage)
				require.Equal(t, CageGateStateQuarantined, st.snapshotCage(98).GateState,
					"durable DB cage MUST be quarantined on both direct and reconciled paths")
				require.Equal(t, cage.GateQuarantined, walCageSvc.LiveGate(98).Snapshot().State,
					"local LiveGate MUST be quarantined on both direct and reconciled paths")
			})
		}
	})

	t.Run("consumed OAuth reopen intent after failed clear cannot be replayed by later unrelated auth edit", func(t *testing.T) {
		p1 := int64(10)
		persistedAccounts := map[int64]*Account{
			595: {
				ID: 595, Name: "consumed-intent", Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"refresh_token": "rt-old", "access_token": "at-old", "api_key": "sk-1"},
				ProxyID:     &p1, Concurrency: 2,
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{{
				ID: 95, AccountID: 595, GateState: CageGateStateOpen, GateEpoch: 1, CredentialVersion: 1,
			}},
			nil,
		)
		defer func() { _ = db.Close() }()

		var events []string
		repo := &cageUpdateTestAccountRepo{
			b1AccountRepoStub: &b1AccountRepoStub{
				accounts: persistedAccounts,
				nextID:   700,
				events:   &events,
			},
			clearErrByAccount: map[int64]error{595: errors.New("marker clear failed")},
		}
		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		_, err := cageSvc.LiveGate(95).Open(cage.DefaultGateLease)
		require.NoError(t, err)
		adminSvc := &adminServiceImpl{accountRepo: repo, accountCage: cageSvc}

		// 1. Access-token-only OAuth update succeeds on account_cages (last_cred_sync_seq=1), while marker clear fails.
		_, err = adminSvc.UpdateAccount(context.Background(), 595, &UpdateAccountInput{
			Credentials: map[string]any{"access_token": "at-fresh"},
		})
		require.NoError(t, err)
		require.Equal(t, int64(1), st.snapshotCage(95).LastSyncSeq)
		require.Equal(t, int64(2), st.snapshotCage(95).CredentialVersion)
		sync1 := ParsePendingCageCredentialSyncFromExtra(persistedAccounts[595].Extra)
		require.True(t, sync1.IsPending(), "marker clear failed transiently")
		require.Equal(t, int64(1), sync1.OAuthReauthSeq)

		// 2. Subsequent OAuth refresh fails -> cage transitions to OAuth quarantine!
		st.mu.Lock()
		st.cages[95].GateState = CageGateStateQuarantined
		st.cages[95].LastError = "oauth_refresh_unknown_quarantined: 400 invalid_grant"
		st.mu.Unlock()
		cageSvc.LiveGate(95).Quarantine("oauth_refresh_unknown_quarantined")

		// 3. Unrelated authentication field edit (api_key) generates seq=2 inheriting oauth_seq=1.
		// Because oauth_seq(1) <= last_cred_sync_seq(1), BOTH DB and LiveGate MUST stay quarantined!
		delete(repo.clearErrByAccount, 595)
		_, err = adminSvc.UpdateAccount(context.Background(), 595, &UpdateAccountInput{
			Credentials: map[string]any{"api_key": "sk-2"},
		})
		require.NoError(t, err)
		afterUnrelated := st.snapshotCage(95)
		require.Equal(t, int64(3), afterUnrelated.CredentialVersion)
		require.Equal(t, int64(2), afterUnrelated.LastSyncSeq)
		require.Equal(t, CageGateStateQuarantined, afterUnrelated.GateState,
			"already-applied OAuth authorization (oauth_seq=1 <= last_cred_sync_seq=1) MUST NOT reopen quarantine")
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(95).Snapshot().State)
	})

	t.Run("explicitly closed LiveGate is preserved even when DB row is OAuth-quarantined", func(t *testing.T) {
		p1 := int64(10)
		persistedAccounts := map[int64]*Account{
			596: {
				ID: 596, Name: "explicit-close", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"refresh_token": "rt-old"},
				ProxyID:     &p1, Concurrency: 2,
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{{
				ID: 96, AccountID: 596, GateState: CageGateStateQuarantined, GateEpoch: 2,
				LastError: "oauth_refresh_unknown_quarantined: 400", CredentialVersion: 1,
			}},
			nil,
		)
		defer func() { _ = db.Close() }()

		var events []string
		repo := &cageUpdateTestAccountRepo{
			b1AccountRepoStub: &b1AccountRepoStub{
				accounts: persistedAccounts,
				nextID:   700,
				events:   &events,
			},
		}
		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		cageSvc.LiveGate(96).CloseGate("admin_proxy_rebind")
		adminSvc := &adminServiceImpl{accountRepo: repo, accountCage: cageSvc}

		_, err := adminSvc.UpdateAccount(context.Background(), 596, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-fresh"},
		})
		require.NoError(t, err)
		after := st.snapshotCage(96)
		require.Equal(t, int64(2), after.CredentialVersion)
		require.Equal(t, CageGateStateQuarantined, after.GateState, "DB must not reopen while LiveGate has explicit closure")
		require.Equal(t, cage.GateClosed, cageSvc.LiveGate(96).Snapshot().State)
		require.Equal(t, "admin_proxy_rebind", cageSvc.LiveGate(96).Snapshot().LastReason)
	})

	t.Run("missing cage retains pending sync marker instead of acknowledging unapplied sequence", func(t *testing.T) {
		p1 := int64(10)
		persistedAccounts := map[int64]*Account{
			597: {
				ID: 597, Name: "no-cage-yet", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"refresh_token": "rt-old"},
				ProxyID:     &p1, Concurrency: 2,
			},
		}
		// No cage row exists yet for account 597!
		_, db := newPersistedTestCageDB(persistedAccounts, nil, nil)
		defer func() { _ = db.Close() }()

		var events []string
		repo := &cageUpdateTestAccountRepo{
			b1AccountRepoStub: &b1AccountRepoStub{
				accounts: persistedAccounts,
				nextID:   700,
				events:   &events,
			},
		}
		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		adminSvc := &adminServiceImpl{accountRepo: repo, accountCage: cageSvc}

		_, err := adminSvc.UpdateAccount(context.Background(), 597, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-fresh"},
		})
		require.NoError(t, err)
		pending := ParsePendingCageCredentialSyncFromExtra(persistedAccounts[597].Extra)
		require.True(t, pending.IsPending(), "unapplied sequence MUST remain pending when no active cage exists")
		require.Equal(t, int64(1), pending.Seq)
	})

	t.Run("re-submitting an already-quarantined refresh_token fails closed (same token is no-op; different quarantined token blocked by WAL)", func(t *testing.T) {
		p1 := int64(10)
		acc := &Account{
			ID: 505, Name: "stale-paste", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-expired"},
			ProxyID:     &p1, Concurrency: 2,
		}
		svc, cageSvc, _, cageMock, cleanup := newService(t, acc)
		defer cleanup()
		cageSvc.LiveGate(54).Quarantine("oauth_refresh_unknown_quarantined")

		// 1. Re-pasting identical expired token with no pending sync -> zero cage DB calls, stays quarantined!
		_, err := svc.UpdateAccount(context.Background(), 505, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-expired"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(54).Snapshot().State)

		// 2. Pasting a DIFFERENT previously-quarantined token -> bumps credential_version but WAL check blocks reopen!
		otherBadFP := ComputeRefreshTokenFingerprint("", "rt-other-quarantined")
		expectCageLookup(cageMock, 505, 54)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 505, `{"refresh_token":"rt-other-quarantined"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"rt_fp":"`+otherBadFP+`","auth_key":"refresh_token","auth_fp":"`+otherBadFP+`"}`)
		expectCageLockedRow(cageMock, 54, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400 invalid_grant", 0)
		cageMock.ExpectQuery(`SELECT EXISTS\(`).
			WithArgs(PlatformAnthropic, otherBadFP).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3,[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(54), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err = svc.UpdateAccount(context.Background(), 505, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-other-quarantined"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(54).Snapshot().State)
		require.NoError(t, cageMock.ExpectationsWereMet())
	})

	t.Run("manual credential update does NOT reopen IP-drift quarantine", func(t *testing.T) {
		p1 := int64(10)
		acc := &Account{
			ID: 506, Name: "drift-acc", Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-1", "access_token": "at-1"},
			ProxyID:     &p1, Concurrency: 2,
		}
		svc, cageSvc, _, cageMock, cleanup := newService(t, acc)
		defer cleanup()
		cageSvc.LiveGate(55).Quarantine("exit_ip_drifted:198.51.100.2->203.0.113.8")

		rt2FP := ComputeRefreshTokenFingerprint("", "rt-2")
		expectCageLookup(cageMock, 506, 55)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 506, `{"refresh_token":"rt-2","access_token":"at-2"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"rt_fp":"`+rt2FP+`","auth_key":"refresh_token","auth_fp":"`+rt2FP+`"}`)
		expectCageLockedRow(cageMock, 55, CageGateStateQuarantined, "exit_ip_drifted:198.51.100.2->203.0.113.8", 0)
		cageMock.ExpectQuery(`SELECT EXISTS\(`).
			WithArgs(PlatformOpenAI, rt2FP).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3,[\s\S]*last_oauth_reauth_cred_ver`).
			WithArgs(int64(55), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err := svc.UpdateAccount(context.Background(), 506, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": "rt-2", "access_token": "at-2"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(55).Snapshot().State)
		require.NoError(t, cageMock.ExpectationsWereMet())
	})

	t.Run("clearing refresh_token or changing aws_access_key_id bumps credential_version without reopening quarantine", func(t *testing.T) {
		p1 := int64(10)
		acc1 := &Account{
			ID: 507, Name: "clear-acc", Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-1", "access_token": "at-1"},
			ProxyID:     &p1, Concurrency: 2,
		}
		acc2 := &Account{
			ID: 508, Name: "bedrock-acc", Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
			Credentials: map[string]any{"aws_access_key_id": "AKIAOLD"},
			ProxyID:     &p1, Concurrency: 2,
		}
		svc, cageSvc, _, cageMock, cleanup := newService(t, acc1, acc2)
		defer cleanup()
		cageSvc.LiveGate(56).Quarantine("oauth_refresh_unknown_quarantined")
		cageSvc.LiveGate(57).Quarantine("oauth_refresh_unknown_quarantined")

		expectCageLookup(cageMock, 507, 56)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 507, `{"refresh_token":"","access_token":"at-1"}`, `{"seq":1,"pending":true}`)
		expectCageLockedRow(cageMock, 56, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400 invalid_grant", 0)
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3,[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(56), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err := svc.UpdateAccount(context.Background(), 507, &UpdateAccountInput{
			Credentials: map[string]any{"refresh_token": ""},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(56).Snapshot().State)

		expectCageLookup(cageMock, 508, 57)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 508, `{"aws_access_key_id":"AKIANEW"}`, `{"seq":1,"pending":true}`)
		expectCageLockedRow(cageMock, 57, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400 invalid_grant", 0)
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3,[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(57), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err = svc.UpdateAccount(context.Background(), 508, &UpdateAccountInput{
			Credentials: map[string]any{"aws_access_key_id": "AKIANEW"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(57).Snapshot().State)
		require.NoError(t, cageMock.ExpectationsWereMet())
	})

	t.Run("BulkUpdateAccounts uses locked deltas under concurrent mutation, deduplicates IDs, and recovers partial cage failure", func(t *testing.T) {
		p1 := int64(10)
		acc1 := &Account{
			ID: 509, Name: "bulk-1", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-old"},
			ProxyID:     &p1, Concurrency: 2,
		}
		acc2 := &Account{
			ID: 510, Name: "bulk-2", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-old"},
			ProxyID:     &p1, Concurrency: 2,
		}
		acc3 := &Account{
			ID: 513, Name: "bulk-3", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{"refresh_token": "rt-old-3"},
			ProxyID:     &p1, Concurrency: 2,
		}
		svc, cageSvc, acctRepo, cageMock, cleanup := newService(t, acc1, acc2, acc3)
		defer cleanup()
		cageSvc.LiveGate(58).Quarantine("oauth_refresh_stale_pending")
		_, _ = cageSvc.LiveGate(59).Open(cage.DefaultGateLease)
		cageSvc.LiveGate(63).Quarantine("oauth_refresh_unknown_quarantined")

		// Concurrent mutation changes acc2 in DB to rt-new AFTER GetByIDs and BEFORE BulkUpdate locks rows.
		mutatedOnce := false
		acctRepo.beforeBulkWriteMut = func(accounts map[int64]*Account) {
			if !mutatedOnce {
				mutatedOnce = true
				accounts[510].Credentials = map[string]any{"refresh_token": "rt-new"}
			}
		}

		rtNewFP := ComputeRefreshTokenFingerprint("", "rt-new")
		expectCageLookup(cageMock, 509, 58)
		cageMock.ExpectBegin().WillReturnError(sql.ErrConnDone)

		expectCageLookup(cageMock, 513, 63)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 513, `{"refresh_token":"rt-new"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"rt_fp":"`+rtNewFP+`","auth_key":"refresh_token","auth_fp":"`+rtNewFP+`"}`)
		expectCageLockedRow(cageMock, 63, CageGateStateQuarantined, "oauth_refresh_unknown_quarantined: 400", 0)
		cageMock.ExpectQuery(`SELECT EXISTS\(`).
			WithArgs(PlatformAnthropic, rtNewFP).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open'[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(63), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err := svc.BulkUpdateAccounts(context.Background(), &BulkUpdateAccountsInput{
			AccountIDs:  []int64{509, 509, 510, 513},
			Credentials: map[string]any{"refresh_token": "rt-new"},
		})
		require.ErrorIs(t, err, sql.ErrConnDone)
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(58).Snapshot().State, "acc1 failed and retains pending sync")
		require.True(t, ParsePendingCageCredentialSyncFromExtra(acctRepo.accounts[509].Extra).IsPending())
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(63).Snapshot().State, "acc3 must still sync despite acc1 failure")
		require.False(t, ParsePendingCageCredentialSyncFromExtra(acctRepo.accounts[513].Extra).IsPending())

		// Retry identical bulk call: ONLY acc1 has pending=true; acc2 and acc3 trigger ZERO cage calls!
		expectCageLookup(cageMock, 509, 58)
		cageMock.ExpectBegin()
		expectAuthoritativeAccountSync(cageMock, 509, `{"refresh_token":"rt-new"}`, `{"seq":1,"pending":true,"oauth_reauth":true,"oauth_seq":1,"rt_fp":"`+rtNewFP+`","auth_key":"refresh_token","auth_fp":"`+rtNewFP+`"}`)
		expectCageLockedRow(cageMock, 58, CageGateStateQuarantined, "oauth_refresh_stale_pending: abandoned", 0)
		cageMock.ExpectQuery(`SELECT EXISTS\(`).
			WithArgs(PlatformAnthropic, rtNewFP).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
		cageMock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$4,\s+gate_state = 'open'[\s\S]*last_cred_sync_seq`).
			WithArgs(int64(58), sqlmock.AnyArg(), int64(1), int64(1)).
			WillReturnResult(sqlmock.NewResult(0, 1))
		cageMock.ExpectCommit()

		_, err = svc.BulkUpdateAccounts(context.Background(), &BulkUpdateAccountsInput{
			AccountIDs:  []int64{509, 510, 513},
			Credentials: map[string]any{"refresh_token": "rt-new"},
		})
		require.NoError(t, err)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(58).Snapshot().State)
		require.False(t, ParsePendingCageCredentialSyncFromExtra(acctRepo.accounts[509].Extra).IsPending())
		require.NoError(t, cageMock.ExpectationsWereMet())
	})

	t.Run("superseded MarkUnknownQuarantinedWithOutcome and RowsAffected error handling", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		_, err = cageSvc.LiveGate(60).Open(cage.DefaultGateLease)
		require.NoError(t, err)

		walStore := NewPostgresOAuthRefreshWALStore(db)
		wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)

		// 1. Superseded WAL failure (last_oauth_reauth_cred_ver > base_credential_version) matches 0 rows
		//    and observes durable gate_state='open' -> LiveGate stays Open.
		mock.ExpectBegin()
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'unknown_quarantined'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE account_cages\s+SET gate_state = 'quarantined'[\s\S]*last_oauth_reauth_cred_ver`).
			WithArgs(int64(60), "oauth_refresh_unknown_quarantined: late 400 invalid_grant", int64(700)).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`SELECT COALESCE\(gate_state, ''\), COALESCE\(last_error, ''\)\s+FROM account_cages\s+WHERE id = \$1 AND deleted_at IS NULL`).
			WithArgs(int64(60)).
			WillReturnRows(sqlmock.NewRows([]string{"gate_state", "last_error"}).AddRow(CageGateStateOpen, ""))
		mock.ExpectCommit()

		_, qErr := wal.quarantineUnknownOutcome(
			context.Background(),
			WALRefreshRequest{AccountID: 520, Platform: PlatformAnthropic, RefreshToken: "rt-old"},
			ComputeRefreshTokenFingerprint("", "rt-old"),
			700,
			60,
			"outcome_unknown",
			"late 400 invalid_grant",
			"oauth_refresh_unknown_quarantined",
			errors.New("late 400 invalid_grant"),
		)
		require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(60).Snapshot().State)

		// 2. RowsAffected() error on account_cages UPDATE MUST roll back and propagate (never silently treated as 0 rows).
		rowsErrBoom := errors.New("rows affected driver error")
		mock.ExpectBegin()
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'unknown_quarantined'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE account_cages\s+SET gate_state = 'quarantined'`).
			WithArgs(int64(60), "oauth_refresh_unknown_quarantined: io", int64(701)).
			WillReturnResult(sqlmock.NewErrorResult(rowsErrBoom))
		mock.ExpectRollback()

		outcome, mErr := walStore.MarkUnknownQuarantinedWithOutcome(context.Background(), 701, 60, "outcome_unknown", "io")
		require.ErrorIs(t, mErr, rowsErrBoom)
		require.False(t, outcome.CageQuarantined)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(60).Snapshot().State)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("deterministic barrier concurrency: WAL quarantine vs concurrent re-auth on shared persisted DB", func(t *testing.T) {
		oldFP := ComputeRefreshTokenFingerprint("", "rt-old")
		atFreshFP := computeCredentialValueFingerprint("at-fresh-530")
		persistedAccounts := map[int64]*Account{
			530: {
				ID: 530, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
				Credentials: map[string]any{"access_token": "at-fresh-530"},
				Extra: map[string]any{
					BerthCageCredSyncExtraKey: (&PendingCageCredentialSync{
						Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1,
						AuthCredKey: "access_token", AuthCredFP: atFreshFP,
					}).ToMap(),
				},
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{
				{ID: 70, AccountID: 530, GateState: CageGateStateOpen, GateEpoch: 1, CredentialVersion: 1},
			},
			[]*persistedJournalRow{
				{ID: 700, AccountID: 530, CageID: 70, Platform: PlatformAnthropic, TokenFingerprint: oldFP, Stage: RefreshJournalStagePending, BaseCredentialVersion: 1},
			},
		)
		defer func() { _ = db.Close() }()

		walEntered := make(chan struct{})
		releaseWAL := make(chan struct{})
		st.onBeforeJournalUpdate = func(journalID int64) {
			if journalID == 700 {
				close(walEntered)
				<-releaseWAL
			}
		}

		var (
			reauthHookMu   sync.Mutex
			reauthHookArm  bool
			reauthWaiting  = make(chan struct{})
			reauthAcquired = make(chan struct{})
		)
		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		cageSvc.onBeforeCageLockWait = func(cageID int64) {
			reauthHookMu.Lock()
			armed := reauthHookArm
			reauthHookMu.Unlock()
			if armed && cageID == 70 {
				close(reauthWaiting)
			}
		}
		cageSvc.onAfterCageLockAcquired = func(cageID int64) {
			reauthHookMu.Lock()
			armed := reauthHookArm
			reauthHookMu.Unlock()
			if armed && cageID == 70 {
				close(reauthAcquired)
			}
		}
		_, err := cageSvc.LiveGate(70).Open(cage.DefaultGateLease)
		require.NoError(t, err)

		wal := NewBerthOAuthRefreshWAL(NewPostgresOAuthRefreshWALStore(db), cageSvc)

		walDone := make(chan error, 1)
		go func() {
			_, qErr := wal.quarantineUnknownOutcome(
				context.Background(),
				WALRefreshRequest{AccountID: 530, Platform: PlatformAnthropic, RefreshToken: "rt-old"},
				oldFP,
				700,
				70,
				"outcome_unknown",
				"400 invalid_grant",
				"oauth_refresh_unknown_quarantined",
				errors.New("400 invalid_grant"),
			)
			walDone <- qErr
		}()

		select {
		case <-walEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for WAL to hold cageTransitionMu")
		}

		reauthHookMu.Lock()
		reauthHookArm = true
		reauthHookMu.Unlock()

		reauthDone := make(chan error, 1)
		go func() {
			reauthDone <- cageSvc.SyncCredentialVersionForAccount(context.Background(), 530, PlatformAnthropic, &PendingCageCredentialSync{
				Seq:         1,
				Pending:     true,
				OAuthReauth: true,
			})
		}()

		// Deterministic barrier (zero sleep): confirm re-auth finished non-locking lookup and reached mu.Lock(),
		// while strictly blocked from acquiring the lock until WAL commits DB + quarantines LiveGate.
		select {
		case <-reauthWaiting:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for re-auth to reach cageTransitionMu")
		}
		select {
		case <-reauthAcquired:
			t.Fatal("re-auth acquired cageTransitionMu while WAL still held it")
		default:
		}

		close(releaseWAL)

		select {
		case qErr := <-walDone:
			require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for WAL goroutine")
		}
		select {
		case <-reauthAcquired:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for re-auth to acquire cageTransitionMu")
		}
		select {
		case rErr := <-reauthDone:
			require.NoError(t, rErr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for re-auth goroutine")
		}

		finalRow := st.snapshotCage(70)
		require.Equal(t, CageGateStateOpen, finalRow.GateState)
		require.Equal(t, int64(2), finalRow.CredentialVersion)
		require.Equal(t, int64(1), finalRow.LastSyncSeq)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(70).Snapshot().State,
			"persisted DB and LiveGate MUST both end open (never overwritten by delayed WAL quarantine)")
	})

	t.Run("deterministic barrier concurrency: re-auth first updates shared DB version before concurrent reconciled WAL path runs", func(t *testing.T) {
		oldFP := ComputeRefreshTokenFingerprint("", "rt-old")
		atFreshFP := computeCredentialValueFingerprint("at-fresh-531")
		persistedAccounts := map[int64]*Account{
			531: {
				ID: 531, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
				Credentials: map[string]any{"access_token": "at-fresh-531"},
				Extra: map[string]any{
					BerthCageCredSyncExtraKey: (&PendingCageCredentialSync{
						Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1,
						AuthCredKey: "access_token", AuthCredFP: atFreshFP,
					}).ToMap(),
				},
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{
				{ID: 71, AccountID: 531, GateState: CageGateStateQuarantined, GateEpoch: 2, LastError: "oauth_refresh_unknown_quarantined: 400", CredentialVersion: 1},
			},
			[]*persistedJournalRow{
				// Journal already transitioned to unknown_quarantined by another worker so WAL hits the reconciled path!
				{ID: 701, AccountID: 531, CageID: 71, Platform: PlatformAnthropic, TokenFingerprint: oldFP, Stage: RefreshJournalStageUnknownQuarantined, BaseCredentialVersion: 1},
			},
		)
		defer func() { _ = db.Close() }()

		reauthInSQL := make(chan struct{})
		releaseReauth := make(chan struct{})
		st.onBeforeUpdateCage = func(cageID int64, _ bool) {
			if cageID == 71 {
				close(reauthInSQL)
				<-releaseReauth
			}
		}

		var (
			walHookMu   sync.Mutex
			walHookArm  bool
			walWaiting  = make(chan struct{})
			walAcquired = make(chan struct{})
		)
		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		cageSvc.onBeforeCageLockWait = func(cageID int64) {
			walHookMu.Lock()
			armed := walHookArm
			walHookMu.Unlock()
			if armed && cageID == 71 {
				close(walWaiting)
			}
		}
		cageSvc.onAfterCageLockAcquired = func(cageID int64) {
			walHookMu.Lock()
			armed := walHookArm
			walHookMu.Unlock()
			if armed && cageID == 71 {
				close(walAcquired)
			}
		}
		cageSvc.LiveGate(71).Quarantine("oauth_refresh_unknown_quarantined")

		// Goroutine 1: Re-auth holds cageTransitionMu(71) and pauses right before committing UPDATE account_cages.
		reauthDone := make(chan error, 1)
		go func() {
			reauthDone <- cageSvc.SyncCredentialVersionForAccount(context.Background(), 531, PlatformAnthropic, &PendingCageCredentialSync{
				Seq:         1,
				Pending:     true,
				OAuthReauth: true,
			})
		}()

		select {
		case <-reauthInSQL:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for re-auth to enter SQL update under cageTransitionMu")
		}

		// Goroutine 2: Concurrent WAL path runs against the SAME shared PostgresOAuthRefreshWALStore + db.
		// Because WAL acquires cageTransitionMu(71), it blocks until re-auth finishes bumping credential_version 1->2
		// and reopening LiveGate(71), then observes the real SQL-mutated credential_version=2 during reconciliation!
		walHookMu.Lock()
		walHookArm = true
		walHookMu.Unlock()

		wal := NewBerthOAuthRefreshWAL(NewPostgresOAuthRefreshWALStore(db), cageSvc)
		walDone := make(chan error, 1)
		go func() {
			_, qErr := wal.quarantineUnknownOutcome(
				context.Background(),
				WALRefreshRequest{AccountID: 531, Platform: PlatformAnthropic, RefreshToken: "rt-old"},
				oldFP,
				701,
				71,
				"outcome_unknown",
				"late 400",
				"oauth_refresh_unknown_quarantined",
				errors.New("late 400"),
			)
			walDone <- qErr
		}()
		select {
		case <-walWaiting:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for reconciled WAL to reach cageTransitionMu")
		}
		select {
		case <-walAcquired:
			t.Fatal("reconciled WAL acquired cageTransitionMu while re-auth still held it")
		default:
		}

		close(releaseReauth)

		select {
		case rErr := <-reauthDone:
			require.NoError(t, rErr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for re-auth goroutine")
		}
		select {
		case <-walAcquired:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for reconciled WAL to acquire cageTransitionMu")
		}
		select {
		case qErr := <-walDone:
			require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for reconciled WAL goroutine")
		}

		finalRow := st.snapshotCage(71)
		require.Equal(t, int64(2), finalRow.CredentialVersion)
		require.Equal(t, CageGateStateOpen, finalRow.GateState)
		require.Equal(t, cage.GateOpen, cageSvc.LiveGate(71).Snapshot().State,
			"concurrent reconciled WAL path MUST observe SQL-mutated credential_version=2 under cageTransitionMu and keep LiveGate open")
	})
}

type shadowBillingSettingsCaptureRepo struct {
	*b1AccountRepoStub
	lastSettings AccountBillingSettingsUpdate
}

func (r *shadowBillingSettingsCaptureRepo) UpdateWithAccountBillingSettings(
	ctx context.Context,
	account *Account,
	settings AccountBillingSettingsUpdate,
) error {
	r.lastSettings = settings
	prev := r.accounts[account.ID]
	if settings.PreserveCredentials && prev != nil {
		account.Credentials = shallowCopyMap(prev.Credentials)
	}
	return r.Update(ctx, account)
}

func TestAdminUpdateAccount_ShadowEmptyVsNilCredentialsPreservesSemantics(t *testing.T) {
	parentID := int64(700)
	shadowAcc := &Account{
		ID:              701,
		Name:            "spark-shadow",
		Platform:        PlatformOpenAI,
		Type:            AccountTypeOAuth,
		Status:          StatusActive,
		Concurrency:     2,
		ParentAccountID: &parentID,
		Credentials: map[string]any{
			"model_mapping": map[string]any{"gpt-5": "gpt-5-spark"},
		},
	}
	var events []string
	repo := &shadowBillingSettingsCaptureRepo{
		b1AccountRepoStub: &b1AccountRepoStub{
			events:   &events,
			accounts: map[int64]*Account{701: shadowAcc},
		},
	}
	svc := &adminServiceImpl{
		accountRepo:        repo,
		accountBillingRepo: repo,
		proxyRepo:          &b1ProxyRepoStub{},
	}

	// 1. Omitted credentials (nil) preserves existing shadow model_mapping.
	_, err := svc.UpdateAccount(context.Background(), 701, &UpdateAccountInput{
		Name: "spark-shadow-renamed",
	})
	require.NoError(t, err)
	require.True(t, repo.lastSettings.PreserveCredentials, "nil credentials on shadow must preserve existing credentials")
	require.False(t, repo.lastSettings.PreserveLockedSensitiveCreds)
	require.False(t, repo.lastSettings.TrackCageCredentialSync)
	require.Contains(t, repo.accounts[701].Credentials, "model_mapping")

	// 2. Explicit non-nil empty map ({}) MUST persist cleared shadow credentials (PreserveCredentials == false).
	_, err = svc.UpdateAccount(context.Background(), 701, &UpdateAccountInput{
		Credentials: map[string]any{},
	})
	require.NoError(t, err)
	require.False(t, repo.lastSettings.PreserveCredentials, "explicit empty credentials map on shadow must persist cleared credentials")
	require.False(t, repo.lastSettings.PreserveLockedSensitiveCreds)
	require.False(t, repo.lastSettings.TrackCageCredentialSync)
	require.Empty(t, repo.accounts[701].Credentials)
}

func TestBerthAccountCageService_Round11ConvergenceAndFailClosedRegressions(t *testing.T) {
	attachLiveConn := func(t *testing.T, g *cage.CageGate) (net.Conn, func()) {
		t.Helper()
		ep, _, err := g.CheckDialAllowed("api.anthropic.com:443")
		require.NoError(t, err)
		c1, c2 := net.Pipe()
		fenced, err := g.RegisterConn(ep, c1, false)
		require.NoError(t, err)
		return fenced, func() {
			_ = fenced.Close()
			_ = c2.Close()
		}
	}

	// P1-1: WAL direct, reconciled, abandoned-pending (direct & reconciled), and reconciled
	// pre-send-abort paths MUST converge a stale open LiveGate to durable IP-drift quarantine
	// or explicit closure AND synchronously revoke active connections.
	t.Run("P1-1 WAL paths reconcile stale open LiveGate to durable stronger restriction", func(t *testing.T) {
		restrictions := []struct {
			name         string
			dbState      string
			dbReason     string
			wantLive     cage.GateState
			wantReason   string
		}{
			{
				name:       "durable_ip_drift_quarantine",
				dbState:    CageGateStateQuarantined,
				dbReason:   "exit_ip_drifted:198.51.100.1->203.0.113.9",
				wantLive:   cage.GateQuarantined,
				wantReason: "exit_ip_drifted:198.51.100.1->203.0.113.9",
			},
			{
				name:       "durable_explicit_closure",
				dbState:    CageGateStateClosed,
				dbReason:   "admin_proxy_rebind",
				wantLive:   cage.GateClosed,
				wantReason: "admin_proxy_rebind",
			},
		}
		paths := []string{
			"direct_quarantine_unknown_outcome",
			"reconciled_quarantine_unknown_outcome",
			"direct_stale_pending_abandoned",
			"reconciled_stale_pending_abandoned",
			"reconciled_abort_pending_pre_send",
		}

		for rIdx, res := range restrictions {
			for pIdx, pathName := range paths {
				t.Run(res.name+"/"+pathName, func(t *testing.T) {
					acctID := int64(8100 + rIdx*10 + pIdx)
					cageID := int64(810 + rIdx*10 + pIdx)
					journalID := int64(81000 + rIdx*10 + pIdx)
					oldFP := ComputeRefreshTokenFingerprint("", "rt-old")
					staleTS := time.Now().UTC().Add(-refreshWALStalePendingTimeout - time.Minute)
					p1 := int64(10)

					persistedAccounts := map[int64]*Account{
						acctID: {
							ID: acctID, Name: "wal-conv", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
							Credentials: map[string]any{"refresh_token": "rt-old"},
							ProxyID:     &p1, Concurrency: 2,
						},
					}
					initialJournalStage := RefreshJournalStagePending
					if pathName == "reconciled_quarantine_unknown_outcome" || pathName == "reconciled_abort_pending_pre_send" {
						initialJournalStage = RefreshJournalStageUnknownQuarantined
					}
					st, db := newPersistedTestCageDB(
						persistedAccounts,
						[]*persistedCageRow{{
							ID: cageID, AccountID: acctID, GateState: res.dbState,
							GateEpoch: 3, LastError: res.dbReason, CredentialVersion: 1,
						}},
						[]*persistedJournalRow{{
							ID: journalID, AccountID: acctID, CageID: cageID, Platform: PlatformAnthropic,
							TokenFingerprint: oldFP, Stage: initialJournalStage, BaseCredentialVersion: 1,
							UpdatedAt: staleTS,
						}},
					)
					defer func() { _ = db.Close() }()

					cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
					_, err := cageSvc.LiveGate(cageID).Open(5 * time.Minute)
					require.NoError(t, err)
					fencedConn, cleanupConn := attachLiveConn(t, cageSvc.LiveGate(cageID))
					defer cleanupConn()

					wal := NewBerthOAuthRefreshWAL(NewPostgresOAuthRefreshWALStore(db), cageSvc)
					req := WALRefreshRequest{AccountID: acctID, Platform: PlatformAnthropic, RefreshToken: "rt-old"}

					switch pathName {
					case "direct_quarantine_unknown_outcome", "reconciled_quarantine_unknown_outcome":
						_, qErr := wal.quarantineUnknownOutcome(
							context.Background(), req, oldFP, journalID, cageID,
							"outcome_unknown", "400 invalid_grant", "oauth_refresh_unknown_quarantined",
							errors.New("400 invalid_grant"),
						)
						require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)

					case "direct_stale_pending_abandoned":
						_, qErr := wal.ExecuteRefresh(context.Background(), req, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
							t.Fatal("must not dial upstream on stale pending row")
							return nil, nil
						})
						require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)

					case "reconciled_stale_pending_abandoned":
						// Peer transitions pending -> unknown_quarantined right before our UPDATE runs.
						st.onBeforeJournalUpdate = func(id int64) {
							st.mu.Lock()
							if j, ok := st.journals[id]; ok {
								j.Stage = RefreshJournalStageUnknownQuarantined
							}
							st.mu.Unlock()
						}
						_, qErr := wal.ExecuteRefresh(context.Background(), req, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
							t.Fatal("must not dial upstream on stale pending row")
							return nil, nil
						})
						require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)

					case "reconciled_abort_pending_pre_send":
						_, qErr := wal.abortPendingPreSend(
							context.Background(), req, oldFP, journalID, cageID,
							"pre_send", "dial failed", nil, errors.New("dial failed"),
						)
						require.ErrorIs(t, qErr, ErrRefreshOutcomeUnknownQuarantined)
					}

					// DB stronger restriction MUST remain intact (never downgraded to oauth_refresh_).
					afterDB := st.snapshotCage(cageID)
					require.Equal(t, res.dbState, afterDB.GateState)
					require.Equal(t, res.dbReason, afterDB.LastError)

					// Worker A's stale open LiveGate MUST converge immediately and revoke active connections!
					snap := cageSvc.LiveGate(cageID).Snapshot()
					require.Equal(t, res.wantLive, snap.State)
					require.Equal(t, res.wantReason, snap.LastReason)
					_, writeErr := fencedConn.Write([]byte("after-durable-restriction"))
					require.Error(t, writeErr, "active connection on stale open LiveGate MUST be revoked")
				})
			}
		}
	})

	// P1-2: Credential synchronization MUST enforce observed durable restrictions into LiveGate
	// even when subsequent SQL operations (journal check, UPDATE, RowsAffected, or tx.Commit) fail.
	t.Run("P1-2 syncCredentialVersionForAccount reconciles durable restriction on SQL and commit failures", func(t *testing.T) {
		failureModes := []string{
			"journal_lookup_error",
			"update_exec_error",
			"update_zero_rows",
			"commit_error",
		}
		for idx, mode := range failureModes {
			t.Run(mode, func(t *testing.T) {
				db, mock, err := sqlmock.New()
				require.NoError(t, err)
				defer func() { _ = db.Close() }()

				acctID := int64(8200 + idx)
				cageID := int64(820 + idx)
				rtFP := ComputeRefreshTokenFingerprint("", "rt-fresh")
				pending := &PendingCageCredentialSync{
					Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1,
					RefreshTokenFP: rtFP, AuthCredKey: "refresh_token", AuthCredFP: rtFP,
				}
				pendingJSON, err := json.Marshal(pending.ToMap())
				require.NoError(t, err)
				credsJSON := `{"refresh_token":"rt-fresh"}`

				cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
				_, err = cageSvc.LiveGate(cageID).Open(5 * time.Minute)
				require.NoError(t, err)
				fencedConn, cleanupConn := attachLiveConn(t, cageSvc.LiveGate(cageID))
				defer cleanupConn()

				mock.ExpectQuery(`SELECT id\s+FROM account_cages\s+WHERE account_id = \$1 AND deleted_at IS NULL`).
					WithArgs(acctID).
					WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(cageID))
				mock.ExpectBegin()
				mock.ExpectQuery(`SELECT COALESCE\(credentials, '\{\}'::jsonb\),\s+COALESCE\(extra -> '_berth_cage_cred_sync', 'null'::jsonb\)\s+FROM accounts`).
					WithArgs(acctID).
					WillReturnRows(sqlmock.NewRows([]string{"credentials", "pending"}).AddRow([]byte(credsJSON), pendingJSON))
				mock.ExpectQuery(`SELECT id,\s+COALESCE\(gate_state, ''\),\s+COALESCE\(last_error, ''\),\s+COALESCE\(NULLIF\(extra_identity ->> 'last_cred_sync_seq', ''\)::bigint, 0\)\s+FROM account_cages\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR UPDATE`).
					WithArgs(cageID).
					WillReturnRows(sqlmock.NewRows([]string{"id", "gate_state", "last_error", "last_sync_seq"}).
						AddRow(cageID, CageGateStateQuarantined, "exit_ip_drifted:1.1.1.1->9.9.9.9", int64(0)))

				switch mode {
				case "journal_lookup_error":
					mock.ExpectQuery(`SELECT EXISTS\([\s\S]*FROM oauth_refresh_journal`).
						WithArgs(PlatformAnthropic, rtFP).
						WillReturnError(errors.New("journal read boom"))
					mock.ExpectRollback()
				case "update_exec_error":
					mock.ExpectQuery(`SELECT EXISTS\([\s\S]*FROM oauth_refresh_journal`).
						WithArgs(PlatformAnthropic, rtFP).
						WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
					mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3`).
						WithArgs(cageID, int64(1), int64(1)).
						WillReturnError(errors.New("update exec boom"))
					mock.ExpectRollback()
				case "update_zero_rows":
					mock.ExpectQuery(`SELECT EXISTS\([\s\S]*FROM oauth_refresh_journal`).
						WithArgs(PlatformAnthropic, rtFP).
						WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
					mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3`).
						WithArgs(cageID, int64(1), int64(1)).
						WillReturnResult(sqlmock.NewResult(0, 0))
					mock.ExpectRollback()
				case "commit_error":
					mock.ExpectQuery(`SELECT EXISTS\([\s\S]*FROM oauth_refresh_journal`).
						WithArgs(PlatformAnthropic, rtFP).
						WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
					mock.ExpectExec(`UPDATE account_cages\s+SET credential_version = credential_version \+ \$3`).
						WithArgs(cageID, int64(1), int64(1)).
						WillReturnResult(sqlmock.NewResult(0, 1))
					mock.ExpectCommit().WillReturnError(errors.New("commit boom"))
				}

				syncErr := cageSvc.SyncCredentialVersionForAccount(context.Background(), acctID, PlatformAnthropic, pending)
				require.Error(t, syncErr)
				require.NoError(t, mock.ExpectationsWereMet())

				// LiveGate MUST already be quarantined with the durable IP-drift reason and have revoked active connections!
				snap := cageSvc.LiveGate(cageID).Snapshot()
				require.Equal(t, cage.GateQuarantined, snap.State)
				require.Equal(t, "exit_ip_drifted:1.1.1.1->9.9.9.9", snap.LastReason)
				_, writeErr := fencedConn.Write([]byte("after-failed-sync-observed-drift"))
				require.Error(t, writeErr, "active connection MUST be revoked immediately upon observing durable quarantine even when SQL fails")
			})
		}
	})

	// P1-3: Durable OAuth quarantine + stale unexpired open LiveGate with active connection ->
	// valid OAuth reauthorization MUST advance local epoch AND revoke pre-quarantine connection.
	t.Run("P1-3 OAuth reopen advances local epoch and revokes pre-quarantine connection on unexpired open LiveGate", func(t *testing.T) {
		acctID := int64(8301)
		cageID := int64(831)
		rtFP := ComputeRefreshTokenFingerprint("", "rt-reauth-fresh")
		pending := &PendingCageCredentialSync{
			Seq: 1, Pending: true, OAuthReauth: true, OAuthReauthSeq: 1,
			RefreshTokenFP: rtFP, AuthCredKey: "refresh_token", AuthCredFP: rtFP,
		}
		persistedAccounts := map[int64]*Account{
			acctID: {
				ID: acctID, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
				Credentials: map[string]any{"refresh_token": "rt-reauth-fresh"},
				Extra:       map[string]any{BerthCageCredSyncExtraKey: pending.ToMap()},
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{{
				ID: cageID, AccountID: acctID, GateState: CageGateStateQuarantined,
				GateEpoch: 4, LastError: "oauth_refresh_unknown_quarantined: peer 400", CredentialVersion: 1,
			}},
			nil,
		)
		defer func() { _ = db.Close() }()

		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		// Simulate Worker A never having observed Worker B's durable quarantine:
		// local LiveGate is still unexpired GateOpen with a live pre-quarantine socket.
		_, err := cageSvc.LiveGate(cageID).Open(5 * time.Minute)
		require.NoError(t, err)
		prevEpoch := cageSvc.LiveGate(cageID).Snapshot().Epoch
		fencedConn, cleanupConn := attachLiveConn(t, cageSvc.LiveGate(cageID))
		defer cleanupConn()

		require.NoError(t, cageSvc.SyncCredentialVersionForAccount(context.Background(), acctID, PlatformAnthropic, pending))

		afterDB := st.snapshotCage(cageID)
		require.Equal(t, CageGateStateOpen, afterDB.GateState)
		require.Equal(t, int64(5), afterDB.GateEpoch)
		require.Equal(t, int64(2), afterDB.CredentialVersion)

		snap := cageSvc.LiveGate(cageID).Snapshot()
		require.Equal(t, cage.GateOpen, snap.State)
		require.Equal(t, prevEpoch+1, snap.Epoch, "durable quarantine->open reopen MUST advance local epoch even from unexpired GateOpen")
		_, writeErr := fencedConn.Write([]byte("pre-quarantine-socket-must-die"))
		require.Error(t, writeErr, "pre-quarantine connection MUST be revoked on OAuth reopen")
	})

	// P2-1: Legacy fingerprint-only markers lacking auth_key/auth_fp MUST fail closed for OAuth reopening
	// while still performing ordinary credential_version and last_cred_sync_seq synchronization.
	t.Run("P2-1 legacy rt_fp-only marker fails closed without automatic OAuth reopen", func(t *testing.T) {
		acctID := int64(8401)
		cageID := int64(841)
		sameFP := ComputeRefreshTokenFingerprint("", "shared-tok")
		legacyMarker := &PendingCageCredentialSync{
			Seq:            1,
			Pending:        true,
			OAuthReauth:    true,
			OAuthReauthSeq: 1,
			RefreshTokenFP: sameFP,
			// AuthCredKey and AuthCredFP intentionally omitted (legacy marker).
		}
		creds := map[string]any{"refresh_token": "shared-tok", "grok_refresh_token": "shared-tok"}
		require.False(t, qualifyingOAuthCredentialStillPresent(legacyMarker, creds),
			"marker missing AuthCredKey/AuthCredFP MUST fail closed")

		persistedAccounts := map[int64]*Account{
			acctID: {
				ID: acctID, Platform: PlatformGrok, Type: AccountTypeOAuth,
				Credentials: creds,
				Extra:       map[string]any{BerthCageCredSyncExtraKey: legacyMarker.ToMap()},
			},
		}
		st, db := newPersistedTestCageDB(
			persistedAccounts,
			[]*persistedCageRow{{
				ID: cageID, AccountID: acctID, GateState: CageGateStateQuarantined,
				GateEpoch: 2, LastError: "oauth_refresh_unknown_quarantined: 400", CredentialVersion: 1,
			}},
			nil,
		)
		defer func() { _ = db.Close() }()

		cageSvc := NewBerthAccountCageService(db, cage.NewCageTransportPool())
		cageSvc.LiveGate(cageID).Quarantine("oauth_refresh_unknown_quarantined")

		require.NoError(t, cageSvc.SyncCredentialVersionForAccount(context.Background(), acctID, PlatformGrok, legacyMarker))
		afterDB := st.snapshotCage(cageID)
		require.Equal(t, int64(2), afterDB.CredentialVersion, "ordinary credential_version sync must still succeed")
		require.Equal(t, int64(1), afterDB.LastSyncSeq)
		require.Zero(t, afterDB.LastOAuthReauthCredVer, "legacy marker without key binding MUST NOT advance last_oauth_reauth_cred_ver")
		require.Equal(t, CageGateStateQuarantined, afterDB.GateState, "legacy marker without key binding MUST NOT auto-reopen quarantine")
		require.Equal(t, cage.GateQuarantined, cageSvc.LiveGate(cageID).Snapshot().State)
	})
}
