package service

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/antigravity"
	"github.com/stretchr/testify/require"
)

type stubLeaseStatusAccounts struct {
	mu       sync.RWMutex
	accounts map[int64]*Account
	err      error
}

func (s *stubLeaseStatusAccounts) GetAccount(_ context.Context, id int64) (*Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.err != nil {
		return nil, s.err
	}
	acc, ok := s.accounts[id]
	if !ok {
		return nil, ErrAccountNotFound
	}
	return acc, nil
}

type stubLeaseStatusUsage struct {
	fn func(ctx context.Context, accountID int64) (*UsageInfo, error)
}

func (s *stubLeaseStatusUsage) GetUsage(ctx context.Context, accountID int64, _ ...bool) (*UsageInfo, error) {
	return s.fn(ctx, accountID)
}

type stubLeaseStatusClaudeResets struct {
	fn func(ctx context.Context, accountID int64) (*ClaudeResetCredits, error)
}

func (s *stubLeaseStatusClaudeResets) Query(ctx context.Context, id int64) (*ClaudeResetCredits, error) {
	return s.fn(ctx, id)
}

type stubLeaseStatusOpenAIQuota struct {
	fn func(ctx context.Context, accountID int64) (*OpenAIQuotaUsage, error)
}

func (s *stubLeaseStatusOpenAIQuota) QueryUsage(ctx context.Context, accountID int64) (*OpenAIQuotaUsage, error) {
	return s.fn(ctx, accountID)
}

func newTestLeaseServiceForStatus(t *testing.T) (*BerthEdgeLeaseService, *MemoryEdgeLeaseStore) {
	t.Helper()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	revSeq := int64(1)
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, nil, nil, pub, priv, kid)
	return leaseSvc, leaseStore
}

func insertActiveLease(t *testing.T, store *MemoryEdgeLeaseStore, rec WorkSessionLeaseRecord) {
	t.Helper()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}
	if rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = time.Now().Add(15 * time.Minute)
	}
	require.NoError(t, store.InsertLease(context.Background(), rec))
}

func TestBerthLeaseStatusService_ClaudeOAuthAndAPIKey(t *testing.T) {
	now := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC)
	fiveHReset := now.Add(3 * time.Hour)
	sevenDReset := now.Add(24 * time.Hour)
	fableReset := now.Add(48 * time.Hour)
	expEarly := now.Add(72 * time.Hour)
	expLate := now.Add(144 * time.Hour)
	expPast := now.Add(-1 * time.Hour)

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-claude-oauth",
		UserID:    10,
		APIKeyID:  100,
		Platform:  PlatformAnthropic,
		AccountID: 26,
		ExpiresAt: now.Add(time.Hour),
	})
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-claude-apikey",
		UserID:    10,
		APIKeyID:  100,
		Platform:  PlatformAnthropic,
		AccountID: 27,
		ExpiresAt: now.Add(time.Hour),
	})
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-claude-ineligible",
		UserID:    10,
		APIKeyID:  100,
		Platform:  PlatformAnthropic,
		AccountID: 28,
		ExpiresAt: now.Add(time.Hour),
	})

	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		26: {
			ID:       26,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"access_token":    "sk-ant-secret-token-26",
				"refresh_token":   "rt-ant-secret-26",
				"email":           "secret-claude@example.com",
				"organization_id": "org-secret-uuid-26",
			},
		},
		27: {
			ID:       27,
			Platform: PlatformAnthropic,
			Type:     AccountTypeAPIKey,
			Credentials: map[string]any{
				"api_key": "sk-ant-api-secret-27",
			},
		},
		28: {
			ID:       28,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
		},
	}}

	var usageEdgeAccountID, resetEdgeAccountID int64
	usageStub := &stubLeaseStatusUsage{fn: func(ctx context.Context, accountID int64) (*UsageInfo, error) {
		usageEdgeAccountID = EdgeOAuthAccountIDFromContext(ctx)
		return &UsageInfo{
			FiveHour:      &UsageProgress{Utilization: 23.0, ResetsAt: &fiveHReset},
			SevenDay:      &UsageProgress{Utilization: 49.0, ResetsAt: &sevenDReset},
			SevenDayFable: &UsageProgress{Utilization: 12.0, ResetsAt: &fableReset},
		}, nil
	}}
	resetStub := &stubLeaseStatusClaudeResets{fn: func(ctx context.Context, accountID int64) (*ClaudeResetCredits, error) {
		resetEdgeAccountID = EdgeOAuthAccountIDFromContext(ctx)
		if accountID == 28 {
			return &ClaudeResetCredits{Eligible: false}, nil
		}
		return &ClaudeResetCredits{
			Eligible: true,
			Credits: []ClaudeResetCredit{
				{Label: "Weekly reset", ResetsLeft: 1, ExpiresAt: &expLate, Clears: []string{"seven_day"}},
				{Label: "Weekly reset", ResetsLeft: 2, ExpiresAt: &expEarly, Clears: []string{"seven_day_overage_included"}},
				{Label: "Expired card", ResetsLeft: 5, ExpiresAt: &expPast, Clears: []string{"five_hour"}},
			},
		}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, resetStub, nil)
	svc.now = func() time.Time { return now }

	st, err := svc.GetLeaseStatus(context.Background(), 10, 100, "lease-claude-oauth")
	require.NoError(t, err)
	require.Equal(t, int64(26), usageEdgeAccountID)
	require.Equal(t, int64(26), resetEdgeAccountID)
	require.Equal(t, int64(26), st.AccountID)
	require.Equal(t, PlatformAnthropic, st.Platform)
	require.Equal(t, AccountTypeOAuth, st.AccountType)
	require.Equal(t, "", st.AuthMode)
	require.Equal(t, now.Unix(), st.FetchedAt)
	require.Len(t, st.Windows, 3)
	require.Equal(t, 23.0, st.Windows["five_hour"].UsedPercentage)
	require.Equal(t, fiveHReset.Unix(), st.Windows["five_hour"].ResetsAt)
	require.Equal(t, 300, st.Windows["five_hour"].WindowMinutes)
	require.Equal(t, 49.0, st.Windows["seven_day"].UsedPercentage)
	require.Equal(t, sevenDReset.Unix(), st.Windows["seven_day"].ResetsAt)
	require.Equal(t, 10080, st.Windows["seven_day"].WindowMinutes)
	require.Equal(t, 12.0, st.Windows["seven_day_fable"].UsedPercentage)
	require.Equal(t, fableReset.Unix(), st.Windows["seven_day_fable"].ResetsAt)
	require.Equal(t, 10080, st.Windows["seven_day_fable"].WindowMinutes)
	require.NotNil(t, st.Resets)
	require.True(t, st.Resets.Known)
	require.Equal(t, 3, st.Resets.AvailableCount)
	require.Equal(t, "Fable reset", st.Resets.NextTitle)
	require.Equal(t, expEarly.Unix(), st.Resets.NextExpiresAt)

	raw, err := json.Marshal(st)
	require.NoError(t, err)
	rawStr := string(raw)
	require.Contains(t, rawStr, `"auth_mode":""`)
	for _, forbidden := range []string{"sk-ant-secret-token-26", "rt-ant-secret-26", "secret-claude@example.com", "org-secret-uuid-26", "access_token", "refresh_token", "organization_id", "grant_id"} {
		require.NotContains(t, rawStr, forbidden)
	}

	// API key omits windows and resets cleanly without upstream calls.
	apiKeySt, err := svc.GetLeaseStatus(context.Background(), 10, 100, "lease-claude-apikey")
	require.NoError(t, err)
	require.Equal(t, int64(27), apiKeySt.AccountID)
	require.Equal(t, AccountTypeAPIKey, apiKeySt.AccountType)
	require.Nil(t, apiKeySt.Windows)
	require.Nil(t, apiKeySt.Resets)

	// Ineligible OAuth returns known=true, available_count=0.
	ineligSt, err := svc.GetLeaseStatus(context.Background(), 10, 100, "lease-claude-ineligible")
	require.NoError(t, err)
	require.NotNil(t, ineligSt.Resets)
	require.True(t, ineligSt.Resets.Known)
	require.Zero(t, ineligSt.Resets.AvailableCount)
	require.Empty(t, ineligSt.Resets.NextTitle)
	require.Zero(t, ineligSt.Resets.NextExpiresAt)
}

func TestClaudeResetCreditTitleVariants(t *testing.T) {
	require.Equal(t, "Fable reset", claudeResetCreditTitle(&ClaudeResetCredit{Label: "Weekly reset", Clears: []string{"seven_day_overage_included"}}))
	require.Equal(t, "Weekly reset", claudeResetCreditTitle(&ClaudeResetCredit{Label: "Weekly reset", Clears: []string{"seven_day", "seven_day_overage_included"}}))
	require.Equal(t, "Custom bonus", claudeResetCreditTitle(&ClaudeResetCredit{Label: "Custom bonus", Clears: []string{"five_hour"}}))
	require.Equal(t, "Full reset", claudeResetCreditTitle(&ClaudeResetCredit{Clears: []string{"five_hour", "seven_day"}}))
	require.Equal(t, "Weekly reset", claudeResetCreditTitle(&ClaudeResetCredit{Clears: []string{"seven_day"}}))
	require.Equal(t, "Session reset", claudeResetCreditTitle(&ClaudeResetCredit{Clears: []string{"five_hour"}}))
}

func TestBerthLeaseStatusService_OpenAICodexSIWCPATAndShadow(t *testing.T) {
	now := time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC)
	exp1 := now.Add(24 * time.Hour)
	exp2 := now.Add(72 * time.Hour)
	expPast := now.Add(-10 * time.Minute)
	parentID := int64(31)

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	for _, tc := range []struct {
		leaseID   string
		accountID int64
	}{
		{"lease-codex", 31},
		{"lease-spark", 32},
		{"lease-siwc", 33},
		{"lease-pat", 34},
	} {
		insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
			LeaseID:   tc.leaseID,
			UserID:    20,
			APIKeyID:  200,
			Platform:  PlatformOpenAI,
			AccountID: tc.accountID,
			ExpiresAt: now.Add(time.Hour),
		})
	}

	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		31: {
			ID:       31,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"access_token":       "oai-secret-access",
				"chatgpt_account_id": "chatgpt-acct-secret-31",
			},
		},
		32: {
			ID:              32,
			Platform:        PlatformOpenAI,
			Type:            AccountTypeOAuth,
			ParentAccountID: &parentID,
		},
		33: {
			ID:       33,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"auth_mode": OpenAIAuthModeSIWC,
			},
		},
		34: {
			ID:       34,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"auth_mode": OpenAIAuthModePersonalAccessToken,
			},
		},
	}}

	var seenEdgeIDs []int64
	var openAICalls atomic.Int32
	openAIStub := &stubLeaseStatusOpenAIQuota{fn: func(ctx context.Context, accountID int64) (*OpenAIQuotaUsage, error) {
		openAICalls.Add(1)
		seenEdgeIDs = append(seenEdgeIDs, EdgeOAuthAccountIDFromContext(ctx))
		return &OpenAIQuotaUsage{
			UserID:    "user-secret-id",
			AccountID: "chatgpt-acct-secret-31",
			Email:     "secret-codex@example.com",
			RateLimit: &OpenAIRateLimit{
				PrimaryWindow: &OpenAIRateLimitWindow{
					UsedPercent:        35.5,
					LimitWindowSeconds: 5 * 3600,
					ResetAt:            now.Add(2 * time.Hour).Unix(),
				},
				SecondaryWindow: &OpenAIRateLimitWindow{
					UsedPercent:        61.0,
					LimitWindowSeconds: 7 * 24 * 3600,
					ResetAt:            now.Add(96 * time.Hour).Unix(),
				},
			},
			AdditionalRateLimits: []OpenAIAdditionalRateLimit{
				{
					MeteredFeature: "codex_bengalfox",
					RateLimit: &OpenAIRateLimit{
						PrimaryWindow: &OpenAIRateLimitWindow{
							UsedPercent:        14.0,
							LimitWindowSeconds: 5 * 3600,
							ResetAt:            now.Add(4 * time.Hour).Unix(),
						},
					},
				},
			},
			RateLimitResetCredits: &OpenAIRateLimitResetCredits{
				AvailableCount: 3,
				Credits: []OpenAIRateLimitResetCreditDetail{
					{ExpiresAt: expPast.Format(time.RFC3339)},
					{ExpiresAt: exp2.Format(time.RFC3339)},
					{ExpiresAt: exp1.Format(time.RFC3339)},
				},
			},
			FetchedAt: now.Unix(),
		}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, nil, nil, openAIStub)
	svc.now = func() time.Time { return now }

	// Standard Codex OAuth
	codexSt, err := svc.GetLeaseStatus(context.Background(), 20, 200, "lease-codex")
	require.NoError(t, err)
	require.Equal(t, int64(31), codexSt.AccountID)
	require.Equal(t, "", codexSt.AuthMode)
	require.Equal(t, 35.5, codexSt.Windows["five_hour"].UsedPercentage)
	require.Equal(t, 300, codexSt.Windows["five_hour"].WindowMinutes)
	require.Equal(t, 61.0, codexSt.Windows["seven_day"].UsedPercentage)
	require.Equal(t, 10080, codexSt.Windows["seven_day"].WindowMinutes)
	require.NotNil(t, codexSt.Resets)
	require.True(t, codexSt.Resets.Known)
	require.Equal(t, 2, codexSt.Resets.AvailableCount) // 3 minus 1 expired
	require.Equal(t, "Codex reset", codexSt.Resets.NextTitle)
	require.Equal(t, exp1.Unix(), codexSt.Resets.NextExpiresAt)

	raw, err := json.Marshal(codexSt)
	require.NoError(t, err)
	for _, secret := range []string{"oai-secret-access", "chatgpt-acct-secret-31", "secret-codex@example.com", "user-secret-id"} {
		require.NotContains(t, string(raw), secret)
	}

	// Spark shadow uses parent edge account ID and codex_bengalfox window!
	sparkSt, err := svc.GetLeaseStatus(context.Background(), 20, 200, "lease-spark")
	require.NoError(t, err)
	require.Equal(t, int64(32), sparkSt.AccountID)
	require.Equal(t, 14.0, sparkSt.Windows["five_hour"].UsedPercentage)
	require.Equal(t, []int64{31, 31}, seenEdgeIDs)

	// SIWC & PAT make ZERO upstream OpenAI quota calls and return auth_mode with empty windows & nil resets.
	callsBefore := openAICalls.Load()
	siwcSt, err := svc.GetLeaseStatus(context.Background(), 20, 200, "lease-siwc")
	require.NoError(t, err)
	require.Equal(t, OpenAIAuthModeSIWC, siwcSt.AuthMode)
	require.Nil(t, siwcSt.Windows)
	require.Nil(t, siwcSt.Resets)

	patSt, err := svc.GetLeaseStatus(context.Background(), 20, 200, "lease-pat")
	require.NoError(t, err)
	require.Equal(t, OpenAIAuthModePersonalAccessToken, patSt.AuthMode)
	require.Nil(t, patSt.Windows)
	require.Nil(t, patSt.Resets)
	require.Equal(t, callsBefore, openAICalls.Load())
}

func TestBerthLeaseStatusService_AntigravityAndGrok(t *testing.T) {
	now := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	bankedCount := 2
	grokReset := now.Add(48 * time.Hour)
	grok5hReset := now.Add(2 * time.Hour)
	grok30dReset := now.Add(15 * 24 * time.Hour)

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-ag-groups", UserID: 30, APIKeyID: 300, Platform: PlatformAntigravity, AccountID: 41, ExpiresAt: now.Add(time.Hour),
	})
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-ag-fallback", UserID: 30, APIKeyID: 300, Platform: PlatformAntigravity, AccountID: 42, ExpiresAt: now.Add(time.Hour),
	})
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-grok", UserID: 30, APIKeyID: 300, Platform: PlatformGrok, AccountID: 43, ExpiresAt: now.Add(time.Hour),
	})

	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		41: {ID: 41, Platform: PlatformAntigravity, Type: AccountTypeOAuth},
		42: {ID: 42, Platform: PlatformAntigravity, Type: AccountTypeOAuth},
		43: {ID: 43, Platform: PlatformGrok, Type: AccountTypeOAuth},
	}}

	summary := &antigravity.QuotaSummaryResponse{
		Groups: []antigravity.QuotaSummaryGroup{
			{
				DisplayName: "Gemini Models",
				Buckets: []antigravity.QuotaSummaryBucket{
					{BucketID: "gemini-5h", Window: "5h", RemainingFraction: 0.82, ResetTime: "2026-12-22T06:00:00Z"},
					{BucketID: "gemini-weekly", Window: "weekly", RemainingFraction: 0.65, ResetTime: "2026-12-28T00:00:00Z"},
				},
			},
			{
				DisplayName: "3P Models",
				Buckets: []antigravity.QuotaSummaryBucket{
					{BucketID: "3p-5h", Window: "5h", RemainingFraction: 0.90, ResetTime: "2026-12-22T06:00:00Z"},
					{BucketID: "3p-weekly", Window: "weekly", RemainingFraction: 0.71, ResetTime: "2026-12-28T00:00:00Z"},
				},
			},
		},
		BankedResets: &antigravity.BankedResetsInfo{
			TotalRemaining:    &bankedCount,
			SoonestExpireTime: "2026-12-30T00:00:00Z",
		},
	}

	usageStub := &stubLeaseStatusUsage{fn: func(ctx context.Context, accountID int64) (*UsageInfo, error) {
		require.Equal(t, accountID, EdgeOAuthAccountIDFromContext(ctx))
		switch accountID {
		case 41:
			return &UsageInfo{
				AntigravityQuotaGroups:  buildAntigravityQuotaGroups(summary),
				AntigravityBankedResets: summary.BankedResets,
			}, nil
		case 42:
			return &UsageInfo{
				AntigravityQuota: map[string]*AntigravityModelQuota{
					"gemini-2.5-pro":           {Utilization: 40, ResetTime: "2026-12-22T08:00:00Z"},
					"gemini-3-flash":           {Utilization: 20, ResetTime: "2026-12-22T09:00:00Z"},
					"claude-sonnet-4-20250514": {Utilization: 10, ResetTime: "2026-12-22T07:00:00Z"},
					"gpt-oss-120b":             {Utilization: 30, ResetTime: "2026-12-22T06:00:00Z"},
				},
			}, nil
		case 43:
			return &UsageInfo{
				FiveHour:  &UsageProgress{Utilization: 15, ResetsAt: &grok5hReset},
				SevenDay:  &UsageProgress{Utilization: 44, ResetsAt: &grokReset},
				ThirtyDay: &UsageProgress{Utilization: 67.5, ResetsAt: &grok30dReset},
			}, nil
		default:
			return nil, errors.New("unexpected account")
		}
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, nil, nil)
	svc.now = func() time.Time { return now }

	// Antigravity with QuotaGroups + BankedResets
	ag1, err := svc.GetLeaseStatus(context.Background(), 30, 300, "lease-ag-groups")
	require.NoError(t, err)
	require.Len(t, ag1.AntigravityQuota, 4)
	require.InDelta(t, 0.82, ag1.AntigravityQuota["gemini-5h"].RemainingFraction, 1e-6)
	require.Equal(t, "2026-12-22T06:00:00Z", ag1.AntigravityQuota["gemini-5h"].ResetTime)
	require.InDelta(t, 0.65, ag1.AntigravityQuota["gemini-weekly"].RemainingFraction, 1e-6)
	require.InDelta(t, 0.90, ag1.AntigravityQuota["3p-5h"].RemainingFraction, 1e-6)
	require.InDelta(t, 0.71, ag1.AntigravityQuota["3p-weekly"].RemainingFraction, 1e-6)
	require.NotNil(t, ag1.Resets)
	require.True(t, ag1.Resets.Known)
	require.Equal(t, 2, ag1.Resets.AvailableCount)
	expBanked, _ := time.Parse(time.RFC3339, "2026-12-30T00:00:00Z")
	require.Equal(t, expBanked.Unix(), ag1.Resets.NextExpiresAt)

	// Per-model-only AntigravityQuota must NOT fabricate unverified -5h buckets.
	ag2, err := svc.GetLeaseStatus(context.Background(), 30, 300, "lease-ag-fallback")
	require.NoError(t, err)
	require.Nil(t, ag2.AntigravityQuota)
	require.NotNil(t, ag2.Resets)
	require.False(t, ag2.Resets.Known)

	// Grok OAuth (including thirty_day billing window)
	grokSt, err := svc.GetLeaseStatus(context.Background(), 30, 300, "lease-grok")
	require.NoError(t, err)
	require.Len(t, grokSt.Windows, 3)
	require.Equal(t, 15.0, grokSt.Windows["five_hour"].UsedPercentage)
	require.Equal(t, 300, grokSt.Windows["five_hour"].WindowMinutes)
	require.Equal(t, 44.0, grokSt.Windows["seven_day"].UsedPercentage)
	require.Equal(t, grokReset.Unix(), grokSt.Windows["seven_day"].ResetsAt)
	require.Equal(t, 10080, grokSt.Windows["seven_day"].WindowMinutes)
	require.Equal(t, 67.5, grokSt.Windows["thirty_day"].UsedPercentage)
	require.Equal(t, grok30dReset.Unix(), grokSt.Windows["thirty_day"].ResetsAt)
	require.Equal(t, 43200, grokSt.Windows["thirty_day"].WindowMinutes)
	require.NotNil(t, grokSt.Resets)
	require.False(t, grokSt.Resets.Known)
}

func TestBerthLeaseStatusService_AuthzCacheSingleflightAndStaleFallback(t *testing.T) {
	currentTime := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	advance := func(d time.Duration) {
		timeMu.Lock()
		currentTime = currentTime.Add(d)
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-active",
		UserID:    50,
		APIKeyID:  500,
		Platform:  PlatformGrok,
		AccountID: 61,
		ExpiresAt: currentTime.Add(2 * time.Hour),
	})
	revokedAt := currentTime.Add(-time.Minute)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-revoked",
		UserID:    50,
		APIKeyID:  500,
		Platform:  PlatformGrok,
		AccountID: 61,
		ExpiresAt: currentTime.Add(2 * time.Hour),
		RevokedAt: &revokedAt,
	})
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-expired",
		UserID:    50,
		APIKeyID:  500,
		Platform:  PlatformGrok,
		AccountID: 61,
		ExpiresAt: currentTime.Add(-time.Second),
	})

	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		61: {ID: 61, Platform: PlatformGrok, Type: AccountTypeOAuth},
	}}

	var calls atomic.Int32
	var failUpstream atomic.Bool
	gate := make(chan struct{})
	var entered atomic.Int32

	usageStub := &stubLeaseStatusUsage{fn: func(ctx context.Context, accountID int64) (*UsageInfo, error) {
		n := calls.Add(1)
		if n == 1 {
			entered.Add(1)
			<-gate
		}
		if failUpstream.Load() {
			return nil, errors.New("upstream 503 with secret-upstream-body")
		}
		return &UsageInfo{SevenDay: &UsageProgress{Utilization: 55.0}}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, nil, nil)
	svc.now = getNow

	// 1. Concurrent requests coalesce via singleflight into 1 upstream call.
	const workers = 8
	var wg sync.WaitGroup
	results := make([]*LeaseAccountStatus, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[idx], errs[idx] = svc.GetLeaseStatus(context.Background(), 50, 500, "lease-active")
		}()
	}
	require.Eventually(t, func() bool { return entered.Load() == 1 }, time.Second, 5*time.Millisecond)
	close(gate)
	wg.Wait()

	require.Equal(t, int32(1), calls.Load())
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.Equal(t, 55.0, results[i].Windows["seven_day"].UsedPercentage)
	}

	// 2. Authz MUST STILL FAIL even while account 61 is hot in cache!
	_, err := svc.GetLeaseStatus(context.Background(), 50, 500, "lease-missing")
	require.ErrorIs(t, err, ErrEdgeLeaseNotFound)
	_, err = svc.GetLeaseStatus(context.Background(), 99, 500, "lease-active")
	require.ErrorIs(t, err, ErrEdgeLeaseForbidden)
	_, err = svc.GetLeaseStatus(context.Background(), 50, 501, "lease-active")
	require.ErrorIs(t, err, ErrEdgeLeaseForbidden)
	_, err = svc.GetLeaseStatus(context.Background(), 50, 500, "lease-revoked")
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)
	_, err = svc.GetLeaseStatus(context.Background(), 50, 500, "lease-expired")
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)

	// 3. Within 5m positive TTL -> cache hit (no new upstream call).
	advance(4 * time.Minute)
	cached, err := svc.GetLeaseStatus(context.Background(), 50, 500, "lease-active")
	require.NoError(t, err)
	require.Equal(t, 55.0, cached.Windows["seven_day"].UsedPercentage)
	require.Equal(t, int32(1), calls.Load())

	// 4. After 5m TTL expires, SWR returns STALE cached data IMMEDIATELY and triggers ONE
	//    background refresh that records the transient failure with 60s negative TTL backoff.
	advance(2 * time.Minute)
	failUpstream.Store(true)
	staleResp, err := svc.GetLeaseStatus(context.Background(), 50, 500, "lease-active")
	require.NoError(t, err)
	require.Equal(t, 55.0, staleResp.Windows["seven_day"].UsedPercentage)
	require.Eventually(t, func() bool { return calls.Load() == 2 }, time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool {
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[61]
		return e != nil && e.degraded
	}, time.Second, 5*time.Millisecond)

	// Within 60s error backoff -> still served from cache, no upstream retry storm.
	advance(30 * time.Second)
	_, err = svc.GetLeaseStatus(context.Background(), 50, 500, "lease-active")
	require.NoError(t, err)
	require.Equal(t, int32(2), calls.Load())

	// After 60s error backoff -> SWR serves stale immediately while background refresh recovers.
	advance(35 * time.Second)
	failUpstream.Store(false)
	recovered, err := svc.GetLeaseStatus(context.Background(), 50, 500, "lease-active")
	require.NoError(t, err)
	require.Equal(t, 55.0, recovered.Windows["seven_day"].UsedPercentage)
	require.Eventually(t, func() bool { return calls.Load() == 3 }, time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool {
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[61]
		return e != nil && !e.degraded
	}, time.Second, 5*time.Millisecond)
}

func TestBerthLeaseStatusService_ColdCacheErrorAndTimeoutFallback(t *testing.T) {
	now := time.Date(2026, 12, 22, 5, 0, 0, 0, time.UTC)
	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-slow", UserID: 70, APIKeyID: 700, Platform: PlatformAnthropic, AccountID: 71, ExpiresAt: now.Add(time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		71: {ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
	}}
	usageStub := &stubLeaseStatusUsage{fn: func(ctx context.Context, _ int64) (*UsageInfo, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, nil, nil)
	svc.fetchTimeout = 40 * time.Millisecond
	svc.now = func() time.Time { return now }

	start := time.Now()
	st, err := svc.GetLeaseStatus(context.Background(), 70, 700, "lease-slow")
	require.NoError(t, err)
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, int64(71), st.AccountID)
	require.Equal(t, PlatformAnthropic, st.Platform)
	require.Equal(t, AccountTypeOAuth, st.AccountType)
	require.Equal(t, now.Unix(), st.FetchedAt)
	require.Nil(t, st.Windows)
}

func TestBerthLeaseStatusService_PartialFailurePreservesStaleFetchedAt(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	currentTime := t0
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	setNow := func(ts time.Time) {
		timeMu.Lock()
		currentTime = ts
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-claude-partial",
		UserID:    80,
		APIKeyID:  800,
		Platform:  PlatformAnthropic,
		AccountID: 81,
		ExpiresAt: t0.Add(2 * time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		81: {ID: 81, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
	}}

	var failUsage atomic.Bool
	var resetCount atomic.Int32
	resetCount.Store(1)
	exp1 := t0.Add(24 * time.Hour)

	usageStub := &stubLeaseStatusUsage{fn: func(_ context.Context, _ int64) (*UsageInfo, error) {
		if failUsage.Load() {
			return nil, errors.New("claude usage temporarily unavailable")
		}
		return &UsageInfo{
			FiveHour: &UsageProgress{Utilization: 25.0},
			SevenDay: &UsageProgress{Utilization: 40.0},
		}, nil
	}}
	resetStub := &stubLeaseStatusClaudeResets{fn: func(_ context.Context, _ int64) (*ClaudeResetCredits, error) {
		count := int(resetCount.Load())
		clears := []string{"seven_day"}
		if count > 1 {
			clears = []string{"seven_day_overage_included"}
		}
		return &ClaudeResetCredits{
			Eligible: true,
			Credits: []ClaudeResetCredit{
				{Label: "Weekly reset", ResetsLeft: count, ExpiresAt: &exp1, Clears: clears},
			},
		}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, resetStub, nil)
	svc.now = getNow

	// 1. Seed fresh cache at t0.
	st0, err := svc.GetLeaseStatus(context.Background(), 80, 800, "lease-claude-partial")
	require.NoError(t, err)
	require.Equal(t, t0.Unix(), st0.FetchedAt)
	require.Equal(t, 25.0, st0.Windows["five_hour"].UsedPercentage)
	require.NotNil(t, st0.Resets)
	require.True(t, st0.Resets.Known)
	require.Equal(t, 1, st0.Resets.AvailableCount)
	require.Equal(t, "Weekly reset", st0.Resets.NextTitle)

	// 2. After positive TTL expires, SWR returns stale immediately while background refresh runs
	//    with usage.GetUsage failing and claudeResets.Query succeeding. Once background refresh
	//    completes, the merged cached response keeps stale FetchedAt (t0, NOT t1) while carrying fresh Resets.
	t1 := t0.Add(6 * time.Minute)
	setNow(t1)
	failUsage.Store(true)
	resetCount.Store(2)

	_, err = svc.GetLeaseStatus(context.Background(), 80, 800, "lease-claude-partial")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[81]
		return e != nil && e.degraded && e.status != nil && e.status.Resets != nil && e.status.Resets.AvailableCount == 2
	}, time.Second, 5*time.Millisecond)

	st1, err := svc.GetLeaseStatus(context.Background(), 80, 800, "lease-claude-partial")
	require.NoError(t, err)
	require.Equal(t, t0.Unix(), st1.FetchedAt)
	require.NotEqual(t, t1.Unix(), st1.FetchedAt)
	require.Len(t, st1.Windows, 2)
	require.Equal(t, 25.0, st1.Windows["five_hour"].UsedPercentage)
	require.Equal(t, 40.0, st1.Windows["seven_day"].UsedPercentage)
	require.NotNil(t, st1.Resets)
	require.True(t, st1.Resets.Known)
	require.Equal(t, 2, st1.Resets.AvailableCount)
	require.Equal(t, "Fable reset", st1.Resets.NextTitle)

	// 3. Direct mergeWithStaleStatus check for AntigravityQuota inheritance vs fresh-quota inheritance.
	agStale := &LeaseAccountStatus{
		AccountID:   82,
		Platform:    PlatformAntigravity,
		AccountType: AccountTypeOAuth,
		FetchedAt:   t0.Unix(),
		AntigravityQuota: map[string]*LeaseStatusAntigravityBucket{
			"gemini-5h": {RemainingFraction: 0.75, ResetTime: "2026-12-22T10:00:00Z"},
		},
	}
	agFreshPartial := &LeaseAccountStatus{
		AccountID:   82,
		Platform:    PlatformAntigravity,
		AccountType: AccountTypeOAuth,
		FetchedAt:   t1.Unix(),
		Resets:      &LeaseStatusResets{Known: true, AvailableCount: 1},
	}
	agMerged := mergeWithStaleStatus(agFreshPartial, agStale)
	require.Equal(t, t0.Unix(), agMerged.FetchedAt)
	require.InDelta(t, 0.75, agMerged.AntigravityQuota["gemini-5h"].RemainingFraction, 1e-6)
	require.True(t, agMerged.Resets.Known)
	require.Equal(t, 1, agMerged.Resets.AvailableCount)

	// When fresh windows are present and only resets are inherited, fresh FetchedAt is kept.
	freshWinMerged := mergeWithStaleStatus(&LeaseAccountStatus{
		AccountID:   81,
		Platform:    PlatformAnthropic,
		AccountType: AccountTypeOAuth,
		FetchedAt:   t1.Unix(),
		Windows:     map[string]*LeaseStatusWindow{"five_hour": {UsedPercentage: 50.0, WindowMinutes: 300}},
		Resets:      &LeaseStatusResets{Known: false},
	}, st0)
	require.Equal(t, t1.Unix(), freshWinMerged.FetchedAt)
	require.Equal(t, 50.0, freshWinMerged.Windows["five_hour"].UsedPercentage)
	require.True(t, freshWinMerged.Resets.Known)
	require.Equal(t, 1, freshWinMerged.Resets.AvailableCount)
}

func TestBerthLeaseStatusService_MaxStaleAgeCutoff(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 7, 0, 0, 0, time.UTC)
	currentTime := t0
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	setNow := func(ts time.Time) {
		timeMu.Lock()
		currentTime = ts
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-stale-cutoff",
		UserID:    85,
		APIKeyID:  850,
		Platform:  PlatformGrok,
		AccountID: 86,
		ExpiresAt: t0.Add(3 * time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		86: {ID: 86, Platform: PlatformGrok, Type: AccountTypeOAuth},
	}}

	var failUsage atomic.Bool
	usageStub := &stubLeaseStatusUsage{fn: func(_ context.Context, _ int64) (*UsageInfo, error) {
		if failUsage.Load() {
			return nil, errors.New("upstream outage")
		}
		return &UsageInfo{
			SevenDay: &UsageProgress{Utilization: 33.0},
		}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, nil, nil)
	svc.now = getNow
	require.Equal(t, 30*time.Minute, svc.maxStaleAge)

	// 1. Seed fresh snapshot at t0.
	st0, err := svc.GetLeaseStatus(context.Background(), 85, 850, "lease-stale-cutoff")
	require.NoError(t, err)
	require.Equal(t, t0.Unix(), st0.FetchedAt)
	require.Equal(t, 33.0, st0.Windows["seven_day"].UsedPercentage)

	// 2. Outage at t0+20m (within 30m maxStaleAge): stale snapshot is reused with original FetchedAt.
	failUsage.Store(true)
	setNow(t0.Add(20 * time.Minute))
	stWithin, err := svc.GetLeaseStatus(context.Background(), 85, 850, "lease-stale-cutoff")
	require.NoError(t, err)
	require.Equal(t, t0.Unix(), stWithin.FetchedAt)
	require.Equal(t, 33.0, stWithin.Windows["seven_day"].UsedPercentage)

	// 3. Still failing at t0+30m (exact boundary, after 60s negative TTL): still within <= maxStaleAge.
	setNow(t0.Add(30 * time.Minute))
	stEdge, err := svc.GetLeaseStatus(context.Background(), 85, 850, "lease-stale-cutoff")
	require.NoError(t, err)
	require.Equal(t, t0.Unix(), stEdge.FetchedAt)
	require.Equal(t, 33.0, stEdge.Windows["seven_day"].UsedPercentage)

	// 4. Outage persists past maxStaleAge (t0+31m01s, after 60s negative TTL):
	//    stale windows must NOT be recycled anymore.
	tExpired := t0.Add(31*time.Minute + time.Second)
	setNow(tExpired)
	stExpired, err := svc.GetLeaseStatus(context.Background(), 85, 850, "lease-stale-cutoff")
	require.NoError(t, err)
	require.Nil(t, stExpired.Windows)
	require.Equal(t, tExpired.Unix(), stExpired.FetchedAt)
}

func TestBerthLeaseStatusService_ResetExpiryCapsPositiveTTL(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	currentTime := t0
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	setNow := func(ts time.Time) {
		timeMu.Lock()
		currentTime = ts
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID:   "lease-reset-ttl",
		UserID:    90,
		APIKeyID:  900,
		Platform:  PlatformAnthropic,
		AccountID: 91,
		ExpiresAt: t0.Add(2 * time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		91: {ID: 91, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
	}}

	var creditExp atomic.Int64
	creditExp.Store(t0.Add(90 * time.Second).Unix())
	var fetchCalls atomic.Int32

	usageStub := &stubLeaseStatusUsage{fn: func(_ context.Context, _ int64) (*UsageInfo, error) {
		fetchCalls.Add(1)
		return &UsageInfo{FiveHour: &UsageProgress{Utilization: 10.0}}, nil
	}}
	resetStub := &stubLeaseStatusClaudeResets{fn: func(_ context.Context, _ int64) (*ClaudeResetCredits, error) {
		exp := time.Unix(creditExp.Load(), 0).UTC()
		return &ClaudeResetCredits{
			Eligible: true,
			Credits: []ClaudeResetCredit{
				{Label: "Session reset", ResetsLeft: 1, ExpiresAt: &exp, Clears: []string{"five_hour"}},
			},
		}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, resetStub, nil)
	svc.now = getNow

	// 1. Reset card expires in 90s (< 5m positiveTTL): cache expiry capped at t0+90s.
	st, err := svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(1), fetchCalls.Load())
	require.Equal(t, 1, st.Resets.AvailableCount)
	require.Equal(t, t0.Add(90*time.Second).Unix(), st.Resets.NextExpiresAt)

	// Still cached at t0+89s.
	setNow(t0.Add(89 * time.Second))
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(1), fetchCalls.Load())

	// Right at expiry (t0+90s): cache expires, SWR returns immediately WITHOUT stale expired reset count
	// while triggering a background fresh fetch; deleted account also evicts cache cleanly.
	setNow(t0.Add(90 * time.Second))
	stAtBoundary, err := svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.False(t, stAtBoundary.Resets.Known, "expired reset credit must not be reported as available on SWR")
	require.Zero(t, stAtBoundary.Resets.AvailableCount)
	require.Eventually(t, func() bool {
		if fetchCalls.Load() != 2 {
			return false
		}
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[91]
		return e != nil && e.status != nil && e.status.Resets != nil && e.status.Resets.AvailableCount == 0
	}, time.Second, 5*time.Millisecond)
	stAfterExp, err := svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(2), fetchCalls.Load())
	require.True(t, stAfterExp.Resets.Known)
	require.Zero(t, stAfterExp.Resets.AvailableCount)

	// 2. Reset card expiring in 2s (< 5s floor): cache expiry floored at now+5s to avoid tight loops.
	tFloorStart := t0.Add(10 * time.Minute)
	setNow(tFloorStart)
	creditExp.Store(tFloorStart.Add(2 * time.Second).Unix())
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		if fetchCalls.Load() != 3 {
			return false
		}
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[91]
		return e != nil && e.status != nil && e.status.Resets != nil && e.status.Resets.AvailableCount == 1
	}, time.Second, 5*time.Millisecond)
	stFloor, err := svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(3), fetchCalls.Load())
	require.Equal(t, 1, stFloor.Resets.AvailableCount)

	// At +4s (after the 2s expiry, before 5s floor): still served from cache.
	setNow(tFloorStart.Add(4 * time.Second))
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(3), fetchCalls.Load())

	// At +5s (floor reached): triggers background fresh fetch.
	setNow(tFloorStart.Add(5 * time.Second))
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		if fetchCalls.Load() != 4 {
			return false
		}
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[91]
		return e != nil && e.status != nil && e.status.Resets != nil && e.status.Resets.AvailableCount == 0
	}, time.Second, 5*time.Millisecond)
	stAfterFloor, err := svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(4), fetchCalls.Load())
	require.Zero(t, stAfterFloor.Resets.AvailableCount)

	// 3. Reset card expiring beyond positiveTTL (10m) keeps full 5m TTL.
	tLongStart := tFloorStart.Add(10 * time.Minute)
	setNow(tLongStart)
	creditExp.Store(tLongStart.Add(10 * time.Minute).Unix())
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		if fetchCalls.Load() != 5 {
			return false
		}
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[91]
		return e != nil && e.status != nil && e.status.FetchedAt == tLongStart.Unix()
	}, time.Second, 5*time.Millisecond)

	setNow(tLongStart.Add(4*time.Minute + 59*time.Second))
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Equal(t, int32(5), fetchCalls.Load())

	setNow(tLongStart.Add(5 * time.Minute))
	_, err = svc.GetLeaseStatus(context.Background(), 90, 900, "lease-reset-ttl")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return fetchCalls.Load() == 6 }, time.Second, 5*time.Millisecond)
}

func TestBerthLeaseStatusService_InstantSWRCoalescesDuringSlowUpstreamAndPrunesCache(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	currentTime := t0
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	setNow := func(ts time.Time) {
		timeMu.Lock()
		currentTime = ts
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-swr-1", UserID: 95, APIKeyID: 950, Platform: PlatformAnthropic, AccountID: 96, ExpiresAt: t0.Add(3 * time.Hour),
	})
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-swr-2", UserID: 95, APIKeyID: 950, Platform: PlatformAnthropic, AccountID: 97, ExpiresAt: t0.Add(3 * time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		96: {ID: 96, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
		97: {ID: 97, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
	}}

	var calls atomic.Int32
	blockRefresh := make(chan struct{})
	var closeOnce sync.Once
	releaseRefresh := func() { closeOnce.Do(func() { close(blockRefresh) }) }
	t.Cleanup(releaseRefresh)
	refreshStarted := make(chan struct{}, 1)
	var blocking atomic.Bool

	usageStub := &stubLeaseStatusUsage{fn: func(_ context.Context, accountID int64) (*UsageInfo, error) {
		calls.Add(1)
		if blocking.Load() && accountID == 96 {
			select {
			case refreshStarted <- struct{}{}:
			default:
			}
			<-blockRefresh
			return &UsageInfo{FiveHour: &UsageProgress{Utilization: 88.0}}, nil
		}
		return &UsageInfo{FiveHour: &UsageProgress{Utilization: 12.0}}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, nil, nil)
	svc.now = getNow
	svc.pruneInterval = time.Minute

	// 1. Seed initial cache for accounts 96 and 97.
	st0, err := svc.GetLeaseStatus(context.Background(), 95, 950, "lease-swr-1")
	require.NoError(t, err)
	require.Equal(t, 12.0, st0.Windows["five_hour"].UsedPercentage)
	_, err = svc.GetLeaseStatus(context.Background(), 95, 950, "lease-swr-2")
	require.NoError(t, err)
	require.Equal(t, int32(2), calls.Load())

	// 2. Expire positive TTL (still within 30m maxStaleAge) while upstream hangs on blockRefresh.
	//    16 concurrent callers MUST all return immediately with stale data (while blockRefresh is
	//    STILL blocked!) and trigger EXACTLY ONE coalesced background refresh!
	setNow(t0.Add(6 * time.Minute))
	blocking.Store(true)
	type swrRes struct {
		pct float64
		err error
	}
	resCh := make(chan swrRes, 16)
	for i := 0; i < 16; i++ {
		go func() {
			st, gErr := svc.GetLeaseStatus(context.Background(), 95, 950, "lease-swr-1")
			if gErr != nil {
				resCh <- swrRes{err: gErr}
				return
			}
			resCh <- swrRes{pct: st.Windows["five_hour"].UsedPercentage}
		}()
	}
	for i := 0; i < 16; i++ {
		select {
		case r := <-resCh:
			require.NoError(t, r.err)
			require.Equal(t, 12.0, r.pct)
		case <-time.After(2 * time.Second):
			releaseRefresh()
			t.Fatal("SWR caller blocked on slow background refresh")
		}
	}
	select {
	case <-refreshStarted:
	case <-time.After(time.Second):
		releaseRefresh()
		t.Fatal("expected background refresh to start")
	}
	releaseRefresh()
	require.Eventually(t, func() bool {
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[96]
		return e != nil && e.status != nil && e.status.Windows["five_hour"].UsedPercentage == 88.0
	}, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(3), calls.Load(), "16 concurrent SWR hits must coalesce into exactly 1 background refresh")

	// 2b. Degraded cache TTL MUST be capped at FetchedAt + maxStaleAge (never extending past 30m).
	degradedExp := svc.degradedCacheExpiresAt(st0, t0.Add(29*time.Minute+59*time.Second))
	require.True(
		t,
		degradedExp.Equal(t0.Add(svc.maxStaleAge)),
		"expected degraded cache expiry capped at %v, got %v",
		t0.Add(svc.maxStaleAge),
		degradedExp,
	)

	// 3. P2-08: Advancing past maxStaleAge prunes expired account 97 from cache on next write.
	setNow(t0.Add(45 * time.Minute))
	blocking.Store(false)
	_, err = svc.GetLeaseStatus(context.Background(), 95, 950, "lease-swr-1")
	require.NoError(t, err)
	svc.cacheMu.RLock()
	_, kept97 := svc.cache[97]
	svc.cacheMu.RUnlock()
	require.False(t, kept97, "expired entry past maxStaleAge must be pruned from status cache")
}

func TestBerthLeaseStatusService_DeletedAccountEvictsStaleCacheOnSWRRefresh(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	currentTime := t0
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	setNow := func(ts time.Time) {
		timeMu.Lock()
		currentTime = ts
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-swr-deleted", UserID: 98, APIKeyID: 980, Platform: PlatformAnthropic, AccountID: 98, ExpiresAt: t0.Add(2 * time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		98: {ID: 98, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
	}}
	usageStub := &stubLeaseStatusUsage{fn: func(_ context.Context, _ int64) (*UsageInfo, error) {
		return &UsageInfo{FiveHour: &UsageProgress{Utilization: 25.0}}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, nil, nil)
	svc.now = getNow

	st, err := svc.GetLeaseStatus(context.Background(), 98, 980, "lease-swr-deleted")
	require.NoError(t, err)
	require.Equal(t, 25.0, st.Windows["five_hour"].UsedPercentage)

	// Delete the account, advance past positiveTTL (still inside maxStaleAge), and trigger SWR.
	accounts.mu.Lock()
	delete(accounts.accounts, 98)
	accounts.mu.Unlock()
	setNow(t0.Add(6 * time.Minute))

	_, err = svc.GetLeaseStatus(context.Background(), 98, 980, "lease-swr-deleted")
	require.NoError(t, err)

	// Background refresh observing ErrAccountNotFound must evict the stale entry cleanly.
	require.Eventually(t, func() bool {
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		_, exists := svc.cache[98]
		return !exists
	}, time.Second, 5*time.Millisecond)

	_, err = svc.GetLeaseStatus(context.Background(), 98, 980, "lease-swr-deleted")
	require.ErrorIs(t, err, ErrAccountNotFound)
}

func TestBerthLeaseStatusService_FailedRefreshNeverRestoresExpiredResetCredit(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	currentTime := t0
	var timeMu sync.RWMutex
	getNow := func() time.Time {
		timeMu.RLock()
		defer timeMu.RUnlock()
		return currentTime
	}
	setNow := func(ts time.Time) {
		timeMu.Lock()
		currentTime = ts
		timeMu.Unlock()
	}

	leaseSvc, leaseStore := newTestLeaseServiceForStatus(t)
	insertActiveLease(t, leaseStore, WorkSessionLeaseRecord{
		LeaseID: "lease-exp-degraded", UserID: 99, APIKeyID: 990, Platform: PlatformAnthropic, AccountID: 99, ExpiresAt: t0.Add(2 * time.Hour),
	})
	accounts := &stubLeaseStatusAccounts{accounts: map[int64]*Account{
		99: {ID: 99, Platform: PlatformAnthropic, Type: AccountTypeOAuth},
	}}
	var failUpstream atomic.Bool
	expAt := t0.Add(90 * time.Second)
	usageStub := &stubLeaseStatusUsage{fn: func(_ context.Context, _ int64) (*UsageInfo, error) {
		if failUpstream.Load() {
			return nil, errors.New("upstream down")
		}
		return &UsageInfo{FiveHour: &UsageProgress{Utilization: 18.0}}, nil
	}}
	resetStub := &stubLeaseStatusClaudeResets{fn: func(_ context.Context, _ int64) (*ClaudeResetCredits, error) {
		if failUpstream.Load() {
			return nil, errors.New("upstream down")
		}
		return &ClaudeResetCredits{
			Eligible: true,
			Credits: []ClaudeResetCredit{
				{Label: "Session reset", ResetsLeft: 1, ExpiresAt: &expAt, Clears: []string{"five_hour"}},
			},
		}, nil
	}}

	svc := newBerthLeaseStatusServiceWithProviders(leaseSvc, accounts, usageStub, resetStub, nil)
	svc.now = getNow

	st0, err := svc.GetLeaseStatus(context.Background(), 99, 990, "lease-exp-degraded")
	require.NoError(t, err)
	require.Equal(t, 1, st0.Resets.AvailableCount)

	// Advance past credit expiry while upstream is down: SWR triggers failing background refresh
	// which re-caches degraded stale entry with negative TTL.
	failUpstream.Store(true)
	setNow(t0.Add(91 * time.Second))
	stSWR, err := svc.GetLeaseStatus(context.Background(), 99, 990, "lease-exp-degraded")
	require.NoError(t, err)
	require.False(t, stSWR.Resets.Known)
	require.Zero(t, stSWR.Resets.AvailableCount)

	require.Eventually(t, func() bool {
		svc.cacheMu.RLock()
		defer svc.cacheMu.RUnlock()
		e := svc.cache[99]
		return e != nil && e.degraded
	}, time.Second, 5*time.Millisecond)

	// Subsequent fresh-cache hit during negative TTL MUST STILL suppress the expired reset credit!
	stDegradedHit, err := svc.GetLeaseStatus(context.Background(), 99, 990, "lease-exp-degraded")
	require.NoError(t, err)
	require.False(t, stDegradedHit.Resets.Known, "expired reset credit must never reappear on degraded cache hit")
	require.Zero(t, stDegradedHit.Resets.AvailableCount)
}
