//go:build unit

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func berthPolicyRequest(handler gin.HandlerFunc, role, body string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(gin.CustomRecovery(func(c *gin.Context, _ any) { c.AbortWithStatus(500) }))
	router.POST("/", func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 77})
		c.Set(string(middleware.ContextKeyUserRole), role)
		handler(c)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	return rec
}

func TestBerthOAuthRejectsForeignProxyBeforeUpstream(t *testing.T) {
	o := &OpenAIOAuthHandler{}
	g := &GrokOAuthHandler{}
	a := &AntigravityOAuthHandler{}
	gem := &GeminiOAuthHandler{}
	claude := &OAuthHandler{}
	cases := map[string]gin.HandlerFunc{
		"openai auth": o.GenerateAuthURL, "openai exchange": o.ExchangeCode,
		"openai refresh": o.RefreshToken, "openai create": o.CreateAccountFromOAuth,
		"openai pat": o.CreateAccountFromCodexPAT,
		"grok auth":  g.GenerateAuthURL, "grok exchange": g.ExchangeCode,
		"grok refresh": g.RefreshToken, "grok create": g.CreateAccountFromOAuth,
		"grok sso":         g.CreateAccountsFromSSO,
		"antigravity auth": a.GenerateAuthURL, "antigravity exchange": a.ExchangeCode,
		"antigravity refresh": a.RefreshToken,
		"gemini auth":         gem.GenerateAuthURL, "gemini exchange": gem.ExchangeCode,
		"grok validate sso": g.ValidateSSOToken, "grok password": g.AuthorizePassword,
		"claude auth": claude.GenerateAuthURL, "claude setup": claude.GenerateSetupTokenURL,
		"claude exchange": claude.ExchangeCode, "claude setup exchange": claude.ExchangeSetupTokenCode,
		"claude cookie": claude.CookieAuth, "claude setup cookie": claude.SetupTokenCookieAuth,
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			rec := berthPolicyRequest(handler, service.RoleUser, `{"proxy_id":88,"session_id":"s","state":"s","code":"c","refresh_token":"r","access_token":"at-test","sso_token":"s"}`)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		})
	}
}

type berthPolicyProxyRepo struct{ service.ProxyRepository }

func (berthPolicyProxyRepo) GetByID(_ context.Context, id int64) (*service.Proxy, error) {
	return &service.Proxy{ID: id, Protocol: "http", Host: "127.0.0.1", Port: 8080}, nil
}

type berthPolicyOpenAIClient struct{ service.OpenAIOAuthClient }

type berthPolicyShadowService struct {
	service.AdminService
	opts service.ShadowOptions
}

func (s *berthPolicyShadowService) CreateShadow(_ context.Context, _ int64, opts service.ShadowOptions) (*service.Account, error) {
	s.opts = opts
	return &service.Account{ID: 43, Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth}, nil
}

func TestBerthShadowHandlerRestrictsPoolOptions(t *testing.T) {
	for _, role := range []string{service.RoleUser, service.RoleAdmin} {
		t.Run(role, func(t *testing.T) {
			db, mock, err := sqlmock.New()
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			svc := &berthPolicyShadowService{}
			h := &OpenAIOAuthHandler{adminService: svc, stewards: service.NewStewardStore(db)}
			if role == service.RoleUser {
				mock.ExpectQuery("SELECT 1 FROM account_stewards").WithArgs(int64(42), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
			}
			mock.ExpectExec("INSERT INTO account_stewards").WithArgs(int64(43), int64(77)).WillReturnResult(sqlmock.NewResult(0, 1))
			rec := berthPolicyRequest(func(c *gin.Context) {
				c.Params = gin.Params{{Key: "id", Value: "42"}}
				h.CreateShadow(c)
			}, role, `{"priority":999,"group_ids":[91]}`)
			require.Equal(t, 200, rec.Code, rec.Body.String())
			if role == service.RoleUser {
				require.Zero(t, svc.opts.Priority)
				require.Empty(t, svc.opts.GroupIDs)
				require.True(t, svc.opts.SkipDefaultGroupBind)
			} else {
				require.Equal(t, 999, svc.opts.Priority)
				require.Equal(t, []int64{91}, svc.opts.GroupIDs)
				require.False(t, svc.opts.SkipDefaultGroupBind)
			}
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

func (berthPolicyOpenAIClient) ExchangeCode(context.Context, string, string, string, string, string) (*openai.TokenResponse, error) {
	return &openai.TokenResponse{AccessToken: "new-access", RefreshToken: "new-refresh", ExpiresIn: 3600}, nil
}

func TestBerthOAuthCreationPoolPolicy(t *testing.T) {
	for _, role := range []string{service.RoleUser, service.RoleAdmin} {
		for _, flow := range []string{"openai", "grok", "sso"} {
			t.Run(role+"/"+flow, func(t *testing.T) {
				svc := newCodexImportMemoryAdminService(nil)
				db, mock, err := sqlmock.New()
				require.NoError(t, err)
				t.Cleanup(func() { db.Close() })
				store := service.NewStewardStore(db)
				mock.ExpectQuery("SELECT EXISTS").WithArgs(int64(88)).WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
				if role == service.RoleUser {
					mock.ExpectQuery("SELECT 1 FROM proxy_stewards").WithArgs(int64(88), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
				}
				mock.ExpectExec("INSERT INTO account_stewards").WithArgs(int64(100), int64(77)).WillReturnResult(sqlmock.NewResult(0, 1))
				body := map[string]any{"name": "owned", "proxy_id": 88, "priority": 999, "group_ids": []int64{91}, "rate_multiplier": 4, "sso_token": "s", "code": "c"}
				var handler gin.HandlerFunc
				if flow == "openai" {
					oauth := service.NewOpenAIOAuthService(berthPolicyProxyRepo{}, berthPolicyOpenAIClient{})
					t.Cleanup(oauth.Stop)
					auth, err := oauth.GenerateAuthURL(context.Background(), nil, "", service.PlatformOpenAI)
					require.NoError(t, err)
					u, err := url.Parse(auth.AuthURL)
					require.NoError(t, err)
					body["session_id"] = auth.SessionID
					body["state"] = u.Query().Get("state")
					handler = (&OpenAIOAuthHandler{openaiOAuthService: oauth, adminService: svc, stewards: store}).CreateAccountFromOAuth
				} else {
					oauth := service.NewGrokOAuthService(berthPolicyProxyRepo{}, grokImportOAuthClientStub{})
					t.Cleanup(oauth.Stop)
					h := &GrokOAuthHandler{grokOAuthService: oauth, adminService: svc, stewards: store}
					handler = h.CreateAccountsFromSSO
					if flow == "grok" {
						auth, err := oauth.GenerateAuthURL(context.Background(), nil, "")
						require.NoError(t, err)
						body["session_id"] = auth.SessionID
						body["state"] = auth.State
						handler = h.CreateAccountFromOAuth
					}
				}
				rec := berthPolicyRequest(handler, role, stringMustJSON(t, body))
				require.Equal(t, 200, rec.Code, rec.Body.String())
				require.Len(t, svc.createdAccounts, 1)
				input := svc.createdAccounts[0]
				require.Equal(t, int64(88), *input.ProxyID)
				if role == service.RoleUser {
					require.Zero(t, input.Priority)
					require.Empty(t, input.GroupIDs)
					require.Nil(t, input.RateMultiplier)
					require.True(t, input.SkipDefaultGroupBind)
				} else {
					require.Equal(t, 999, input.Priority)
					require.Equal(t, []int64{91}, input.GroupIDs)
					require.False(t, input.SkipDefaultGroupBind)
				}
				require.NoError(t, mock.ExpectationsWereMet())
			})
		}
	}
}

func TestBerthCodexImportOwnedIdentityPreservesAdminFields(t *testing.T) {
	previous := service.DefaultIdempotencyCoordinator()
	service.SetDefaultIdempotencyCoordinator(nil)
	t.Cleanup(func() { service.SetDefaultIdempotencyCoordinator(previous) })
	svc := newCodexImportMemoryAdminService([]service.Account{{ID: 42, Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "owned", "chatgpt_user_id": "identity", "refresh_token": "old"}}})
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	h := &AccountHandler{adminService: svc, stewards: service.NewStewardStore(db)}
	mock.ExpectQuery("SELECT EXISTS").WithArgs(int64(88)).WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
	mock.ExpectQuery("SELECT 1 FROM proxy_stewards").WithArgs(int64(88), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectQuery("SELECT account_id FROM account_stewards").WithArgs(int64(77)).WillReturnRows(sqlmock.NewRows([]string{"account_id"}).AddRow(int64(42)))
	mock.ExpectQuery("SELECT 1 FROM account_stewards").WithArgs(int64(42), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	body := map[string]any{"contents": []string{stringMustJSON(t, buildCodexRefreshImportValue(t, "owned", "identity", "new"))}, "proxy_id": 88, "priority": 999, "rate_multiplier": 4, "group_ids": []int64{91}}
	rec := berthPolicyRequest(h.ImportCodexSession, service.RoleUser, stringMustJSON(t, body))
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Len(t, svc.updatedAccounts, 1)
	require.Empty(t, svc.createdAccounts)
	input := svc.updatedAccounts[0].input
	require.Equal(t, "new", input.Credentials["refresh_token"])
	require.Nil(t, input.Priority)
	require.Nil(t, input.RateMultiplier)
	require.Nil(t, input.GroupIDs)
	require.Equal(t, int64(88), *input.ProxyID)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthCodexImportCannotOverwriteForeignIdentity(t *testing.T) {
	previous := service.DefaultIdempotencyCoordinator()
	service.SetDefaultIdempotencyCoordinator(nil)
	t.Cleanup(func() { service.SetDefaultIdempotencyCoordinator(previous) })
	svc := newCodexImportMemoryAdminService([]service.Account{{ID: 42, Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth, Credentials: map[string]any{"chatgpt_account_id": "shared", "chatgpt_user_id": "identity", "refresh_token": "foreign-secret"}}})

	// Fail closed when stewards is nil
	hNil := &AccountHandler{adminService: svc}
	bodyNoProxy, err := json.Marshal(map[string]any{"contents": []string{stringMustJSON(t, buildCodexRefreshImportValue(t, "shared", "identity", "replacement"))}, "priority": 999, "group_ids": []int64{91}, "rate_multiplier": 4})
	require.NoError(t, err)
	recNil := berthPolicyRequest(hNil.ImportCodexSession, service.RoleUser, string(bodyNoProxy))
	require.Equal(t, http.StatusForbidden, recNil.Code, recNil.Body.String())

	// With StewardStore + owned verified proxy, foreign identity is invisible and cannot be overwritten;
	// a new owned account is created with admin-only fields stripped.
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	h := &AccountHandler{adminService: svc, stewards: service.NewStewardStore(db)}
	mock.ExpectQuery("SELECT EXISTS").WithArgs(int64(88)).WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
	mock.ExpectQuery("SELECT 1 FROM proxy_stewards").WithArgs(int64(88), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectQuery("SELECT account_id FROM account_stewards").WithArgs(int64(77)).WillReturnRows(sqlmock.NewRows([]string{"account_id"}))
	mock.ExpectExec("INSERT INTO account_stewards").WithArgs(int64(100), int64(77)).WillReturnResult(sqlmock.NewResult(0, 1))
	body, err := json.Marshal(map[string]any{"contents": []string{stringMustJSON(t, buildCodexRefreshImportValue(t, "shared", "identity", "replacement"))}, "proxy_id": 88, "priority": 999, "group_ids": []int64{91}, "rate_multiplier": 4})
	require.NoError(t, err)
	rec := berthPolicyRequest(h.ImportCodexSession, service.RoleUser, string(body))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Empty(t, svc.updatedAccounts)
	require.Equal(t, "foreign-secret", svc.accounts[0].Credentials["refresh_token"])
	require.Len(t, svc.createdAccounts, 1)
	require.Zero(t, svc.createdAccounts[0].Priority)
	require.Empty(t, svc.createdAccounts[0].GroupIDs)
	require.Nil(t, svc.createdAccounts[0].RateMultiplier)
	require.NoError(t, mock.ExpectationsWereMet())
}

func stringMustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func TestBerthDuplicateClaimsBeforeIdempotentReplay(t *testing.T) {
	proxyID := int64(88)
	svc := &duplicateAccountAdminServiceStub{account: &service.Account{ID: 43, Name: "copy", Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth, ProxyID: &proxyID}}
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	h := &AccountHandler{adminService: svc, stewards: service.NewStewardStore(db)}
	previous := service.DefaultIdempotencyCoordinator()
	service.SetDefaultIdempotencyCoordinator(service.NewIdempotencyCoordinator(newMemoryIdempotencyRepoStub(), service.DefaultIdempotencyConfig()))
	t.Cleanup(func() { service.SetDefaultIdempotencyCoordinator(previous) })
	// First call: allowAccount -> GetAccount -> HasVerifiedProxyExit -> CanUseProxy -> ClaimAccount
	mock.ExpectQuery("SELECT 1 FROM account_stewards").WithArgs(int64(42), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectQuery("SELECT EXISTS").WithArgs(int64(88)).WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
	mock.ExpectQuery("SELECT 1 FROM proxy_stewards").WithArgs(int64(88), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectExec("INSERT INTO account_stewards").WithArgs(int64(43), int64(77)).WillReturnResult(sqlmock.NewResult(0, 1))
	// Replay call: allowAccount -> GetAccount -> HasVerifiedProxyExit -> CanUseProxy -> idempotent replay (no second ClaimAccount)
	mock.ExpectQuery("SELECT 1 FROM account_stewards").WithArgs(int64(42), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	mock.ExpectQuery("SELECT EXISTS").WithArgs(int64(88)).WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
	mock.ExpectQuery("SELECT 1 FROM proxy_stewards").WithArgs(int64(88), int64(77)).WillReturnRows(sqlmock.NewRows([]string{"one"}).AddRow(1))
	call := func() *httptest.ResponseRecorder {
		return berthPolicyRequest(func(c *gin.Context) {
			c.Params = gin.Params{{Key: "id", Value: "42"}}
			c.Request.Header.Set("Idempotency-Key", "berth-duplicate")
			h.Duplicate(c)
		}, service.RoleUser, `{}`)
	}
	require.Equal(t, 200, call().Code)
	second := call()
	require.Equal(t, 200, second.Code)
	require.Equal(t, "true", second.Header().Get("X-Idempotency-Replayed"))
	require.Equal(t, 1, svc.calls)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthGrokReconcileRequiresAdmin(t *testing.T) {
	for _, body := range []string{`{}`, `{"apply":true,"dry_run":false}`} {
		reconciler := &grokOAuthReconcilerStub{result: &service.GrokOAuthReconcileResult{}}
		h := &GrokOAuthHandler{reconciler: reconciler}
		require.Equal(t, http.StatusForbidden, berthPolicyRequest(h.ReconcileOAuthAccounts, service.RoleUser, body).Code)
		require.Zero(t, reconciler.calls)
		require.Equal(t, http.StatusOK, berthPolicyRequest(h.ReconcileOAuthAccounts, service.RoleAdmin, body).Code)
		require.Equal(t, 1, reconciler.calls)
	}
}

func TestBerthPreviewUpstreamGroupRejectsForeignAccountAndProxy(t *testing.T) {
	probeSvc := service.NewUpstreamBillingProbeService(nil, nil, nil)

	t.Run("foreign saved account rejected before lookup", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		h := &AccountHandler{
			stewards:             service.NewStewardStore(db),
			upstreamBillingProbe: probeSvc,
		}
		mock.ExpectQuery("SELECT 1 FROM account_stewards").
			WithArgs(int64(42), int64(77)).
			WillReturnRows(sqlmock.NewRows([]string{"one"}))

		rec := berthPolicyRequest(h.PreviewUpstreamGroup, service.RoleUser, `{"account_id":42}`)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("foreign proxy rejected before lookup", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		h := &AccountHandler{
			stewards:             service.NewStewardStore(db),
			upstreamBillingProbe: probeSvc,
		}
		mock.ExpectQuery("SELECT EXISTS").
			WithArgs(int64(88)).
			WillReturnRows(sqlmock.NewRows([]string{"verified"}).AddRow(true))
		mock.ExpectQuery("SELECT 1 FROM proxy_stewards").
			WithArgs(int64(88), int64(77)).
			WillReturnRows(sqlmock.NewRows([]string{"one"}))

		rec := berthPolicyRequest(h.PreviewUpstreamGroup, service.RoleUser, `{"platform":"openai","base_url":"https://upstream.example","api_key":"sk-test","proxy_id":88}`)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestT46_OwnerFilterParity_VirtualStatuses_Privacy_Group_And_Sorts(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(30 * time.Minute)
	past := now.Add(-30 * time.Minute)
	t1 := now.Add(-2 * time.Hour)
	t2 := now.Add(-1 * time.Hour)
	exp1 := now.Add(24 * time.Hour)
	exp2 := now.Add(48 * time.Hour)
	r1 := 0.5
	r2 := 2.0

	accounts := []*service.Account{
		{
			ID: 1, Name: "alpha-active", Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth,
			Status: service.StatusActive, Schedulable: true, Priority: 5, RateMultiplier: &r2,
			GroupIDs: []int64{10}, LastUsedAt: &t1, ExpiresAt: &exp2, CreatedAt: now.Add(-3 * time.Hour),
			Extra: map[string]any{
				"privacy_mode": "training_off",
				service.UpstreamBillingProbeExtraKey: map[string]any{
					"status": "ok",
					"data": map[string]any{
						"billing_scope":            "token",
						"resolved_rate_multiplier": 3.0,
						"peak_rate_enabled":        false,
					},
				},
			},
		},
		{
			ID: 2, Name: "beta-ratelimited", Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth,
			Status: service.StatusActive, Schedulable: true, Priority: 1, RateMultiplier: &r1,
			RateLimitResetAt: &future, LastUsedAt: &t2, ExpiresAt: &exp1, CreatedAt: now.Add(-2 * time.Hour),
			Extra: map[string]any{
				"privacy_mode": "training_set_failed",
				service.UpstreamBillingProbeExtraKey: map[string]any{
					"status": "ok",
					"data": map[string]any{
						"billing_scope":            "token",
						"resolved_rate_multiplier": 1.2,
						"peak_rate_enabled":        false,
					},
				},
			},
		},
		{
			ID: 3, Name: "gamma-tempunsched", Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth,
			Status: service.StatusActive, Schedulable: true, Priority: 3,
			RateLimitResetAt: &future, TempUnschedulableUntil: &future, CreatedAt: now.Add(-1 * time.Hour),
			Extra: map[string]any{},
		},
		{
			ID: 4, Name: "delta-unschedulable", Platform: service.PlatformOpenAI, Type: service.AccountTypeAPIKey,
			Status: service.StatusActive, Schedulable: false, Priority: 2,
			RateLimitResetAt: &past, CreatedAt: now,
			GroupIDs: []int64{20},
		},
	}

	// Virtual statuses & active exclusion
	activeOnly := filterAndSortOwnedAccounts(accounts, "", "", service.StatusActive, "", 0, "", "id", "asc", now)
	require.Len(t, activeOnly, 1)
	require.Equal(t, int64(1), activeOnly[0].ID)

	rateLimitedOnly := filterAndSortOwnedAccounts(accounts, "", "", "rate_limited", "", 0, "", "id", "asc", now)
	require.Len(t, rateLimitedOnly, 1)
	require.Equal(t, int64(2), rateLimitedOnly[0].ID)

	tempUnschedOnly := filterAndSortOwnedAccounts(accounts, "", "", "temp_unschedulable", "", 0, "", "id", "asc", now)
	require.Len(t, tempUnschedOnly, 1)
	require.Equal(t, int64(3), tempUnschedOnly[0].ID)

	unschedOnly := filterAndSortOwnedAccounts(accounts, "", "", "unschedulable", "", 0, "", "id", "asc", now)
	require.Len(t, unschedOnly, 1)
	require.Equal(t, int64(4), unschedOnly[0].ID)

	// Privacy mode filter (exact and __unset__)
	privOff := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "training_off", "id", "asc", now)
	require.Len(t, privOff, 1)
	require.Equal(t, int64(1), privOff[0].ID)

	privUnset := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, service.AccountPrivacyModeUnsetFilter, "id", "asc", now)
	require.Len(t, privUnset, 2)
	require.Equal(t, []int64{3, 4}, []int64{privUnset[0].ID, privUnset[1].ID})

	// Group filter (specific ID and ungrouped)
	inGroup10 := filterAndSortOwnedAccounts(accounts, "", "", "", "", 10, "", "id", "asc", now)
	require.Len(t, inGroup10, 1)
	require.Equal(t, int64(1), inGroup10[0].ID)

	ungrouped := filterAndSortOwnedAccounts(accounts, "", "", "", "", service.AccountListGroupUngrouped, "", "id", "asc", now)
	require.Len(t, ungrouped, 2)
	require.Equal(t, []int64{2, 3}, []int64{ungrouped[0].ID, ungrouped[1].ID})

	// Sorts: schedulable, rate_multiplier, last_used_at, expires_at, upstream_billing_rate (NULLS LAST)
	bySchedAsc := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "", "schedulable", "asc", now)
	require.Equal(t, int64(4), bySchedAsc[0].ID)

	byRateDesc := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "", "rate_multiplier", "desc", now)
	require.Equal(t, int64(1), byRateDesc[0].ID)

	byLastUsedDesc := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "", "last_used_at", "desc", now)
	require.Equal(t, []int64{2, 1}, []int64{byLastUsedDesc[0].ID, byLastUsedDesc[1].ID})

	byExpiresAsc := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "", "expires_at", "asc", now)
	require.Equal(t, []int64{2, 1}, []int64{byExpiresAsc[0].ID, byExpiresAsc[1].ID})

	byBillingAsc := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "", "upstream_billing_rate", "asc", now)
	require.Equal(t, []int64{2, 1, 3, 4}, []int64{byBillingAsc[0].ID, byBillingAsc[1].ID, byBillingAsc[2].ID, byBillingAsc[3].ID})
	byBillingDesc := filterAndSortOwnedAccounts(accounts, "", "", "", "", 0, "", "upstream_billing_rate", "desc", now)
	require.Equal(t, []int64{1, 2, 4, 3}, []int64{byBillingDesc[0].ID, byBillingDesc[1].ID, byBillingDesc[2].ID, byBillingDesc[3].ID})

	// End-to-end HTTP check on AccountHandler.GetUpstreamBillingRates with owner_user_id + virtual status + privacy_mode + sort
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	svc := &ownedAccountsLookupStub{
		AdminService: newStubAdminService(),
		accounts:     accounts,
	}
	h := &AccountHandler{adminService: svc, stewards: service.NewStewardStore(db)}
	mock.ExpectQuery("SELECT account_id FROM account_stewards").
		WithArgs(int64(77)).
		WillReturnRows(sqlmock.NewRows([]string{"account_id"}).AddRow(int64(1)).AddRow(int64(2)).AddRow(int64(3)).AddRow(int64(4)))

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/api/v1/admin/accounts/upstream-billing-rates", func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 77})
		c.Set(string(middleware.ContextKeyUserRole), service.RoleAdmin)
		h.GetUpstreamBillingRates(c)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/accounts/upstream-billing-rates?owner_user_id=77&status=rate_limited&privacy_mode=training_set_failed&sort_by=upstream_billing_rate&sort_order=asc", nil)
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var ratesResp struct {
		Data struct {
			Total int64 `json:"total"`
			Items []struct {
				AccountID int64 `json:"account_id"`
			} `json:"items"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ratesResp))
	require.Equal(t, int64(1), ratesResp.Data.Total)
	require.Len(t, ratesResp.Data.Items, 1)
	require.Equal(t, int64(2), ratesResp.Data.Items[0].AccountID)
	require.NoError(t, mock.ExpectationsWereMet())
}

type ownedAccountsLookupStub struct {
	service.AdminService
	accounts []*service.Account
}

func (s *ownedAccountsLookupStub) GetAccountsByIDs(_ context.Context, ids []int64) ([]*service.Account, error) {
	wanted := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		wanted[id] = struct{}{}
	}
	out := make([]*service.Account, 0, len(ids))
	for _, a := range s.accounts {
		if _, ok := wanted[a.ID]; ok {
			cp := *a
			out = append(out, &cp)
		}
	}
	return out, nil
}

type accountCreateRollbackStub struct {
	service.AdminService
	createdInput *service.CreateAccountInput
	deletedIDs   []int64
}

func (s *accountCreateRollbackStub) CreateAccount(_ context.Context, input *service.CreateAccountInput) (*service.Account, error) {
	cp := *input
	s.createdInput = &cp
	return &service.Account{
		ID:       901,
		Name:     input.Name,
		Platform: input.Platform,
		Type:     input.Type,
		Status:   service.StatusActive,
	}, nil
}

func (s *accountCreateRollbackStub) DeleteAccount(_ context.Context, id int64) error {
	s.deletedIDs = append(s.deletedIDs, id)
	return nil
}

func (s *accountCreateRollbackStub) ForceAntigravityPrivacy(context.Context, *service.Account) string {
	return ""
}
func (s *accountCreateRollbackStub) ForceOpenAIPrivacy(context.Context, *service.Account) string {
	return ""
}

func TestT46_AdminPersonalScopeSkipDefaultGroupBindAndClaimRollback(t *testing.T) {
	previous := service.DefaultIdempotencyCoordinator()
	service.SetDefaultIdempotencyCoordinator(nil)
	t.Cleanup(func() { service.SetDefaultIdempotencyCoordinator(previous) })

	t.Run("admin creating account from personal scope (?scope=personal) enforces SkipDefaultGroupBind=true", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })

		svc := &accountCreateRollbackStub{}
		h := &AccountHandler{adminService: svc, stewards: service.NewStewardStore(db)}
		mock.ExpectExec("INSERT INTO account_stewards").WithArgs(int64(901), int64(77)).WillReturnResult(sqlmock.NewResult(0, 1))

		gin.SetMode(gin.TestMode)
		router := gin.New()
		router.POST("/api/v1/admin/accounts", func(c *gin.Context) {
			c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 77})
			c.Set(string(middleware.ContextKeyUserRole), service.RoleAdmin)
			h.Create(c)
		})
		rec := httptest.NewRecorder()
		body := `{"name":"my-personal-key","platform":"openai","type":"apikey","credentials":{"api_key":"sk-1"},"priority":9,"group_ids":[11],"rate_multiplier":2.5}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/accounts?scope=personal", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotNil(t, svc.createdInput)
		require.True(t, svc.createdInput.SkipDefaultGroupBind)
		require.Empty(t, svc.createdInput.GroupIDs)
		require.Zero(t, svc.createdInput.Priority)
		require.Nil(t, svc.createdInput.RateMultiplier)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("B-9 admin Create rolls back partially-initialized account when ClaimAccount fails", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })

		svc := &accountCreateRollbackStub{}
		h := &AccountHandler{adminService: svc, stewards: service.NewStewardStore(db)}
		mock.ExpectExec("INSERT INTO account_stewards").WithArgs(int64(901), int64(77)).WillReturnError(errors.New("private group init failed"))

		rec := berthPolicyRequest(h.Create, service.RoleAdmin, `{"name":"broken-init","platform":"openai","type":"apikey","credentials":{"api_key":"sk-1"}}`)
		require.NotEqual(t, http.StatusOK, rec.Code)
		require.Equal(t, []int64{901}, svc.deletedIDs, "partially initialized account must be rolled back on ClaimAccount failure")
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestT47_BuildAccountResponseWithRuntimePopulatesLatestFingerprint(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	now := time.Now().UTC()
	fpRepo := service.NewBerthFingerprintRepository(db)
	fpSvc := service.NewBerthFingerprintService(fpRepo, nil, nil, nil)
	h := &AccountHandler{fingerprintService: fpSvc}

	cols := []string{
		"id", "account_id", "status", "requested_model", "upstream_model",
		"expected_identity", "predicted_model", "predicted_display_name", "predicted_family",
		"verdict", "verdict_reason", "confidence", "model_in_bank",
		"used_outputs", "total_outputs", "duration_ms", "created_at", "updated_at", "finished_at",
	}
	mock.ExpectQuery(`FROM berth_fingerprint_tests`).
		WithArgs(sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			int64(801), int64(42), "completed", "claude-opus-4-6", "claude-opus-4-6",
			"claude-opus-4.6", "claude-opus-4.6", "claude-opus-4.6", "claude",
			service.FingerprintVerdictMatched, "calibrated_top1_match", 0.97, true,
			3, 3, int64(3200), now, now, now,
		))

	resp := h.buildAccountResponseWithRuntime(context.Background(), &service.Account{
		ID: 42, Name: "claude-main", Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth, Status: service.StatusActive,
	})
	require.NotNil(t, resp.Account)
	require.NotNil(t, resp.LatestFingerprint)
	require.Equal(t, int64(801), resp.LatestFingerprint.ID)
	require.Equal(t, service.FingerprintVerdictMatched, resp.LatestFingerprint.Verdict)
	require.NoError(t, mock.ExpectationsWereMet())
}
