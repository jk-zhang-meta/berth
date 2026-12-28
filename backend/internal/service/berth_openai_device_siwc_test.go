package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/imroc/req/v3"
	"github.com/jk-zhang-meta/berth/internal/config"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/pkg/tlsfingerprint"
	"github.com/jk-zhang-meta/berth/internal/pkg/xai"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type stubOpenAIDeviceSIWCClient struct {
	mu                     sync.Mutex
	lastAccountIDInContext int64
	exchangeRedirectURI    string
	exchangeVerifier       string
	exchangeCode           string
	exchangeClientID       string
	exchangeCalls          int
	pollCalls              int
	siwcExchangeCalls      int
	siwcRefreshCalls       int
	siwcRefreshClientID    string
	pollPendingCount       int
}

func (s *stubOpenAIDeviceSIWCClient) ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI, proxyURL, clientID string) (*openai.TokenResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exchangeCalls++
	s.exchangeCode = code
	s.exchangeVerifier = codeVerifier
	s.exchangeRedirectURI = redirectURI
	s.exchangeClientID = clientID
	s.lastAccountIDInContext = EdgeOAuthAccountIDFromContext(ctx)
	return &openai.TokenResponse{
		AccessToken:  "codex-at",
		RefreshToken: "codex-rt",
		IDToken:      makeTestOpenAIJWT(tEmailPayload("device@example.com", "acct-dev-1")),
		ExpiresIn:    3600,
	}, nil
}

func (s *stubOpenAIDeviceSIWCClient) RefreshToken(ctx context.Context, refreshToken, proxyURL string) (*openai.TokenResponse, error) {
	return s.RefreshTokenWithClientID(ctx, refreshToken, proxyURL, openai.ClientID)
}

func (s *stubOpenAIDeviceSIWCClient) RefreshTokenWithClientID(ctx context.Context, refreshToken, proxyURL, clientID string) (*openai.TokenResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAccountIDInContext = EdgeOAuthAccountIDFromContext(ctx)
	return &openai.TokenResponse{
		AccessToken:  "refreshed-codex-at",
		RefreshToken: "refreshed-codex-rt",
		ExpiresIn:    3600,
	}, nil
}

func (s *stubOpenAIDeviceSIWCClient) StartDeviceAuth(ctx context.Context, proxyURL, clientID string) (*openai.DeviceUserCodeResponse, error) {
	return &openai.DeviceUserCodeResponse{
		DeviceAuthID: "dev-auth-100",
		UserCode:     "WXYZ-1234",
		Interval:     5,
	}, nil
}

func (s *stubOpenAIDeviceSIWCClient) PollDeviceAuth(ctx context.Context, deviceAuthID, userCode, proxyURL string) (*openai.DeviceCodeTokenPollResponse, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pollCalls++
	if s.pollCalls <= s.pollPendingCount {
		return nil, true, nil
	}
	return &openai.DeviceCodeTokenPollResponse{
		AuthorizationCode: "device-auth-code",
		CodeChallenge:     "challenge",
		CodeVerifier:      "server-code-verifier",
	}, false, nil
}

func (s *stubOpenAIDeviceSIWCClient) ExchangeSIWCCode(ctx context.Context, code, codeVerifier, redirectURI, issuedClientID, proxyURL string) (*openai.SIWCTokenResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.siwcExchangeCalls++
	s.exchangeCode = code
	s.exchangeVerifier = codeVerifier
	s.exchangeRedirectURI = redirectURI
	s.exchangeClientID = issuedClientID
	return &openai.SIWCTokenResponse{
		AccessToken:       "siwc-at-1",
		RefreshToken:      "siwc-rt-1",
		IDToken:           makeTestOpenAIJWT(tEmailPayload("siwc@example.com", "acct-siwc-1")),
		ExpiresIn:         3600,
		Scope:             openai.SIWCScope,
		EarliestRefreshAt: "2026-12-21T05:00:00Z",
	}, nil
}

func (s *stubOpenAIDeviceSIWCClient) RefreshSIWCToken(ctx context.Context, refreshToken, clientID, proxyURL string) (*openai.SIWCTokenResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.siwcRefreshCalls++
	s.siwcRefreshClientID = clientID
	s.lastAccountIDInContext = EdgeOAuthAccountIDFromContext(ctx)
	return &openai.SIWCTokenResponse{
		AccessToken:       "siwc-at-2",
		RefreshToken:      "siwc-rt-2",
		ExpiresIn:         7200,
		EarliestRefreshAt: "2026-12-21T07:00:00Z",
	}, nil
}

func tEmailPayload(email, acctID string) map[string]any {
	return map[string]any{
		"email": email,
		"exp":   time.Now().Add(time.Hour).Unix(),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": acctID,
			"chatgpt_plan_type":  "plus",
		},
	}
}

func makeTestOpenAIJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	b, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(b)
	return hdr + "." + payload + ".sig"
}

func TestOpenAIOAuthService_ExchangeCode_StrictRedirectURIAndAtomicConsume(t *testing.T) {
	stub := &stubOpenAIDeviceSIWCClient{}
	svc := NewOpenAIOAuthService(nil, stub)
	defer svc.Stop()

	res, err := svc.GenerateAuthURL(context.Background(), nil, openai.DefaultRedirectURI, PlatformOpenAI)
	require.NoError(t, err)
	parsed, err := url.Parse(res.AuthURL)
	require.NoError(t, err)
	state := parsed.Query().Get("state")

	// Mismatched redirect_uri MUST be rejected with invalid_redirect_uri and NOT consume session.
	_, err = svc.ExchangeCode(context.Background(), &OpenAIExchangeCodeInput{
		SessionID:   res.SessionID,
		Code:        "code-1",
		State:       state,
		RedirectURI: "https://evil.example/cb",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid_redirect_uri")
	require.Equal(t, 0, stub.exchangeCalls)

	// Valid concurrent exchanges: exactly ONE succeeds (atomic consume).
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, exErr := svc.ExchangeCode(context.Background(), &OpenAIExchangeCodeInput{
				SessionID:   res.SessionID,
				Code:        "code-1",
				State:       state,
				RedirectURI: openai.DefaultRedirectURI,
			})
			if exErr == nil && tok != nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), wins.Load())
	require.Equal(t, 1, stub.exchangeCalls)
	require.Equal(t, openai.DefaultRedirectURI, stub.exchangeRedirectURI)
}

func TestOpenAIOAuthService_RefreshAccountToken_PropagatesEdgeOAuthAccountID(t *testing.T) {
	stub := &stubOpenAIDeviceSIWCClient{}
	svc := NewOpenAIOAuthService(nil, stub)
	defer svc.Stop()

	acc := &Account{
		ID:       4242,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"refresh_token": "rt-codex",
			"client_id":     openai.ClientID,
		},
	}
	tok, err := svc.RefreshAccountToken(context.Background(), acc)
	require.NoError(t, err)
	require.Equal(t, "refreshed-codex-at", tok.AccessToken)
	require.Equal(t, int64(4242), stub.lastAccountIDInContext)
}

func TestOpenAIOAuthService_DeviceAuth_StartPollCompleteAndOneTimeConsume(t *testing.T) {
	stub := &stubOpenAIDeviceSIWCClient{pollPendingCount: 1}
	svc := NewOpenAIOAuthService(nil, stub)
	defer svc.Stop()

	var privacyCalls atomic.Int32
	svc.SetPrivacyClientFactory(func(proxyURL string) (*req.Client, error) {
		privacyCalls.Add(1)
		return nil, http.ErrHandlerTimeout
	})

	startRes, err := svc.StartDeviceAuth(context.Background(), &OpenAIDeviceAuthStartInput{})
	require.NoError(t, err)
	require.Equal(t, openai.DeviceAuthVerificationURL, startRes.VerificationURL)
	require.Equal(t, "WXYZ-1234", startRes.UserCode)
	require.Equal(t, 5, startRes.Interval)
	require.Equal(t, int(openai.DeviceAuthSessionTTL.Seconds()), startRes.ExpiresIn)

	// Poll 1 -> pending
	p1, err := svc.PollDeviceAuth(context.Background(), &OpenAIDeviceAuthPollInput{SessionID: startRes.SessionID})
	require.NoError(t, err)
	require.Equal(t, "pending", p1.Status)
	require.Nil(t, p1.TokenInfo)

	// Poll 2 -> complete + immediate exchange using deviceauth/callback + server code_verifier + enrich
	p2, err := svc.PollDeviceAuth(context.Background(), &OpenAIDeviceAuthPollInput{SessionID: startRes.SessionID})
	require.NoError(t, err)
	require.Equal(t, "complete", p2.Status)
	require.NotNil(t, p2.TokenInfo)
	require.Equal(t, "codex-at", p2.TokenInfo.AccessToken)
	require.Equal(t, "device@example.com", p2.TokenInfo.Email)
	require.Equal(t, openai.DeviceAuthCallbackRedirectURI, stub.exchangeRedirectURI)
	require.Equal(t, "server-code-verifier", stub.exchangeVerifier)
	require.Positive(t, privacyCalls.Load(), "device auth completion must run enrichTokenInfo")

	// Poll 3 -> session already consumed
	_, err = svc.PollDeviceAuth(context.Background(), &OpenAIDeviceAuthPollInput{SessionID: startRes.SessionID})
	require.Error(t, err)
	require.Equal(t, "OPENAI_DEVICE_AUTH_SESSION_NOT_FOUND", infraerrors.Reason(err))
}

func TestOpenAIOAuthService_SIWC_InitialReauthExchangeRefreshAndSkipsEnrich(t *testing.T) {
	stub := &stubOpenAIDeviceSIWCClient{}
	svc := NewOpenAIOAuthService(nil, stub)
	defer svc.Stop()

	var privacyCalls atomic.Int32
	svc.SetPrivacyClientFactory(func(proxyURL string) (*req.Client, error) {
		privacyCalls.Add(1)
		return nil, http.ErrHandlerTimeout
	})

	// 1. Initial SIWC URL generation
	gen, err := svc.GenerateSIWCAuthURL(context.Background(), &OpenAISIWCGenerateAuthURLInput{})
	require.NoError(t, err)
	require.False(t, gen.IsReauth)
	require.True(t, openai.IsValidUUID(gen.DeviceID))
	parsed, err := url.Parse(gen.AuthURL)
	require.NoError(t, err)
	require.Equal(t, openai.SIWCDynamicClientID, parsed.Query().Get("client_id"))
	require.Equal(t, "Berth", parsed.Query().Get("agent_name_hint"))

	// Exchange rejects missing issued client_id on initial flow
	_, err = svc.ExchangeSIWCCode(context.Background(), &OpenAISIWCExchangeCodeInput{
		SessionID: gen.SessionID,
		Code:      "siwc-code",
		State:     gen.State,
	})
	require.Error(t, err)
	require.Equal(t, "OPENAI_SIWC_CLIENT_ID_REQUIRED", infraerrors.Reason(err))

	// Valid exchange with issued client_id
	tok, err := svc.ExchangeSIWCCode(context.Background(), &OpenAISIWCExchangeCodeInput{
		SessionID: gen.SessionID,
		Code:      "siwc-code",
		State:     gen.State,
		ClientID:  "app_issued_001",
	})
	require.NoError(t, err)
	require.Equal(t, OpenAIAuthModeSIWC, tok.AuthMode)
	require.Equal(t, "app_issued_001", tok.ClientID)
	require.Equal(t, gen.DeviceID, tok.DeviceID)
	require.Equal(t, "2026-12-21T05:00:00Z", tok.EarliestRefreshAt)
	require.Zero(t, privacyCalls.Load(), "SIWC exchange MUST skip enrichTokenInfo")

	creds := svc.BuildAccountCredentials(tok)
	require.Equal(t, OpenAIAuthModeSIWC, creds["auth_mode"])
	require.Equal(t, "app_issued_001", creds["client_id"])
	require.Equal(t, gen.DeviceID, creds["device_id"])
	require.Equal(t, openai.SIWCScope, creds["scope"])
	require.Equal(t, "2026-12-21T05:00:00Z", creds["earliest_refresh_at"])

	// 2. Reauth SIWC URL reuses saved client_id & device_id and omits agent_name_hint
	reauth, err := svc.GenerateSIWCAuthURL(context.Background(), &OpenAISIWCGenerateAuthURLInput{
		AccountID:     88,
		SavedClientID: "app_issued_001",
		SavedDeviceID: gen.DeviceID,
	})
	require.NoError(t, err)
	require.True(t, reauth.IsReauth)
	require.Equal(t, gen.DeviceID, reauth.DeviceID)
	parsedReauth, err := url.Parse(reauth.AuthURL)
	require.NoError(t, err)
	require.Equal(t, "app_issued_001", parsedReauth.Query().Get("client_id"))
	require.False(t, parsedReauth.Query().Has("agent_name_hint"))

	// 3. RefreshAccountToken on SIWC account skips enrichTokenInfo and propagates EdgeOAuthAccountID
	siwcAcc := &Account{
		ID:          88,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: creds,
	}
	require.True(t, siwcAcc.IsOpenAISIWC())
	require.False(t, siwcAcc.UsesOpenAICodexProtocol())
	require.Empty(t, siwcAcc.GetOpenAIDeviceID())
	require.Equal(t, gen.DeviceID, siwcAcc.GetOpenAISIWCDeviceID())
	require.False(t, siwcAcc.SupportsOpenAIEndpointCapability(OpenAIEndpointCapabilityLive))

	refTok, err := svc.RefreshAccountToken(context.Background(), siwcAcc)
	require.NoError(t, err)
	require.Equal(t, OpenAIAuthModeSIWC, refTok.AuthMode)
	require.Equal(t, "siwc-at-2", refTok.AccessToken)
	require.Equal(t, int64(88), stub.lastAccountIDInContext)
	require.Equal(t, "app_issued_001", stub.siwcRefreshClientID)
	require.Zero(t, privacyCalls.Load(), "SIWC refresh MUST skip enrichTokenInfo")
}

func TestOpenAITokenRefresher_SIWC_RespectsEarliestRefreshAt(t *testing.T) {
	refresher := NewOpenAITokenRefresher(nil, nil)
	now := time.Now()

	// Unexpired access token + earliest_refresh_at in future -> defer refresh even inside refreshWindow
	deferredAcc := &Account{
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"auth_mode":           OpenAIAuthModeSIWC,
			"access_token":        "siwc-at",
			"refresh_token":       "siwc-rt",
			"expires_at":          now.Add(2 * time.Minute).UTC().Format(time.RFC3339),
			"earliest_refresh_at": now.Add(1 * time.Minute).UTC().Format(time.RFC3339),
		},
	}
	require.False(t, refresher.NeedsRefresh(deferredAcc, 5*time.Minute))

	// Unexpired access token + earliest_refresh_at in past -> refresh inside refreshWindow
	readyAcc := &Account{
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"auth_mode":           OpenAIAuthModeSIWC,
			"access_token":        "siwc-at",
			"refresh_token":       "siwc-rt",
			"expires_at":          now.Add(2 * time.Minute).UTC().Format(time.RFC3339),
			"earliest_refresh_at": now.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
		},
	}
	require.True(t, refresher.NeedsRefresh(readyAcc, 5*time.Minute))

	// Already expired access token -> MUST refresh even if earliest_refresh_at is in the future
	expiredAcc := &Account{
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"auth_mode":           OpenAIAuthModeSIWC,
			"access_token":        "siwc-at",
			"refresh_token":       "siwc-rt",
			"expires_at":          now.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
			"earliest_refresh_at": now.Add(5 * time.Minute).UTC().Format(time.RFC3339),
		},
	}
	require.True(t, refresher.NeedsRefresh(expiredAcc, 5*time.Minute))
}

func TestEdgeCredentials_SIWCAndGrokOAuthIdentity(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	zoneStore := NewMemoryZoneStore(true)
	zones := NewBerthZoneServiceWithStore(zoneStore)
	zList, err := zones.ListZones(ctx)
	require.NoError(t, err)
	hb := time.Now()
	landing, err := zones.CreateNode(ctx, EdgeNode{
		Name:            "edge-us",
		ZoneID:          zList[2].ID,
		Roles:           []string{EdgeRoleLanding},
		PublicAddr:      "http://1.2.3.4:19443",
		ExitCountryCode: "US",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)

	var revSeq int64 = 1
	grants := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	grant, err := grants.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID:         landing.ID,
		GranteeUserID:  7,
		MaxBytes:       1 << 30,
		MaxAccounts:    10,
		MaxRPM:         60,
		MaxConcurrency: 10,
	})
	require.NoError(t, err)

	leases := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zones, grants, pub, priv, "k-siwc")
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	lookup := &fakeEdgeAccountLookup{
		accounts: map[int64]*Account{
			501: {
				ID:       501,
				Platform: PlatformOpenAI,
				Type:     AccountTypeOAuth,
				Status:   StatusActive,
				Credentials: map[string]any{
					"auth_mode":                  OpenAIAuthModeSIWC,
					"access_token":               "siwc-edge-tok",
					"chatgpt_account_id":         "should-not-leak",
					"chatgpt_account_is_fedramp": true,
					"expires_at":                 future,
				},
			},
			502: {
				ID:       502,
				Platform: PlatformGrok,
				Type:     AccountTypeOAuth,
				Status:   StatusActive,
				Credentials: map[string]any{
					"access_token": "grok-oauth-tok",
					"expires_at":   future,
				},
			},
		},
	}

	// 1. Legacy Edge node lacking `siwc_auth_mode: true` MUST be rejected fail-closed for SIWC,
	// while still allowed for non-SIWC (Grok OAuth) accounts.
	lSIWC, err := leases.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: PlatformOpenAI, AccountID: 501, GrantID: grant.ID, LandingNodeID: landing.ID,
	})
	require.NoError(t, err)
	_, err = ResolveUpstreamCredentialForLease(ctx, leases, lookup, landing.ID, lSIWC.LeaseID, 501, time.Now())
	require.ErrorIs(t, err, ErrEdgeCredentialForbidden, "legacy Edge node without siwc_auth_mode must be rejected for SIWC")

	// Explicit siwc_auth_mode=false MUST also be rejected fail-closed.
	_, err = zones.RecordHeartbeat(ctx, landing.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusActive,
		Meta:   json.RawMessage(`{"siwc_auth_mode":false}`),
	}, time.Now())
	require.NoError(t, err)
	_, err = ResolveUpstreamCredentialForLease(ctx, leases, lookup, landing.ID, lSIWC.LeaseID, 501, time.Now())
	require.ErrorIs(t, err, ErrEdgeCredentialForbidden, "Edge node with siwc_auth_mode=false must be rejected for SIWC")

	lGrok, err := leases.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: PlatformGrok, AccountID: 502, GrantID: grant.ID, LandingNodeID: landing.ID,
	})
	require.NoError(t, err)
	credGrok, err := ResolveUpstreamCredentialForLease(ctx, leases, lookup, landing.ID, lGrok.LeaseID, 502, time.Now())
	require.NoError(t, err)
	require.Equal(t, "https://cli-chat-proxy.grok.com/v1", credGrok.BaseURL)
	require.Equal(t, xai.CLITokenAuth, credGrok.Headers["X-XAI-Token-Auth"])
	require.NotContains(t, credGrok.Headers, xai.CLIClientVersionHeader, "Central must not overwrite Landing's Cage-converged Grok client version")
	require.Equal(t, xai.CLIClientIdentifier, credGrok.Headers["x-grok-client-identifier"])
	require.Equal(t, xai.CLIClientMode, credGrok.Headers["x-grok-client-mode"])
	require.Equal(t, "authenticate-response", credGrok.Headers["x-authenticateresponse"])
	require.NotContains(t, credGrok.Headers, "User-Agent", "Central must not stamp its host GOOS/GOARCH User-Agent over Landing's Cage identity")

	// 2. Upgraded Edge node advertising `siwc_auth_mode: true` receives SIWC credential cleanly.
	_, err = zones.RecordHeartbeat(ctx, landing.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusActive,
		Meta:   json.RawMessage(`{"oauth_h1_isolated":true,"siwc_auth_mode":true}`),
	}, time.Now())
	require.NoError(t, err)
	credSIWC, err := ResolveUpstreamCredentialForLease(ctx, leases, lookup, landing.ID, lSIWC.LeaseID, 501, time.Now())
	require.NoError(t, err)
	require.Equal(t, OpenAIAuthModeSIWC, credSIWC.AuthMode)
	require.Equal(t, "https://api.openai.com/v1", credSIWC.BaseURL)
	require.Equal(t, map[string]string{"Authorization": "Bearer siwc-edge-tok"}, credSIWC.Headers)
	require.NotNil(t, credSIWC.CageIdentity)
	require.Equal(t, "openai_siwc", credSIWC.CageIdentity.TLSProfile)
	require.Empty(t, credSIWC.CageIdentity.Originator)
	require.Contains(t, credSIWC.EnvelopeCacheKey(), "|siwc|")
}

func TestOpenAISIWC_DownstreamRoutingAndExclusions(t *testing.T) {
	gin.SetMode(gin.TestMode)

	siwcAcc := &Account{
		ID:       901,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"auth_mode":          OpenAIAuthModeSIWC,
			"access_token":       "siwc-at-live",
			"chatgpt_account_id": "acct-ignored",
			"device_id":          "11111111-2222-4333-8444-555555555555",
		},
	}

	gw := &OpenAIGatewayService{}

	// 1. WS URL routes SIWC to wss://api.openai.com/v1/responses and enforces store=false + stream=true
	wsURL, err := gw.buildOpenAIResponsesWSURL(siwcAcc)
	require.NoError(t, err)
	require.Equal(t, "wss://api.openai.com/v1/responses", wsURL)

	wsPayload := gw.buildOpenAIWSCreatePayload(map[string]any{"model": "gpt-5", "store": true, "stream": false}, siwcAcc)
	require.Equal(t, false, wsPayload["store"])
	require.Equal(t, true, wsPayload["stream"])

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Request.Header.Set("Accept-Language", "en-US")
	c.Request.Header.Set("Originator", "codex_cli_rs")
	c.Request.Header.Set("Session_ID", "client-sess-1")
	c.Request.Header.Set("Version", "0.177.3")
	c.Request.Header.Set("Chatgpt-Account-Id", "client-acct-1")
	c.Request.Header.Set("X-OpenAI-FedRAMP", "true")
	c.Request.Header.Set("X-Codex-Beta-Features", "feature_x")
	c.Request.Header.Set("X-Codex-Installation-Id", "install-1")
	c.Request.Header.Set("X-Codex-Turn-State", "turn-state-1")
	c.Request.Header.Set("X-Codex-Turn-Metadata", "turn-meta-1")
	c.Request.Header.Set("X-Codex-Window-Id", "win-1")

	assertNoCodexHeaders := func(h http.Header) {
		for _, forbidden := range []string{
			"originator",
			"session_id",
			"version",
			"chatgpt-account-id",
			"x-openai-fedramp",
			"x-codex-beta-features",
			"x-codex-installation-id",
			"x-codex-turn-state",
			"x-codex-turn-metadata",
			"x-codex-window-id",
		} {
			require.Empty(t, h.Get(forbidden), "SIWC request must not forward %s", forbidden)
		}
		require.Equal(t, "en-US", h.Get("accept-language"))
	}

	wsHdrs, _, err := gw.buildOpenAIWSHeaders(context.Background(), c, siwcAcc, "siwc-at-live", OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2}, false, "turn-state-1", "turn-meta-1", "pk-1", "gpt-5", "")
	require.NoError(t, err)
	require.Equal(t, "Bearer siwc-at-live", wsHdrs.Get("authorization"))
	assertNoCodexHeaders(wsHdrs)

	// 2. HTTP buildUpstreamRequest and buildUpstreamRequestOpenAIPassthrough target api.openai.com/v1/responses
	httpReq, err := gw.buildUpstreamRequest(context.Background(), c, siwcAcc, []byte(`{"model":"gpt-5"}`), "siwc-at-live", true, "", false)
	require.NoError(t, err)
	require.Equal(t, openaiPlatformAPIURL, httpReq.URL.String())
	require.NotEqual(t, "chatgpt.com", httpReq.Host)
	assertNoCodexHeaders(httpReq.Header)

	ptReq, err := gw.buildUpstreamRequestOpenAIPassthrough(context.Background(), c, siwcAcc, []byte(`{"model":"gpt-5"}`), "siwc-at-live")
	require.NoError(t, err)
	require.Equal(t, openaiPlatformAPIURL, ptReq.URL.String())
	require.NotEqual(t, "chatgpt.com", ptReq.Host)
	assertNoCodexHeaders(ptReq.Header)

	// 2b. SIWC is excluded from Codex-only Alpha Search and /v1/images/* endpoints.
	require.False(t, siwcAcc.SupportsOpenAIEndpointCapability(OpenAIEndpointCapabilityAlphaSearch))
	_, err = gw.openAIAlphaSearchURL(siwcAcc)
	require.Error(t, err)
	_, err = gw.ForwardAlphaSearch(context.Background(), c, siwcAcc, []byte(`{"model":"gpt-5"}`))
	require.Error(t, err)

	require.False(t, siwcAcc.SupportsOpenAIImageCapability(OpenAIImagesCapabilityBasic))
	require.False(t, siwcAcc.SupportsOpenAIImageCapability(OpenAIImagesCapabilityNative))
	require.True(t, siwcAcc.SupportsOpenAIImageCapability(""))
	_, err = gw.ForwardImages(context.Background(), c, siwcAcc, []byte(`{"prompt":"cat"}`), &OpenAIImagesRequest{Model: "gpt-image-2", Prompt: "cat"}, "")
	require.Error(t, err)

	// 3. Codex WS proxy dialer supports socks5h://
	dialer := newDefaultOpenAIWSClientDialer().(*coderOpenAIWSClientDialer)
	socksClient, err := dialer.proxyHTTPClient("socks5h://127.0.0.1:1080")
	require.NoError(t, err)
	require.NotNil(t, socksClient)
	tr, ok := socksClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.DialContext, "socks5h proxy must configure DialContext via proxyutil")

	// 4. Upstream models request for SIWC targets api.openai.com/v1/models (NOT chatgpt.com codex manifest)
	testSvc := &AccountTestService{cfg: &config.Config{}}
	modelsReq, err := testSvc.buildOpenAIUpstreamModelsRequest(context.Background(), siwcAcc)
	require.NoError(t, err)
	require.Equal(t, "https://api.openai.com/v1/models", modelsReq.URL.String())
	require.Equal(t, "Bearer siwc-at-live", modelsReq.Header.Get("Authorization"))
	require.Empty(t, modelsReq.Header.Get("Originator"))

	// 5. Codex models manifest excludes SIWC
	_, err = gw.FetchCodexModelsManifest(context.Background(), siwcAcc, "", "")
	require.Error(t, err)
	require.Equal(t, "OPENAI_CODEX_MODELS_ACCOUNT_TYPE_UNSUPPORTED", infraerrors.Reason(err))
	require.False(t, isOfficialOpenAICodexAccount(siwcAcc))

	// 6. AccountUsageService excludes SIWC from ChatGPT /responses synthetic probe
	require.False(t, isOpenAICodexSnapshotStale(siwcAcc, time.Now()))
	usageSvc := &AccountUsageService{}
	usage, err := usageSvc.getOpenAIUsage(context.Background(), siwcAcc, true)
	require.NoError(t, err)
	require.Empty(t, usage.ErrorCode)

	// 7. OpenAIQuotaService rejects SIWC from /wham/usage
	quotaRepo := &stubSIWCQuotaAccountRepo{account: siwcAcc}
	quotaSvc := NewOpenAIQuotaService(quotaRepo, nil, nil, func(string) (*req.Client, error) {
		return req.C(), nil
	}, nil)
	_, err = quotaSvc.QueryUsage(context.Background(), siwcAcc.ID)
	require.Error(t, err)
	require.Equal(t, "OPENAI_QUOTA_UNSUPPORTED_AUTH_MODE", infraerrors.Reason(err))

	// 8. AccountTestService connection probe for SIWC hits https://api.openai.com/v1/responses cleanly
	upstream := &siwcCaptureHTTPUpstream{}
	probeSvc := &AccountTestService{
		cfg:          &config.Config{},
		httpUpstream: upstream,
	}
	probeRec := httptest.NewRecorder()
	probeCtx, _ := gin.CreateTestContext(probeRec)
	probeCtx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/admin/accounts/901/test", nil)
	require.NoError(t, probeSvc.testOpenAIAccountConnection(probeCtx, siwcAcc, "gpt-5", "hi", ""))
	require.NotNil(t, upstream.lastReq)
	require.Equal(t, openaiPlatformAPIURL, upstream.lastReq.URL.String())
	require.Equal(t, "Bearer siwc-at-live", upstream.lastReq.Header.Get("Authorization"))
	require.NotEqual(t, "chatgpt.com", upstream.lastReq.Host)
	require.Empty(t, upstream.lastReq.Header.Get("Originator"))
	require.Empty(t, upstream.lastReq.Header.Get("Chatgpt-Account-Id"))
	require.Equal(t, false, gjson.GetBytes(upstream.lastBody, "store").Bool())
	require.Equal(t, true, gjson.GetBytes(upstream.lastBody, "stream").Bool())
	require.False(t, gjson.GetBytes(upstream.lastBody, "instructions").Exists())
}

func TestOpenAIOAuthService_ProxyPreSendAndExchangeSessionPreservation(t *testing.T) {
	stub := &stubOpenAIDeviceSIWCClient{}
	svc := NewOpenAIOAuthService(nil, stub)
	defer svc.Stop()

	missingProxyID := int64(98765)

	// 1. RefreshAccountToken (Codex + SIWC) and RefreshSIWCAccountToken wrap local proxy errors with ErrRefreshPreSend.
	codexAcc := &Account{
		ID:       7001,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		ProxyID:  &missingProxyID,
		Credentials: map[string]any{
			"refresh_token": "rt-codex",
		},
	}
	_, err := svc.RefreshAccountToken(context.Background(), codexAcc)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrRefreshPreSend)

	siwcAcc := &Account{
		ID:       7002,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		ProxyID:  &missingProxyID,
		Credentials: map[string]any{
			"auth_mode":     OpenAIAuthModeSIWC,
			"client_id":     "app_issued_001",
			"refresh_token": "rt-siwc",
		},
	}
	_, err = svc.RefreshAccountToken(context.Background(), siwcAcc)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrRefreshPreSend)

	_, err = svc.RefreshSIWCAccountToken(context.Background(), siwcAcc)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrRefreshPreSend)

	// 2. ExchangeCode with failing ProxyID must NOT consume session so retry succeeds.
	gen, err := svc.GenerateAuthURL(context.Background(), nil, openai.DefaultRedirectURI, PlatformOpenAI)
	require.NoError(t, err)
	parsed, err := url.Parse(gen.AuthURL)
	require.NoError(t, err)
	state := parsed.Query().Get("state")

	_, err = svc.ExchangeCode(context.Background(), &OpenAIExchangeCodeInput{
		SessionID:   gen.SessionID,
		Code:        "code-ok",
		State:       state,
		RedirectURI: openai.DefaultRedirectURI,
		ProxyID:     &missingProxyID,
	})
	require.Error(t, err)
	require.Equal(t, "OPENAI_OAUTH_PROXY_NOT_FOUND", infraerrors.Reason(err))

	tok, err := svc.ExchangeCode(context.Background(), &OpenAIExchangeCodeInput{
		SessionID:   gen.SessionID,
		Code:        "code-ok",
		State:       state,
		RedirectURI: openai.DefaultRedirectURI,
	})
	require.NoError(t, err)
	require.Equal(t, "codex-at", tok.AccessToken)

	// 3. ExchangeSIWCCode with failing ProxyID must NOT consume session so retry succeeds.
	siwcGen, err := svc.GenerateSIWCAuthURL(context.Background(), &OpenAISIWCGenerateAuthURLInput{})
	require.NoError(t, err)

	_, err = svc.ExchangeSIWCCode(context.Background(), &OpenAISIWCExchangeCodeInput{
		SessionID: siwcGen.SessionID,
		Code:      "siwc-code-ok",
		State:     siwcGen.State,
		ClientID:  "app_issued_999",
		ProxyID:   &missingProxyID,
	})
	require.Error(t, err)
	require.Equal(t, "OPENAI_OAUTH_PROXY_NOT_FOUND", infraerrors.Reason(err))

	siwcTok, err := svc.ExchangeSIWCCode(context.Background(), &OpenAISIWCExchangeCodeInput{
		SessionID: siwcGen.SessionID,
		Code:      "siwc-code-ok",
		State:     siwcGen.State,
		ClientID:  "app_issued_999",
	})
	require.NoError(t, err)
	require.Equal(t, "siwc-at-1", siwcTok.AccessToken)
}

type stubSIWCQuotaAccountRepo struct {
	AccountRepository
	account *Account
}

func (r *stubSIWCQuotaAccountRepo) GetByID(_ context.Context, id int64) (*Account, error) {
	if r.account != nil && r.account.ID == id {
		return r.account, nil
	}
	return nil, ErrAccountNotFound
}

type siwcCaptureHTTPUpstream struct {
	lastReq  *http.Request
	lastBody []byte
}

func (u *siwcCaptureHTTPUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	return u.capture(req)
}

func (u *siwcCaptureHTTPUpstream) DoWithTLS(req *http.Request, _ string, _ int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.capture(req)
}

func (u *siwcCaptureHTTPUpstream) capture(req *http.Request) (*http.Response, error) {
	u.lastReq = req
	if req.Body != nil {
		u.lastBody, _ = io.ReadAll(req.Body)
	}
	sse := "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sse)),
	}, nil
}
