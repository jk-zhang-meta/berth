//go:build unit

package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/oauth"
)

func TestIsNonRetryableRefreshError_AnthropicAccountOnHold(t *testing.T) {
	nonRetryableCases := []string{
		`token refresh failed: status 400, body: {"error":"invalid_grant","error_description":"account_on_hold"}`,
		`token refresh failed: status 403, body: {"error":"forbidden","message":"Your account is on hold and can't use Claude Code. View details or appeal: https://claude.ai/restricted"}`,
		`token refresh failed: status 403, body: {"error":{"type":"account_on_hold"}}`,
		`token refresh failed: status 403, body: {"error":"organization_disabled"}`,
		`token refresh failed: status 403, body: {"error":"account_suspended"}`,
		`token refresh failed: status 403, body: {"error":"account_disabled"}`,
	}
	for _, msg := range nonRetryableCases {
		if !isNonRetryableRefreshError(errors.New(msg)) {
			t.Fatalf("expected non-retryable for %q", msg)
		}
	}

	transientCases := []string{
		`token refresh failed: status 502, body: Bad Gateway`,
		`token refresh failed: status 429, body: rate_limit_error`,
		`request failed: context deadline exceeded`,
	}
	for _, msg := range transientCases {
		if isNonRetryableRefreshError(errors.New(msg)) {
			t.Fatalf("expected retryable for %q", msg)
		}
	}
}

func TestClaudeTokenRefresher_NeedsRefreshSkipsMissingRefreshToken(t *testing.T) {
	refresher := NewClaudeTokenRefresher(nil)
	expSoon := time.Now().Add(5 * time.Minute).Unix()

	noRefreshSetupToken := &Account{
		ID:       101,
		Platform: PlatformAnthropic,
		Type:     AccountTypeSetupToken,
		Credentials: map[string]any{
			"access_token": "sk-ant-oat01-longlived",
			"expires_at":   expSoon,
		},
	}
	if refresher.NeedsRefresh(noRefreshSetupToken, 30*time.Minute) {
		t.Fatalf("NeedsRefresh must be false when refresh_token is empty")
	}

	withRefreshToken := &Account{
		ID:       102,
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"access_token":  "sk-ant-oat01-short",
			"refresh_token": "sk-ant-ort01-valid",
			"expires_at":    expSoon,
		},
	}
	if !refresher.NeedsRefresh(withRefreshToken, 30*time.Minute) {
		t.Fatalf("NeedsRefresh must be true when refresh_token is present and near expiry")
	}
}

type scopeCapturingClaudeOAuthClient struct {
	lastScope string
}

func (c *scopeCapturingClaudeOAuthClient) GetOrganizationUUID(context.Context, string, string) (string, error) {
	return "", nil
}
func (c *scopeCapturingClaudeOAuthClient) GetAuthorizationCode(context.Context, string, string, string, string, string, string) (string, error) {
	return "", nil
}
func (c *scopeCapturingClaudeOAuthClient) ExchangeCodeForToken(context.Context, string, string, string, string, bool) (*oauth.TokenResponse, error) {
	return nil, nil
}
func (c *scopeCapturingClaudeOAuthClient) RefreshToken(ctx context.Context, _, _ string) (*oauth.TokenResponse, error) {
	c.lastScope = ClaudeRefreshScopeFromContext(ctx)
	return &oauth.TokenResponse{
		AccessToken:  "at-new",
		RefreshToken: "rt-new",
		ExpiresIn:    28800,
		Scope:        c.lastScope,
	}, nil
}

func TestOAuthService_RefreshAccountTokenPreservesGrantedScope(t *testing.T) {
	stub := &scopeCapturingClaudeOAuthClient{}
	svc := NewOAuthService(nil, stub)
	defer svc.Stop()

	cases := []struct {
		name      string
		acctType  string
		scope     string
		wantScope string
	}{
		{
			name:      "setup_token_preserves_inference_only",
			acctType:  AccountTypeSetupToken,
			scope:     "user:inference",
			wantScope: oauth.ScopeInference,
		},
		{
			name:      "setup_token_empty_defaults_to_inference",
			acctType:  AccountTypeSetupToken,
			scope:     "",
			wantScope: oauth.ScopeInference,
		},
		{
			name:      "existing_pre_plugins_grant_preserved_verbatim",
			acctType:  AccountTypeOAuth,
			scope:     "user:file_upload user:inference user:mcp_servers user:profile user:sessions:claude_code",
			wantScope: "user:file_upload user:inference user:mcp_servers user:profile user:sessions:claude_code",
		},
		{
			name:      "org_create_api_key_stripped_on_refresh",
			acctType:  AccountTypeOAuth,
			scope:     oauth.ScopeOAuth,
			wantScope: "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins user:privacy_consents:write",
		},
		{
			name:      "oauth_empty_defaults_to_scope_api",
			acctType:  AccountTypeOAuth,
			scope:     "",
			wantScope: oauth.ScopeAPI,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub.lastScope = ""
			acct := &Account{
				ID:       26,
				Platform: PlatformAnthropic,
				Type:     tc.acctType,
				Credentials: map[string]any{
					"refresh_token": "rt-test",
					"scope":         tc.scope,
				},
			}
			_, err := svc.RefreshAccountToken(context.Background(), acct)
			if err != nil {
				t.Fatalf("RefreshAccountToken error: %v", err)
			}
			if stub.lastScope != tc.wantScope {
				t.Fatalf("refresh scope = %q, want %q", stub.lastScope, tc.wantScope)
			}
		})
	}
}

type cageLocaleEdgeLeaseStore struct {
	*MemoryEdgeLeaseStore
	locale string
}

func (s *cageLocaleEdgeLeaseStore) VerifyAccountEdgeLandingAuthorization(context.Context, int64, int64) error {
	return nil
}

func (s *cageLocaleEdgeLeaseStore) ResolveAccountCageState(context.Context, int64) (int64, int64, string, string, string, string, bool, error) {
	return 5, 1, CageGateStateOpen, "America/Chicago", "en_US.UTF-8", s.locale, true, nil
}

func TestEdgeLandingOAuthSuppressesAcceptLanguageForClaudeOnly(t *testing.T) {
	zoneStore := NewMemoryZoneStore(false)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	ctx := context.Background()
	z, err := zoneSvc.CreateZone(ctx, NetworkZone{Slug: "us", DisplayName: "US"})
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:        "houston-host",
		ZoneID:      z.ID,
		Roles:       []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel,
		Status:      EdgeNodeStatusActive,
		Meta:        []byte(`{"oauth_h1_isolated":true}`),
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	store := &cageLocaleEdgeLeaseStore{
		MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
		locale:               "en-US,en;q=0.9",
	}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(store, zoneSvc, nil, pub, priv, "k1")

	dispatchAndCapture := func(tlsProfile string) EdgeOAuthTask {
		capturedCh := make(chan EdgeOAuthTask, 1)
		go func() {
			tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
			if len(tasks) != 1 {
				return
			}
			capturedCh <- tasks[0]
			_, _ = leaseSvc.CompleteOAuthTaskFull(
				node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, "",
				base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`)),
				map[string][]string{"Content-Type": {"application/json"}}, "",
			)
		}()

		reqCtx := WithEdgeOAuthRequestProfile(ctx, tlsProfile, nil)
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://platform.claude.com/v1/oauth/token", strings.NewReader(`{}`))
		resp, err := leaseSvc.ExecuteOAuthTaskSyncForAccount(reqCtx, node.Name, 26, req)
		if err != nil {
			t.Fatalf("ExecuteOAuthTaskSyncForAccount(%s) failed: %v", tlsProfile, err)
		}
		_ = resp.Body.Close()
		return <-capturedCh
	}

	claudeTask := dispatchAndCapture(EdgeOAuthTLSProfileClaudeH1NoALPN)
	if claudeTask.AcceptLanguage != "" {
		t.Fatalf("Claude OAuth EdgeOAuthTask.AcceptLanguage = %q, want empty", claudeTask.AcceptLanguage)
	}

	openaiTask := dispatchAndCapture(EdgeOAuthTLSProfileOpenAIH1)
	if openaiTask.AcceptLanguage != "en-US,en;q=0.9" {
		t.Fatalf("OpenAI OAuth EdgeOAuthTask.AcceptLanguage = %q, want %q", openaiTask.AcceptLanguage, "en-US,en;q=0.9")
	}
}
