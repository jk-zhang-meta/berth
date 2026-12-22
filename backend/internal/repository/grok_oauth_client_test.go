//go:build unit

package repository

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/xai"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func TestGrokOAuthClientExchangeAndRefreshUseFormFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.NoError(t, r.ParseForm())
		require.Equal(t, "client-id", r.Form.Get("client_id"))

		switch r.Form.Get("grant_type") {
		case "authorization_code":
			require.Equal(t, "auth-code", r.Form.Get("code"))
			require.Equal(t, "http://127.0.0.1:56121/callback", r.Form.Get("redirect_uri"))
			require.Equal(t, "verifier", r.Form.Get("code_verifier"))
			require.Empty(t, r.Form.Get("code_challenge"))
			require.Empty(t, r.Form.Get("code_challenge_method"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "exchange-access",
				"refresh_token": "exchange-refresh",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "openid api:access",
			})
		case "refresh_token":
			require.Equal(t, "refresh-token", r.Form.Get("refresh_token"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "refresh-access",
				"refresh_token": "refresh-rotated",
				"token_type":    "Bearer",
				"expires_in":    7200,
			})
		default:
			http.Error(w, "unexpected grant_type", http.StatusBadRequest)
		}
	}))
	defer server.Close()
	// Tests inject a loopback token endpoint; allowlist requires unsafe override.
	t.Setenv(xai.EnvAllowUnsafeURLOverrides, "true")
	t.Setenv(xai.EnvTokenURL, server.URL)

	client := NewGrokOAuthClient()
	exchanged, err := client.ExchangeCode(context.Background(), "auth-code", "verifier", "http://127.0.0.1:56121/callback", "", "client-id")
	require.NoError(t, err)
	require.Equal(t, "exchange-access", exchanged.AccessToken)
	require.Equal(t, "exchange-refresh", exchanged.RefreshToken)
	require.Equal(t, int64(3600), exchanged.ExpiresIn)
	require.Equal(t, "openid api:access", exchanged.Scope)

	refreshed, err := client.RefreshToken(context.Background(), "refresh-token", "", "client-id")
	require.NoError(t, err)
	require.Equal(t, "refresh-access", refreshed.AccessToken)
	require.Equal(t, "refresh-rotated", refreshed.RefreshToken)
	require.Equal(t, int64(7200), refreshed.ExpiresIn)
}

func TestGrokOAuthClientRefreshForbiddenClassifiesOnlyExplicitEntitlement(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantReason string
	}{
		{name: "explicit entitlement", body: `{"error":"access_denied"}`, wantReason: "GROK_OAUTH_ENTITLEMENT_DENIED"},
		{name: "generic forbidden", body: `{"error":"forbidden"}`, wantReason: "GROK_OAUTH_TOKEN_REFRESH_FAILED"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			t.Setenv(xai.EnvAllowUnsafeURLOverrides, "true")
			t.Setenv(xai.EnvTokenURL, server.URL)

			client := NewGrokOAuthClient()
			_, err := client.RefreshToken(context.Background(), "refresh-token", "", "client-id")
			require.Error(t, err)
			require.Contains(t, strings.ToUpper(err.Error()), tt.wantReason)
		})
	}
}

func TestGrokOAuthClientStatusErrorRedactsSensitiveResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","access_token":"access-secret","refresh_token":"refresh-secret","code_verifier":"verifier-secret"}`))
	}))
	defer server.Close()
	t.Setenv(xai.EnvAllowUnsafeURLOverrides, "true")
	t.Setenv(xai.EnvTokenURL, server.URL)

	client := NewGrokOAuthClient()
	_, err := client.RefreshToken(context.Background(), "refresh-secret", "", "client-id")
	require.Error(t, err)

	errText := err.Error()
	require.Contains(t, errText, "status 400")
	require.Contains(t, errText, `\"refresh_token\":\"***\"`)
	require.NotContains(t, errText, "access-secret")
	require.NotContains(t, errText, "refresh-secret")
	require.NotContains(t, errText, "verifier-secret")
}

func TestGrokOAuthEntitlementDenialRequiresExplicitEvidence(t *testing.T) {
	t.Parallel()

	require.True(t, grokOAuthHasExplicitEntitlementDenial(`{"error":"access_denied"}`))
	require.True(t, grokOAuthHasExplicitEntitlementDenial(`{"code":"entitlement_denied"}`))
	require.True(t, grokOAuthHasExplicitEntitlementDenial(`{"message":"no active Grok subscription"}`))
	require.False(t, grokOAuthHasExplicitEntitlementDenial(`{"error":"forbidden","message":"request forbidden"}`))
	require.False(t, grokOAuthHasExplicitEntitlementDenial(`<html>403 Forbidden</html>`))
	require.False(t, grokOAuthHasExplicitEntitlementDenial(`{"error":"access_denied","message":"You have run out of credits"}`))
	require.False(t, grokOAuthHasExplicitEntitlementDenial(`{"code":"subscription_required","message":"included free usage exhausted"}`))
}

func TestNewGrokOAuthClient_UnvalidatedTokenURLFallsBackToDefault(t *testing.T) {
	// Without unsafe overrides, a random env TokenURL must not be used (fail-closed).
	t.Setenv(xai.EnvAllowUnsafeURLOverrides, "")
	t.Setenv(xai.EnvTokenURL, "https://evil.example/oauth/token")

	client := NewGrokOAuthClient().(*grokOAuthClient)
	require.Equal(t, xai.DefaultTokenURL, client.tokenURL)
}

func TestGrokOAuthClientSingleUseTransportNoRedirectsAndEdgeRouting(t *testing.T) {
	// Single-use HTTP clients must create distinct transports with DisableKeepAlives=true.
	c1, cleanup1, err := createGrokOAuthHTTPClient("", 10*time.Second)
	require.NoError(t, err)
	defer cleanup1()
	c2, cleanup2, err := createGrokOAuthHTTPClient("", 10*time.Second)
	require.NoError(t, err)
	defer cleanup2()

	tr1, ok := c1.Transport.(*http.Transport)
	require.True(t, ok)
	tr2, ok := c2.Transport.(*http.Transport)
	require.True(t, ok)
	require.True(t, tr1.DisableKeepAlives)
	require.True(t, tr2.DisableKeepAlives)
	require.NotSame(t, tr1, tr2)

	// Edge landing proxy URL must use the Edge landing RoundTripper rather than direct *http.Transport.
	edgeClient, edgeCleanup, err := createGrokOAuthHTTPClient("https://node-1.edge.internal:443", 10*time.Second)
	require.NoError(t, err)
	defer edgeCleanup()
	_, isDirectTransport := edgeClient.Transport.(*http.Transport)
	require.False(t, isDirectTransport, "edge.internal proxy must route via Edge landing RoundTripper")

	// Redirects must NOT be followed (preventing token/verifier leakage).
	var trapHits atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		trapHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer trap.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL, http.StatusFound)
	}))
	defer redirector.Close()

	t.Setenv(xai.EnvAllowUnsafeURLOverrides, "true")
	t.Setenv(xai.EnvTokenURL, redirector.URL)

	client := NewGrokOAuthClient()
	_, err = client.RefreshToken(context.Background(), "rt-secret", "", "client-id")
	require.Error(t, err)
	require.Contains(t, err.Error(), "status 302")
	require.Equal(t, int32(0), trapHits.Load(), "OAuth refresh must never follow HTTP redirects")

	_, err = client.ExchangeCode(context.Background(), "code", "verifier", "http://127.0.0.1:56121/callback", "", "client-id")
	require.Error(t, err)
	require.Contains(t, err.Error(), "status 302")
	require.Equal(t, int32(0), trapHits.Load(), "OAuth exchange must never follow HTTP redirects")
}

func TestGrokOAuthClientPreSendErrorsAndBoundedBody(t *testing.T) {
	// Invalid proxy URL must wrap service.ErrRefreshPreSend.
	client := NewGrokOAuthClient()
	_, err := client.RefreshToken(context.Background(), "rt", "://bad-proxy", "client-id")
	require.Error(t, err)
	require.True(t, errors.Is(err, service.ErrRefreshPreSend), "expected ErrRefreshPreSend, got %v", err)

	// Strict edge data plane with empty proxy must wrap ErrRefreshPreSend + ErrCentralDirectEgressBlocked.
	t.Setenv(service.EnvEdgeDataPlaneStrict, "true")
	_, err = client.RefreshToken(context.Background(), "rt", "", "client-id")
	require.Error(t, err)
	require.True(t, errors.Is(err, service.ErrRefreshPreSend))
	require.True(t, errors.Is(err, service.ErrCentralDirectEgressBlocked))
	t.Setenv(service.EnvEdgeDataPlaneStrict, "")

	// Oversized response (> 2 MiB) must be rejected cleanly by bounded reader.
	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := strings.Repeat("a", 64*1024)
		for i := 0; i < 40; i++ { // 2.5 MiB
			_, _ = w.Write([]byte(chunk))
		}
	}))
	defer oversized.Close()
	t.Setenv(xai.EnvAllowUnsafeURLOverrides, "true")
	t.Setenv(xai.EnvTokenURL, oversized.URL)

	oversizedClient := NewGrokOAuthClient()
	_, err = oversizedClient.RefreshToken(context.Background(), "rt", "", "client-id")
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds")
}

func TestNewGrokCaptchaTransport_HonorsEnvironmentProxyAndDisablesKeepAlives(t *testing.T) {
	tr := newGrokCaptchaTransport()
	require.NotNil(t, tr)
	require.True(t, tr.DisableKeepAlives)
	require.NotNil(t, tr.Proxy)
	require.Equal(t, reflect.ValueOf(http.ProxyFromEnvironment).Pointer(), reflect.ValueOf(tr.Proxy).Pointer())
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		require.NotSame(t, base, tr)
	}

	// Fallback path when http.DefaultTransport is replaced by a non-*http.Transport RoundTripper.
	origDefault := http.DefaultTransport
	http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("unused")
	})
	t.Cleanup(func() { http.DefaultTransport = origDefault })

	fallbackTr := newGrokCaptchaTransport()
	require.NotNil(t, fallbackTr)
	require.True(t, fallbackTr.DisableKeepAlives)
	require.NotNil(t, fallbackTr.Proxy)
	require.Equal(t, reflect.ValueOf(http.ProxyFromEnvironment).Pointer(), reflect.ValueOf(fallbackTr.Proxy).Pointer())
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
