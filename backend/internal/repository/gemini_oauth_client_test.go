//go:build unit

package repository

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/config"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func newTestGeminiOAuthClient(tokenURL string) *geminiOAuthClient {
	return &geminiOAuthClient{
		tokenURL: tokenURL,
		cfg:      &config.Config{},
	}
}

func TestGeminiOAuthClientRefreshAndExchangeFormAnd429Cooldown(t *testing.T) {
	var mode string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.NoError(t, r.ParseForm())

		switch mode {
		case "exchange":
			require.Equal(t, "authorization_code", r.Form.Get("grant_type"))
			require.Equal(t, "auth-code", r.Form.Get("code"))
			require.Equal(t, "pkce-verifier", r.Form.Get("code_verifier"))
			require.Equal(t, "http://127.0.0.1:8085/callback", r.Form.Get("redirect_uri"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "gemini-exchange-at",
				"refresh_token": "gemini-exchange-rt",
				"expires_in":    3600,
				"token_type":    "Bearer",
			})
		case "refresh":
			require.Equal(t, "refresh_token", r.Form.Get("grant_type"))
			require.Equal(t, "gemini-rt", r.Form.Get("refresh_token"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "gemini-refresh-at",
				"expires_in":   3600,
				"token_type":   "Bearer",
			})
		case "429":
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limit_exceeded"}`))
		}
	}))
	defer server.Close()

	client := newTestGeminiOAuthClient(server.URL)

	mode = "exchange"
	exchanged, err := client.ExchangeCode(context.Background(), "code_assist", "auth-code", "pkce-verifier", "http://127.0.0.1:8085/callback", "")
	require.NoError(t, err)
	require.Equal(t, "gemini-exchange-at", exchanged.AccessToken)
	require.Equal(t, "gemini-exchange-rt", exchanged.RefreshToken)

	mode = "refresh"
	refreshed, err := client.RefreshToken(context.Background(), "code_assist", "gemini-rt", "")
	require.NoError(t, err)
	require.Equal(t, "gemini-refresh-at", refreshed.AccessToken)

	// HTTP 429 with Retry-After must return *service.RefreshCooldownError (so WAL triggers cooldown, not quarantine).
	mode = "429"
	_, err = client.RefreshToken(context.Background(), "code_assist", "gemini-rt", "")
	require.Error(t, err)
	var cooldownErr *service.RefreshCooldownError
	require.True(t, errors.As(err, &cooldownErr), "expected *service.RefreshCooldownError, got %T: %v", err, err)
	require.GreaterOrEqual(t, cooldownErr.RetryAfter, 44*time.Second)
	require.LessOrEqual(t, cooldownErr.RetryAfter, 46*time.Second)
	require.Contains(t, cooldownErr.Error(), "status 429")

	_, err = client.ExchangeCode(context.Background(), "code_assist", "auth-code", "pkce-verifier", "http://127.0.0.1:8085/callback", "")
	require.Error(t, err)
	cooldownErr = nil
	require.True(t, errors.As(err, &cooldownErr), "expected *service.RefreshCooldownError on ExchangeCode 429")
}

func TestGeminiOAuthClientSingleUseTransportNoRedirectsAndEdgeRouting(t *testing.T) {
	c1, cleanup1, err := createGeminiOAuthHTTPClient("", 10*time.Second)
	require.NoError(t, err)
	defer cleanup1()
	c2, cleanup2, err := createGeminiOAuthHTTPClient("", 10*time.Second)
	require.NoError(t, err)
	defer cleanup2()

	tr1, ok := c1.Transport.(*http.Transport)
	require.True(t, ok)
	tr2, ok := c2.Transport.(*http.Transport)
	require.True(t, ok)
	require.True(t, tr1.DisableKeepAlives)
	require.True(t, tr2.DisableKeepAlives)
	require.NotSame(t, tr1, tr2)

	edgeClient, edgeCleanup, err := createGeminiOAuthHTTPClient("https://node-2.edge.internal:443", 10*time.Second)
	require.NoError(t, err)
	defer edgeCleanup()
	_, isDirectTransport := edgeClient.Transport.(*http.Transport)
	require.False(t, isDirectTransport, "edge.internal proxy must route via Edge landing RoundTripper")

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

	client := newTestGeminiOAuthClient(redirector.URL)
	_, err = client.RefreshToken(context.Background(), "code_assist", "gemini-rt", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "status 302")
	require.Equal(t, int32(0), trapHits.Load(), "Gemini OAuth refresh must never follow HTTP redirects")

	_, err = client.ExchangeCode(context.Background(), "code_assist", "code", "verifier", "http://127.0.0.1:8085/callback", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "status 302")
	require.Equal(t, int32(0), trapHits.Load(), "Gemini OAuth exchange must never follow HTTP redirects")
}

func TestGeminiOAuthClientPreSendErrorsAndBoundedBody(t *testing.T) {
	client := newTestGeminiOAuthClient("https://oauth2.googleapis.com/token")

	// Invalid proxy URL must wrap service.ErrRefreshPreSend.
	_, err := client.RefreshToken(context.Background(), "code_assist", "rt", "://bad-proxy")
	require.Error(t, err)
	require.True(t, errors.Is(err, service.ErrRefreshPreSend))

	// Strict edge data plane with empty proxy must wrap ErrRefreshPreSend + ErrCentralDirectEgressBlocked.
	t.Setenv(service.EnvEdgeDataPlaneStrict, "true")
	_, err = client.RefreshToken(context.Background(), "code_assist", "rt", "")
	require.Error(t, err)
	require.True(t, errors.Is(err, service.ErrRefreshPreSend))
	require.True(t, errors.Is(err, service.ErrCentralDirectEgressBlocked))
	t.Setenv(service.EnvEdgeDataPlaneStrict, "")

	// Oversized response (> 2 MiB) must be rejected cleanly.
	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := strings.Repeat("b", 64*1024)
		for i := 0; i < 40; i++ {
			_, _ = w.Write([]byte(chunk))
		}
	}))
	defer oversized.Close()

	oversizedClient := newTestGeminiOAuthClient(oversized.URL)
	_, err = oversizedClient.RefreshToken(context.Background(), "code_assist", "rt", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "exceeds")
}
