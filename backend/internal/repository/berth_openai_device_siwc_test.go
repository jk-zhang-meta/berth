package repository

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func TestOpenAIDeviceAuth_StartAndPoll(t *testing.T) {
	wantUA, wantOriginator := service.CodexCanonicalAuthIdentity()

	var pollCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/usercode", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, wantUA, r.Header.Get("User-Agent"))
		require.Equal(t, wantOriginator, r.Header.Get("originator"))
		var req map[string]string
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.Equal(t, openai.ClientID, req["client_id"])
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"device_auth_id":"dev-auth-1","usercode":"ABCD-EFGH","interval":"6"}`)
	})
	mux.HandleFunc("/usercode-404", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		pollCalls++
		if pollCalls == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if pollCalls == 2 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"authorization_code":"auth-code-99","code_challenge":"ch","code_verifier":"ver-99"}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	svc := &openaiOAuthService{
		deviceUserCodeURL: srv.URL + "/usercode",
		deviceTokenURL:    srv.URL + "/token",
	}

	uc, err := svc.StartDeviceAuth(context.Background(), "", "")
	require.NoError(t, err)
	require.Equal(t, "dev-auth-1", uc.DeviceAuthID)
	require.Equal(t, "ABCD-EFGH", uc.UserCode)
	require.Equal(t, 6, uc.Interval)

	// 403 -> pending
	resp, pending, err := svc.PollDeviceAuth(context.Background(), uc.DeviceAuthID, uc.UserCode, "")
	require.NoError(t, err)
	require.True(t, pending)
	require.Nil(t, resp)

	// 404 -> pending
	resp, pending, err = svc.PollDeviceAuth(context.Background(), uc.DeviceAuthID, uc.UserCode, "")
	require.NoError(t, err)
	require.True(t, pending)
	require.Nil(t, resp)

	// 200 -> complete
	resp, pending, err = svc.PollDeviceAuth(context.Background(), uc.DeviceAuthID, uc.UserCode, "")
	require.NoError(t, err)
	require.False(t, pending)
	require.NotNil(t, resp)
	require.Equal(t, "auth-code-99", resp.AuthorizationCode)
	require.Equal(t, "ver-99", resp.CodeVerifier)

	// 404 on /usercode -> OPENAI_DEVICE_AUTH_UNSUPPORTED
	svc404 := &openaiOAuthService{deviceUserCodeURL: srv.URL + "/usercode-404"}
	_, err = svc404.StartDeviceAuth(context.Background(), "", "")
	require.Error(t, err)
	require.Equal(t, "OPENAI_DEVICE_AUTH_UNSUPPORTED", infraerrors.Reason(err))
}

func TestOpenAISIWC_ExchangeAndRefreshWireContract(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/exchange", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		require.Equal(t, "application/json", r.Header.Get("Accept"))
		require.Empty(t, r.Header.Get("originator"), "SIWC must NOT send Codex originator")
		require.NotContains(t, r.Header.Get("User-Agent"), "codex_cli_rs", "SIWC must NOT send codex_cli_rs UA")
		require.NoError(t, r.ParseForm())
		require.Equal(t, "authorization_code", r.PostForm.Get("grant_type"))
		require.Equal(t, "app_issued_xyz", r.PostForm.Get("client_id"))
		require.Equal(t, "code-1", r.PostForm.Get("code"))
		require.Equal(t, "verifier-1", r.PostForm.Get("code_verifier"))
		require.Equal(t, openai.SIWCRedirectURI, r.PostForm.Get("redirect_uri"))
		require.Equal(t, openai.SIWCResource, r.PostForm.Get("resource"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"access_token":"siwc-at",
			"refresh_token":"siwc-rt",
			"id_token":"siwc-id",
			"expires_in":3600,
			"scope":"openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
			"earliest_refresh_at":"2026-12-21T04:00:00Z"
		}`)
	})
	mux.HandleFunc("/refresh", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "HTTP/1.1", r.Proto)
		require.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))
		require.Equal(t, "application/json", r.Header.Get("Accept"))
		require.Empty(t, r.Header.Get("originator"))
		require.NotContains(t, r.Header.Get("User-Agent"), "codex_cli_rs")
		require.NoError(t, r.ParseForm())
		require.Equal(t, "refresh_token", r.PostForm.Get("grant_type"))
		require.Equal(t, "app_issued_xyz", r.PostForm.Get("client_id"))
		require.Equal(t, "siwc-rt", r.PostForm.Get("refresh_token"))
		require.Equal(t, openai.SIWCResource, r.PostForm.Get("resource"))
		require.False(t, r.PostForm.Has("scope"), "SIWC refresh must omit scope")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"access_token":"siwc-at-2",
			"refresh_token":"siwc-rt-2",
			"expires_in":"7200",
			"earliest_refresh_at":"2026-12-21T06:00:00Z"
		}`)
	})
	mux.HandleFunc("/refresh-429", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"too_many_requests"}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Exchange
	svcEx := &openaiOAuthService{siwcTokenURL: srv.URL + "/exchange"}
	exResp, err := svcEx.ExchangeSIWCCode(context.Background(), "code-1", "verifier-1", openai.SIWCRedirectURI, "app_issued_xyz", "")
	require.NoError(t, err)
	require.Equal(t, "siwc-at", exResp.AccessToken)
	require.Equal(t, "siwc-rt", exResp.RefreshToken)
	require.Equal(t, "2026-12-21T04:00:00Z", exResp.EarliestRefreshAt)

	// Refresh
	svcRef := &openaiOAuthService{siwcTokenURL: srv.URL + "/refresh"}
	refResp, err := svcRef.RefreshSIWCToken(context.Background(), "siwc-rt", "app_issued_xyz", "")
	require.NoError(t, err)
	require.Equal(t, "siwc-at-2", refResp.AccessToken)
	require.Equal(t, "siwc-rt-2", refResp.RefreshToken)
	require.Equal(t, int64(7200), refResp.ExpiresIn)

	// Refresh 429 -> *service.RefreshCooldownError
	svc429 := &openaiOAuthService{siwcTokenURL: srv.URL + "/refresh-429"}
	_, err = svc429.RefreshSIWCToken(context.Background(), "siwc-rt", "app_issued_xyz", "")
	require.Error(t, err)
	var cooldownErr *service.RefreshCooldownError
	require.ErrorAs(t, err, &cooldownErr)
	require.Equal(t, 30*time.Second, cooldownErr.RetryAfter)

	// Refresh dial failure -> service.ErrRefreshPreSend preserved
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()
	svcDead := &openaiOAuthService{siwcTokenURL: deadURL}
	_, err = svcDead.RefreshSIWCToken(context.Background(), "siwc-rt", "app_issued_xyz", "")
	require.Error(t, err)
	require.ErrorIs(t, err, service.ErrRefreshPreSend)
}
