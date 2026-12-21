package repository

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func TestDoOpenAIRefreshRequest_PreSendOnDialFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := srv.URL
	srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, deadURL, strings.NewReader("grant_type=refresh_token"))
	require.NoError(t, err)

	_, err = doOpenAIRefreshRequest(req, "", 5*time.Second)
	require.Error(t, err)
	require.ErrorIs(t, err, service.ErrRefreshPreSend)
}

func TestDoOpenAIRefreshRequest_PreSendOnTLSHandshakeFailure(t *testing.T) {
	// Plain TCP listener that closes immediately during TLS ClientHello (before any HTTP write).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+ln.Addr().String()+"/oauth/token", strings.NewReader("grant_type=refresh_token"))
	require.NoError(t, err)

	_, err = doOpenAIRefreshRequest(req, "", 5*time.Second)
	require.Error(t, err)
	require.ErrorIs(t, err, service.ErrRefreshPreSend, "TLS handshake failure before HTTP write must be ErrRefreshPreSend")
}

func TestDoOpenAIRefreshRequest_NotPreSendAfterHTTPWriteEntered(t *testing.T) {
	// Server accepts HTTP request bytes, then hijacks and abruptly closes without writing response.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL, strings.NewReader("grant_type=refresh_token"))
	require.NoError(t, err)

	_, err = doOpenAIRefreshRequest(req, "", 5*time.Second)
	require.Error(t, err)
	require.False(t, errors.Is(err, service.ErrRefreshPreSend), "EOF after HTTP request was written must NEVER be classified as ErrRefreshPreSend")
}

func TestDoOpenAIRefreshRequest_NoRedirectReplayAndHTTP1Only(t *testing.T) {
	var hits atomic.Int32
	var seenProto atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seenProto.Store(r.Proto)
		w.Header().Set("Location", "/second")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/first", strings.NewReader("grant_type=refresh_token"))
	require.NoError(t, err)

	resp, err := doOpenAIRefreshRequest(req, "", 5*time.Second)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	require.Equal(t, int32(1), hits.Load(), "307 redirect must NOT replay POST body")
	require.Equal(t, "HTTP/1.1", seenProto.Load())
}

func TestDoOpenAIRefreshRequest_StrictDataPlaneBlocksDirect(t *testing.T) {
	t.Setenv(service.EnvEdgeDataPlaneStrict, "true")

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("grant_type=refresh_token"))
	require.NoError(t, err)

	_, err = doOpenAIRefreshRequest(req, "", 5*time.Second)
	require.Error(t, err)
	require.ErrorIs(t, err, service.ErrCentralDirectEgressBlocked)
	require.ErrorIs(t, err, service.ErrRefreshPreSend)
}

func TestGetSharedReqClient_StrictDataPlaneBlocksBeforeCache(t *testing.T) {
	sharedReqClients = sync.Map{}

	// Warm direct client cache while strict mode is off.
	t.Setenv(service.EnvEdgeDataPlaneStrict, "")
	client, err := getSharedReqClient(reqClientOptions{Timeout: 5 * time.Second})
	require.NoError(t, err)
	require.NotNil(t, client)

	// Enabling strict mode must fail closed BEFORE cache lookup!
	t.Setenv(service.EnvEdgeDataPlaneStrict, "true")
	_, err = getSharedReqClient(reqClientOptions{Timeout: 5 * time.Second})
	require.ErrorIs(t, err, service.ErrCentralDirectEgressBlocked)
}

func TestCreatePrivacyReqClient_ChromeUTLSAndTLSNoTickets(t *testing.T) {
	sharedReqClients = sync.Map{}
	t.Setenv(service.EnvEdgeDataPlaneStrict, "")

	client, err := CreatePrivacyReqClient("http://proxy.local:8080")
	require.NoError(t, err)
	require.NotNil(t, client)

	// Consistent Chrome UA (not Firefox) and English Accept-Language (not imroc's zh-CN default).
	require.Contains(t, client.Headers.Get("User-Agent"), "Chrome/")
	require.NotContains(t, client.Headers.Get("User-Agent"), "Firefox/")
	require.Equal(t, "en-US,en;q=0.9", client.Headers.Get("Accept-Language"))
	require.Empty(t, client.Headers.Get("Upgrade-Insecure-Requests"))
	require.Empty(t, client.Headers.Get("Sec-Fetch-User"))

	tlsCfg := client.GetTLSClientConfig()
	require.NotNil(t, tlsCfg)
	require.True(t, tlsCfg.SessionTicketsDisabled)
	require.Nil(t, tlsCfg.ClientSessionCache)
}

func TestOpenAIOAuthRefresh_429ReturnsCooldownAndPreservesPreSendCause(t *testing.T) {
	// 1. HTTP 429 with Retry-After -> *service.RefreshCooldownError
	srv429 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
	}))
	defer srv429.Close()

	svc := &openaiOAuthService{tokenURL: srv429.URL}
	_, err := svc.RefreshToken(context.Background(), "rt-1", "")
	require.Error(t, err)
	var cooldownErr *service.RefreshCooldownError
	require.ErrorAs(t, err, &cooldownErr)
	require.Equal(t, 45*time.Second, cooldownErr.RetryAfter)

	// 2. Empty access_token or non-positive expires_in -> error
	srvBadPayload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"","expires_in":3600}`)
	}))
	defer srvBadPayload.Close()

	svcBad := &openaiOAuthService{tokenURL: srvBadPayload.URL}
	_, err = svcBad.RefreshToken(context.Background(), "rt-1", "")
	require.Error(t, err)

	// 3. Dial failure preserves service.ErrRefreshPreSend through infraerrors cause chain!
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	svcDead := &openaiOAuthService{tokenURL: deadURL}
	_, err = svcDead.RefreshToken(context.Background(), "rt-1", "")
	require.Error(t, err)
	require.ErrorIs(t, err, service.ErrRefreshPreSend)
}
