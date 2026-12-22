package repository

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/jk-zhang-meta/berth/internal/pkg/claude"
	"github.com/jk-zhang-meta/berth/internal/pkg/httpwire"
	"github.com/jk-zhang-meta/berth/internal/pkg/oauth"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

type capturedRawHTTPReq struct {
	method      string
	target      string
	headerNames []string
	headers     http.Header
	body        []byte
	alpn        string
}

func generateTestTLSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	cert := srv.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	srv.Close()
	return cert, pool
}

func startRawTLSHTTPServer(
	t *testing.T,
	tlsCert tls.Certificate,
	handle func(req capturedRawHTTPReq, conn net.Conn),
) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)

	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h2", "http/1.1"},
	})

	go func() {
		for {
			c, acceptErr := tlsLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(tc)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				parts := strings.Fields(strings.TrimSpace(reqLine))
				if len(parts) < 2 {
					return
				}
				var names []string
				hdrs := make(http.Header)
				var contentLen int
				for {
					line, rErr := br.ReadString('\n')
					if rErr != nil || line == "\r\n" {
						break
					}
					trimmed := strings.TrimSuffix(line, "\r\n")
					name, val, ok := strings.Cut(trimmed, ":")
					if !ok {
						continue
					}
					val = strings.TrimSpace(val)
					names = append(names, name)
					hdrs.Add(name, val)
					if strings.EqualFold(name, "Content-Length") {
						_, _ = fmt.Sscanf(val, "%d", &contentLen)
					}
				}
				var body []byte
				if contentLen > 0 {
					body = make([]byte, contentLen)
					if _, err := io.ReadFull(br, body); err != nil {
						return
					}
				}
				handle(capturedRawHTTPReq{
					method:      parts[0],
					target:      parts[1],
					headerNames: names,
					headers:     hdrs,
					body:        body,
					alpn:        tc.ConnectionState().NegotiatedProtocol,
				}, tc)
			}(c)
		}
	}()

	return ln.Addr().String(), func() { _ = tlsLn.Close() }
}

func TestClaudeOAuthTransport_ExactBun15WireHeadersJSONOrderAndCompanions(t *testing.T) {
	tlsCert, rootPool := generateTestTLSCert(t)

	var (
		mu       sync.Mutex
		captured []capturedRawHTTPReq
	)
	addr, closeSrv := startRawTLSHTTPServer(t, tlsCert, func(req capturedRawHTTPReq, conn net.Conn) {
		mu.Lock()
		captured = append(captured, req)
		mu.Unlock()

		var respBody string
		switch req.target {
		case "/v1/oauth/token":
			respBody = `{"access_token":"at-bun15","token_type":"Bearer","expires_in":28800,"refresh_token":"rt-bun15","scope":"user:profile user:inference"}`
		case "/api/oauth/profile":
			respBody = `{"account":{"uuid":"acc-prof-1","email":"prof@example.com"},"organization":{"uuid":"org-prof-1"}}`
		case "/api/oauth/claude_cli/roles":
			respBody = `{"roles":["claude_code"]}`
		default:
			_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(respBody), respBody)
	})
	defer closeSrv()

	svc := NewClaudeOAuthClient().(*claudeOAuthService)
	svc.tokenURL = "https://" + addr + "/v1/oauth/token"
	svc.companionBaseURL = "https://" + addr
	svc.oauthTransportFactory = func(opts claudeOAuthTransportOptions) (http.RoundTripper, error) {
		opts.RootCAs = rootPool
		return newClaudeOAuthRoundTripper(opts)
	}

	// 1. ExchangeCodeForToken: verifies Bun 1.5.0 no-ALPN, exact 7-header order, exact JSON key order,
	//    and post-login companion GETs (/api/oauth/profile + /api/oauth/claude_cli/roles).
	tok, err := svc.ExchangeCodeForToken(context.Background(), "AUTH123#STATE456", "verifier-xyz", "STATE456", "", false)
	require.NoError(t, err)
	require.Equal(t, "at-bun15", tok.AccessToken)
	require.Equal(t, "rt-bun15", tok.RefreshToken)
	require.NotNil(t, tok.Account)
	require.Equal(t, "acc-prof-1", tok.Account.UUID)
	require.Equal(t, "prof@example.com", tok.Account.EmailAddress)
	require.NotNil(t, tok.Organization)
	require.Equal(t, "org-prof-1", tok.Organization.UUID)

	mu.Lock()
	require.Len(t, captured, 3)
	exchangeReq := captured[0]
	profileReq := captured[1]
	rolesReq := captured[2]
	mu.Unlock()

	require.Equal(t, "", exchangeReq.alpn, "Claude OAuth must not advertise ALPN")
	require.Equal(t, http.MethodPost, exchangeReq.method)
	require.Equal(t, httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun), exchangeReq.headerNames)
	require.Equal(t, "axios/1.15.2", exchangeReq.headers.Get("User-Agent"))
	require.Equal(t, "gzip, compress, deflate, br", exchangeReq.headers.Get("Accept-Encoding"))
	require.Equal(t, "close", exchangeReq.headers.Get("Connection"))

	wantExchangeJSON := fmt.Sprintf(
		`{"grant_type":"authorization_code","code":"AUTH123","redirect_uri":%q,"client_id":%q,"code_verifier":"verifier-xyz","state":"STATE456"}`,
		oauth.RedirectURI, oauth.ClientID,
	)
	require.Equal(t, wantExchangeJSON, string(exchangeReq.body))

	wantCompanionUA := claude.OAuthCompanionUserAgent()

	require.Equal(t, "", profileReq.alpn)
	require.Equal(t, http.MethodGet, profileReq.method)
	require.Equal(t, "/api/oauth/profile", profileReq.target)
	require.Equal(t, httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthProfileGet), profileReq.headerNames, "profile header order")
	require.Equal(t, "Bearer at-bun15", profileReq.headers.Get("Authorization"))
	require.Equal(t, "application/json", profileReq.headers.Get("Content-Type"))
	require.Equal(t, "no-cache", profileReq.headers.Get("Cache-Control"))
	require.Equal(t, wantCompanionUA, profileReq.headers.Get("User-Agent"))
	require.Empty(t, profileReq.headers.Get("Accept-Language"))

	require.Equal(t, "", rolesReq.alpn)
	require.Equal(t, http.MethodGet, rolesReq.method)
	require.Equal(t, "/api/oauth/claude_cli/roles", rolesReq.target)
	require.Equal(t, []string{"Accept", "Authorization", "User-Agent", "Accept-Encoding", "Host", "Connection"}, rolesReq.headerNames, "roles header order omits Content-Type and Cache-Control")
	require.Equal(t, "Bearer at-bun15", rolesReq.headers.Get("Authorization"))
	require.Empty(t, rolesReq.headers.Get("Content-Type"))
	require.Empty(t, rolesReq.headers.Get("Cache-Control"))
	require.Equal(t, wantCompanionUA, rolesReq.headers.Get("User-Agent"))
	require.Empty(t, rolesReq.headers.Get("Accept-Language"))

	// 2. RefreshToken: verifies exact 7-header wire order and explicit refresh scope (oauth.ScopeAPI).
	mu.Lock()
	captured = nil
	mu.Unlock()

	refreshed, err := svc.RefreshToken(context.Background(), "rt-old-1", "")
	require.NoError(t, err)
	require.Equal(t, "at-bun15", refreshed.AccessToken)

	mu.Lock()
	require.Len(t, captured, 1)
	refreshReq := captured[0]
	mu.Unlock()

	require.Equal(t, "", refreshReq.alpn)
	require.Equal(t, httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun), refreshReq.headerNames)
	wantRefreshJSON := fmt.Sprintf(
		`{"grant_type":"refresh_token","refresh_token":"rt-old-1","client_id":%q,"scope":%q}`,
		oauth.ClientID, oauth.ScopeAPI,
	)
	require.Equal(t, wantRefreshJSON, string(refreshReq.body))

	// 3. Setup-token exchange omits expires_in (upstream Sub2API contract 5bd9368ab) and skips companion GETs.
	mu.Lock()
	captured = nil
	mu.Unlock()

	setupTok, err := svc.ExchangeCodeForToken(context.Background(), "SETUP123#ST9", "verifier-setup", "ST9", "", true)
	require.NoError(t, err)
	require.Equal(t, "at-bun15", setupTok.AccessToken)

	mu.Lock()
	require.Len(t, captured, 1, "setup-token exchange must not fire profile/roles companion GETs")
	setupReq := captured[0]
	mu.Unlock()
	wantSetupJSON := fmt.Sprintf(
		`{"grant_type":"authorization_code","code":"SETUP123","redirect_uri":%q,"client_id":%q,"code_verifier":"verifier-setup","state":"ST9"}`,
		oauth.RedirectURI, oauth.ClientID,
	)
	require.Equal(t, wantSetupJSON, string(setupReq.body))

	// 4. RefreshToken honors per-account scope from context (e.g. setup-token user:inference).
	mu.Lock()
	captured = nil
	mu.Unlock()

	scopedCtx := service.WithClaudeRefreshScope(context.Background(), oauth.ScopeInference)
	_, err = svc.RefreshToken(scopedCtx, "rt-setup-1", "")
	require.NoError(t, err)
	mu.Lock()
	require.Len(t, captured, 1)
	scopedRefreshReq := captured[0]
	mu.Unlock()
	wantScopedRefreshJSON := fmt.Sprintf(
		`{"grant_type":"refresh_token","refresh_token":"rt-setup-1","client_id":%q,"scope":%q}`,
		oauth.ClientID, oauth.ScopeInference,
	)
	require.Equal(t, wantScopedRefreshJSON, string(scopedRefreshReq.body))
}

func TestClaudeOAuthTransport_RefreshInvalidScopeSingleFallbackAndNoRetryOnHold(t *testing.T) {
	t.Run("retries_once_without_optional_scopes_on_400_invalid_scope", func(t *testing.T) {
		var seenScopes []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Scope string `json:"scope"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenScopes = append(seenScopes, body.Scope)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(body.Scope, "user:plugins") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_scope","error_description":"Unknown scope user:plugins"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(oauth.TokenResponse{
				AccessToken:  "at-core-ok",
				RefreshToken: "rt-core-ok",
				ExpiresIn:    28800,
				Scope:        body.Scope,
			})
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		tok, err := svc.RefreshToken(context.Background(), "rt-legacy", "")
		require.NoError(t, err)
		require.Equal(t, "at-core-ok", tok.AccessToken)
		require.Equal(t, []string{oauth.ScopeAPI, oauth.ScopeAPICore}, seenScopes)
	})

	t.Run("never_retries_on_account_on_hold", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"account_on_hold"}`)
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt-held", "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "account_on_hold")
		require.Equal(t, int32(1), hits.Load())
	})
}

func TestClaudeOAuthTransport_PQFallbackToClassicAndZeroBytePreSendBoundary(t *testing.T) {
	tlsCert, rootPool := generateTestTLSCert(t)

	// Server simulates an intermediary middlebox that drops large (>1000B) PQ ClientHellos
	// with EOF, but allows compact (<512B) classic ClientHellos through.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	var pqDrops atomic.Int32
	var classicAccepts atomic.Int32

	go func() {
		for {
			rawConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				var hdr [5]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				body := make([]byte, recLen)
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				if len(body)+5 > 1000 {
					// Simulate proxy dropping PQ ClientHello with EOF before any HTTP byte.
					pqDrops.Add(1)
					return
				}
				classicAccepts.Add(1)
				fullRecord := append(hdr[:], body...)
				replay := &testPrefixConn{Conn: conn, prefix: fullRecord}
				srvTLS := tls.Server(replay, &tls.Config{
					Certificates: []tls.Certificate{tlsCert},
					NextProtos:   []string{"http/1.1"},
				})
				if err := srvTLS.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(srvTLS)
				for {
					line, rErr := br.ReadString('\n')
					if rErr != nil || line == "\r\n" {
						break
					}
				}
				resp := `{"access_token":"at-classic","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-classic"}`
				_, _ = fmt.Fprintf(srvTLS, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(resp), resp)
			}(rawConn)
		}
	}()

	var fallbackCalled atomic.Int32
	svc := NewClaudeOAuthClient().(*claudeOAuthService)
	svc.tokenURL = "https://" + ln.Addr().String() + "/v1/oauth/token"
	svc.oauthTransportFactory = func(opts claudeOAuthTransportOptions) (http.RoundTripper, error) {
		opts.RootCAs = rootPool
		opts.onHandshakeFallback = func(_ error) { fallbackCalled.Add(1) }
		return newClaudeOAuthRoundTripper(opts)
	}

	tok, err := svc.RefreshToken(context.Background(), "rt-1", "")
	require.NoError(t, err)
	require.Equal(t, "at-classic", tok.AccessToken)
	require.Equal(t, int32(1), pqDrops.Load(), "first attempt must send PQ ClientHello")
	require.Equal(t, int32(1), fallbackCalled.Load(), "must fall back once to classic")
	require.Equal(t, int32(1), classicAccepts.Load(), "second attempt must send compact classic ClientHello")
}

func TestClaudeOAuthTransport_PreSendVsPostWriteErrorClassification(t *testing.T) {
	tlsCert, rootPool := generateTestTLSCert(t)

	// 1. Both PQ and Classic TLS handshakes drop before any HTTP byte -> MUST wrap ErrRefreshPreSend.
	dropLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = dropLn.Close() }()
	go func() {
		for {
			c, aErr := dropLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	svcPre := NewClaudeOAuthClient().(*claudeOAuthService)
	svcPre.tokenURL = "https://" + dropLn.Addr().String() + "/v1/oauth/token"
	svcPre.oauthTransportFactory = func(opts claudeOAuthTransportOptions) (http.RoundTripper, error) {
		opts.RootCAs = rootPool
		return newClaudeOAuthRoundTripper(opts)
	}
	_, err = svcPre.RefreshToken(context.Background(), "rt-1", "")
	require.Error(t, err)
	require.True(t, errors.Is(err, service.ErrRefreshPreSend), "pre-write TLS failure must wrap ErrRefreshPreSend, got: %v", err)

	// 2. TLS handshake succeeds, server reads HTTP request bytes, then drops with EOF ->
	//    MUST NOT wrap ErrRefreshPreSend (single-use refresh token may already be rotated!).
	postAddr, closePost := startRawTLSHTTPServer(t, tlsCert, func(_ capturedRawHTTPReq, conn net.Conn) {
		// Close immediately after reading request without sending a response.
		_ = conn.Close()
	})
	defer closePost()

	svcPost := NewClaudeOAuthClient().(*claudeOAuthService)
	svcPost.tokenURL = "https://" + postAddr + "/v1/oauth/token"
	svcPost.oauthTransportFactory = func(opts claudeOAuthTransportOptions) (http.RoundTripper, error) {
		opts.RootCAs = rootPool
		return newClaudeOAuthRoundTripper(opts)
	}
	_, err = svcPost.RefreshToken(context.Background(), "rt-2", "")
	require.Error(t, err)
	require.False(t, errors.Is(err, service.ErrRefreshPreSend), "post-write EOF MUST NEVER wrap ErrRefreshPreSend, got: %v", err)
}

func TestClaudeOAuthTransport_Decompression429RedirectsEmptyTokenAndStrictMode(t *testing.T) {
	payload := `{"access_token":"at-comp","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-comp"}`

	compress := func(t *testing.T, enc string, in []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		switch enc {
		case "gzip":
			w := gzip.NewWriter(&buf)
			_, err := w.Write(in)
			require.NoError(t, err)
			require.NoError(t, w.Close())
		case "br":
			w := brotli.NewWriter(&buf)
			_, err := w.Write(in)
			require.NoError(t, err)
			require.NoError(t, w.Close())
		case "deflate-zlib":
			w := zlib.NewWriter(&buf)
			_, err := w.Write(in)
			require.NoError(t, err)
			require.NoError(t, w.Close())
		case "deflate-raw":
			w, err := flate.NewWriter(&buf, flate.DefaultCompression)
			require.NoError(t, err)
			_, err = w.Write(in)
			require.NoError(t, err)
			require.NoError(t, w.Close())
		default:
			t.Fatalf("unknown encoding %s", enc)
		}
		return buf.Bytes()
	}

	for _, tc := range []struct {
		name      string
		encHeader string
		mode      string
	}{
		{"gzip", "gzip", "gzip"},
		{"brotli", "br", "br"},
		{"deflate_zlib", "deflate", "deflate-zlib"},
		{"deflate_raw", "deflate", "deflate-raw"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded := compress(t, tc.mode, []byte(payload))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", tc.encHeader)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encoded)
			}))
			defer srv.Close()

			svc := NewClaudeOAuthClient().(*claudeOAuthService)
			svc.tokenURL = srv.URL + "/v1/oauth/token"
			tok, err := svc.RefreshToken(context.Background(), "rt", "")
			require.NoError(t, err)
			require.Equal(t, "at-comp", tok.AccessToken)
		})
	}

	t.Run("429_returns_RefreshCooldownError", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt", "")
		require.Error(t, err)
		var cooldownErr *service.RefreshCooldownError
		require.True(t, errors.As(err, &cooldownErr), "HTTP 429 must return *service.RefreshCooldownError, got %T: %v", err, err)
		require.Equal(t, 45*time.Second, cooldownErr.RetryAfter)
	})

	t.Run("redirects_are_not_followed", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, "/followed", http.StatusFound)
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt", "")
		require.Error(t, err)
		require.Equal(t, int32(1), hits.Load(), "OAuth client must never follow redirects")
	})

	t.Run("empty_access_token_rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"","expires_in":3600}`))
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt", "")
		require.ErrorContains(t, err, "empty access_token")
	})

	t.Run("oversized_body_capped_at_1MiB", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), claudeOAuthMaxResponseBytes+1024)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(big)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(big)
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt", "")
		require.Error(t, err)
		require.ErrorIs(t, err, errClaudeOAuthBodyTooLarge)
	})

	t.Run("oversized_gzip_zip_bomb_capped_at_1MiB", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), claudeOAuthMaxResponseBytes+4096)
		encoded := compress(t, "gzip", big)
		require.Less(t, len(encoded), 16*1024, "compressed payload should be small")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(encoded)
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt", "")
		require.Error(t, err)
		require.ErrorIs(t, err, errClaudeOAuthBodyTooLarge)
	})

	t.Run("companion_probe_failures_never_fail_login", func(t *testing.T) {
		var profileHits, rolesHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/oauth/token":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(oauth.TokenResponse{
					AccessToken:  "at-ok",
					RefreshToken: "rt-ok",
					ExpiresIn:    3600,
				})
			case "/api/oauth/profile":
				profileHits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
			case "/api/oauth/claude_cli/roles":
				rolesHits.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		defer srv.Close()

		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = srv.URL + "/v1/oauth/token"
		svc.companionBaseURL = srv.URL
		tok, err := svc.ExchangeCodeForToken(context.Background(), "code#st", "ver", "st", "", false)
		require.NoError(t, err)
		require.Equal(t, "at-ok", tok.AccessToken)
		require.Equal(t, int32(1), profileHits.Load())
		require.Equal(t, int32(1), rolesHits.Load())
	})

	t.Run("strict_edge_data_plane_blocks_direct_egress", func(t *testing.T) {
		t.Setenv(service.EnvEdgeDataPlaneStrict, "true")
		svc := NewClaudeOAuthClient().(*claudeOAuthService)
		svc.tokenURL = "https://platform.claude.com/v1/oauth/token"
		_, err := svc.RefreshToken(context.Background(), "rt", "")
		require.Error(t, err)
		require.ErrorIs(t, err, service.ErrCentralDirectEgressBlocked)
		require.ErrorIs(t, err, service.ErrRefreshPreSend)
	})
}

func TestClaudeOAuthTransport_HTTPConnectProxyAndEdgeRouting(t *testing.T) {
	tlsCert, rootPool := generateTestTLSCert(t)

	var (
		targetMu   sync.Mutex
		targetReqs []capturedRawHTTPReq
	)
	targetAddr, closeTarget := startRawTLSHTTPServer(t, tlsCert, func(req capturedRawHTTPReq, conn net.Conn) {
		targetMu.Lock()
		targetReqs = append(targetReqs, req)
		targetMu.Unlock()
		resp := `{"access_token":"at-via-proxy","token_type":"Bearer","expires_in":3600}`
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(resp), resp)
	})
	defer closeTarget()

	var connectHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		connectHits.Add(1)
		dst, err := net.DialTimeout("tcp4", r.Host, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj := w.(http.Hijacker)
		clientConn, bufRW, err := hj.Hijack()
		if err != nil {
			_ = dst.Close()
			return
		}
		_, _ = bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = bufRW.Flush()
		go func() {
			defer func() { _ = dst.Close() }()
			defer func() { _ = clientConn.Close() }()
			_, _ = io.Copy(dst, bufRW)
		}()
		go func() {
			defer func() { _ = clientConn.Close() }()
			defer func() { _ = dst.Close() }()
			_, _ = io.Copy(clientConn, dst)
		}()
	}))
	defer proxySrv.Close()

	svc := NewClaudeOAuthClient().(*claudeOAuthService)
	svc.tokenURL = "https://" + targetAddr + "/v1/oauth/token"
	svc.oauthTransportFactory = func(opts claudeOAuthTransportOptions) (http.RoundTripper, error) {
		opts.RootCAs = rootPool
		return newClaudeOAuthRoundTripper(opts)
	}

	tok, err := svc.RefreshToken(context.Background(), "rt-proxy", proxySrv.URL)
	require.NoError(t, err)
	require.Equal(t, "at-via-proxy", tok.AccessToken)
	require.Equal(t, int32(1), connectHits.Load(), "https request with http proxy must tunnel through CONNECT")

	targetMu.Lock()
	require.Len(t, targetReqs, 1)
	require.Equal(t, "", targetReqs[0].alpn, "proxied request must still use Bun 1.5.0 no-ALPN uTLS")
	require.Equal(t, httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun), targetReqs[0].headerNames)
	targetMu.Unlock()

	// Verify *.edge.internal selects edge round-tripper and sets Bun 1.5.0 no-ALPN profile + header order
	// while preserving accountID attached via service.WithEdgeOAuthAccountID.
	rt, err := newClaudeOAuthRoundTripper(claudeOAuthTransportOptions{
		ProxyURL:    "http://node-42.edge.internal:1080",
		HeaderOrder: httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun),
	})
	require.NoError(t, err)
	edgeRT, ok := rt.(*claudeOAuthEdgeRoundTripper)
	require.True(t, ok, "expected *claudeOAuthEdgeRoundTripper for *.edge.internal")
	require.Equal(t, httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun), edgeRT.headerOrder)

	var (
		gotProfile     string
		gotHeaderOrder []string
		gotAccountID   int64
		gotGetBodyNil  bool
	)
	edgeRT.inner = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotProfile, gotHeaderOrder = service.EdgeOAuthRequestProfileFromContext(r.Context())
		gotAccountID = service.EdgeOAuthAccountIDFromContext(r.Context())
		gotGetBodyNil = r.GetBody == nil
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"at-edge"}`)),
		}, nil
	})
	req, err := http.NewRequestWithContext(
		service.WithEdgeOAuthAccountID(context.Background(), 99),
		http.MethodPost,
		"https://platform.claude.com/v1/oauth/token",
		strings.NewReader(`{}`),
	)
	require.NoError(t, err)
	resp, err := edgeRT.RoundTrip(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, service.EdgeOAuthTLSProfileClaudeH1NoALPN, gotProfile)
	require.Equal(t, httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun), gotHeaderOrder)
	require.Equal(t, int64(99), gotAccountID)
	require.True(t, gotGetBodyNil)
}

type stubClaudeOAuthClientForService struct {
	exchangeFn func(ctx context.Context, code, codeVerifier, state, proxyURL string, isSetupToken bool) (*oauth.TokenResponse, error)
	refreshFn  func(ctx context.Context, refreshToken, proxyURL string) (*oauth.TokenResponse, error)
}

func (s *stubClaudeOAuthClientForService) GetOrganizationUUID(context.Context, string, string) (string, error) {
	return "", errors.New("not implemented")
}
func (s *stubClaudeOAuthClientForService) GetAuthorizationCode(context.Context, string, string, string, string, string, string) (string, error) {
	return "", errors.New("not implemented")
}
func (s *stubClaudeOAuthClientForService) ExchangeCodeForToken(ctx context.Context, code, codeVerifier, state, proxyURL string, isSetupToken bool) (*oauth.TokenResponse, error) {
	return s.exchangeFn(ctx, code, codeVerifier, state, proxyURL, isSetupToken)
}
func (s *stubClaudeOAuthClientForService) RefreshToken(ctx context.Context, refreshToken, proxyURL string) (*oauth.TokenResponse, error) {
	return s.refreshFn(ctx, refreshToken, proxyURL)
}

func TestClaudeOAuthService_HardeningStateReplayAndEdgeAccountID(t *testing.T) {
	var (
		exchangeCalls atomic.Int32
		refreshAcctID atomic.Int64
	)
	stub := &stubClaudeOAuthClientForService{
		exchangeFn: func(ctx context.Context, code, codeVerifier, state, proxyURL string, isSetupToken bool) (*oauth.TokenResponse, error) {
			exchangeCalls.Add(1)
			time.Sleep(15 * time.Millisecond)
			return &oauth.TokenResponse{
				AccessToken: "at-once",
				TokenType:   "Bearer",
				ExpiresIn:   3600,
			}, nil
		},
		refreshFn: func(ctx context.Context, refreshToken, proxyURL string) (*oauth.TokenResponse, error) {
			refreshAcctID.Store(service.EdgeOAuthAccountIDFromContext(ctx))
			return &oauth.TokenResponse{
				AccessToken: "at-refreshed",
				TokenType:   "Bearer",
				ExpiresIn:   3600,
			}, nil
		},
	}

	svc := service.NewOAuthService(nil, stub)
	defer svc.Stop()

	res, err := svc.GenerateAuthURL(context.Background(), nil)
	require.NoError(t, err)

	// Extract state from generated AuthURL.
	parsedIdx := strings.Index(res.AuthURL, "&state=")
	require.Greater(t, parsedIdx, 0)
	validState := res.AuthURL[parsedIdx+len("&state="):]

	// 1. Empty trailing "#" fragment MUST be rejected without consuming the session.
	_, err = svc.ExchangeCode(context.Background(), &service.ExchangeCodeInput{
		SessionID: res.SessionID,
		Code:      "auth-code#",
	})
	require.ErrorContains(t, err, "state mismatch")

	// 2. Wrong embedded "#state" and wrong explicit State MUST be rejected without consuming session.
	_, err = svc.ExchangeCode(context.Background(), &service.ExchangeCodeInput{
		SessionID: res.SessionID,
		Code:      "auth-code#wrong-state",
	})
	require.ErrorContains(t, err, "state mismatch")

	_, err = svc.ExchangeCode(context.Background(), &service.ExchangeCodeInput{
		SessionID: res.SessionID,
		Code:      "auth-code",
		State:     "wrong-state",
	})
	require.ErrorContains(t, err, "state mismatch")
	require.Equal(t, int32(0), exchangeCalls.Load())

	// 3. Concurrent ExchangeCode replay: 16 parallel calls with valid code#state -> EXACTLY ONE succeeds.
	var (
		wg        sync.WaitGroup
		successes atomic.Int32
	)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, exErr := svc.ExchangeCode(context.Background(), &service.ExchangeCodeInput{
				SessionID: res.SessionID,
				Code:      "auth-code#" + validState,
			})
			if exErr == nil && tok != nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), successes.Load(), "exactly one concurrent ExchangeCode must succeed")
	require.Equal(t, int32(1), exchangeCalls.Load(), "upstream ExchangeCodeForToken must be invoked at most once")

	// 4. RefreshAccountToken attaches account.ID onto ctx via WithEdgeOAuthAccountID.
	_, err = svc.RefreshAccountToken(context.Background(), &service.Account{
		ID:          777,
		Credentials: map[string]any{"refresh_token": "rt-777"},
	})
	require.NoError(t, err)
	require.Equal(t, int64(777), refreshAcctID.Load())
}

func TestOAuthSessionStore_TryConsumeAtomicConcurrency(t *testing.T) {
	store := oauth.NewSessionStore()
	defer store.Stop()

	store.Set("sess-1", &oauth.OAuthSession{
		State:        "state-1",
		CodeVerifier: "verifier-1",
		Scope:        oauth.ScopeOAuth,
		CreatedAt:    time.Now(),
	})

	// Failing validator must NOT consume session.
	s, ok, err := store.TryConsumeIf("sess-1", func(_ *oauth.OAuthSession) error {
		return errors.New("bad state")
	})
	require.Nil(t, s)
	require.True(t, ok)
	require.ErrorContains(t, err, "bad state")

	// 32 concurrent TryConsume calls: exactly ONE must win.
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sess, consumed := store.TryConsume("sess-1"); consumed && sess != nil {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), winners.Load(), "TryConsume must grant session to at most one concurrent caller")
}

type testPrefixConn struct {
	net.Conn
	prefix []byte
}

func (c *testPrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
