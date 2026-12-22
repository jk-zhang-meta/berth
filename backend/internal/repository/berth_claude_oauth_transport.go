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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/jk-zhang-meta/berth/internal/pkg/cage"
	"github.com/jk-zhang-meta/berth/internal/pkg/claude"
	"github.com/jk-zhang-meta/berth/internal/pkg/httpwire"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyurl"
	"github.com/jk-zhang-meta/berth/internal/service"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"
)

const (
	claudeOAuthMaxResponseBytes = 1 << 20 // 1 MiB cap for raw & decompressed OAuth control-plane bodies
	claudeOAuthDialTimeout      = 10 * time.Second
	claudeOAuthHandshakeTimeout = 10 * time.Second
	claudeOAuthRequestTimeout   = 35 * time.Second
	claudeOAuthCompanionTimeout = 5 * time.Second

	claudeOAuthUserAgent      = "axios/1.15.2"
	claudeOAuthAcceptHeader   = "application/json, text/plain, */*"
	claudeOAuthAcceptEncoding = "gzip, compress, deflate, br"
	claudeOAuthAPIBaseURL     = "https://api.anthropic.com"
)

type claudeOAuthTransportOptions struct {
	ProxyURL            string
	HeaderOrder         []string
	SessionCache        utls.ClientSessionCache
	RootCAs             *x509.CertPool
	ProxyTLSConfig      *tls.Config
	InsecureSkipVerify  bool
	DialTimeout         time.Duration
	HandshakeTimeout    time.Duration
	onHandshakeFallback func(pqErr error)
}

func claudeOAuthNoRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func applyClaudeOAuthAxiosHeaders(req *http.Request) {
	if req == nil {
		return
	}
	req.Header.Set("Accept", claudeOAuthAcceptHeader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", claudeOAuthUserAgent)
	req.Header.Set("Accept-Encoding", claudeOAuthAcceptEncoding)
	req.Header.Set("Connection", "close")
	req.Close = true
	req.GetBody = nil
}

// applyClaudeOAuthCompanionHeaders matches native Claude Code CLI's post-login companion
// GET headers:
//   - Both `/api/oauth/profile` and `/api/oauth/claude_cli/roles` send `User-Agent: claude-code/<ver>`
//     (NOT `axios/1.15.2`).
//   - `/api/oauth/profile` (`includeProfileHeaders == true`) additionally sets `Content-Type: application/json`
//     and `Cache-Control: no-cache`, whereas `/api/oauth/claude_cli/roles` omits both.
func applyClaudeOAuthCompanionHeaders(req *http.Request, accessToken string, includeProfileHeaders bool) {
	if req == nil {
		return
	}
	req.Header.Set("Accept", claudeOAuthAcceptHeader)
	if includeProfileHeaders {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cache-Control", "no-cache")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(accessToken))
	req.Header.Set("User-Agent", claude.OAuthCompanionUserAgent())
	req.Header.Set("Accept-Encoding", claudeOAuthAcceptEncoding)
	req.Header.Set("Connection", "close")
	req.Close = true
	req.GetBody = nil
}

// newClaudeOAuthRoundTripper builds an isolated, non-keepalive HTTP/1.1 transport
// for Claude OAuth control-plane traffic:
//   - `*.edge.internal`: routes through Berth Edge Landing with Bun 1.5.0 no-ALPN TLS profile
//     and exact wire header order attached to request context.
//   - Direct / external proxy (`http`, `https`, `socks5`/`socks5h`): enforces
//     EDGE_DATA_PLANE_STRICT=true fail-closed on empty proxy, uses Bun 1.5.0 PQ uTLS
//     (`PresetClaudeBun15OAuth`) with strictly zero-HTTP-byte fallback to classic curves
//     (`PresetClaudeBun15OAuthClassic`) inside DialTLSContext, wraps post-TLS connections
//     with write-entry tracking + httpwire exact header ordering, and marks ONLY pre-write
//     errors with service.ErrRefreshPreSend.
func newClaudeOAuthRoundTripper(opts claudeOAuthTransportOptions) (http.RoundTripper, error) {
	trimmed, parsedProxy, err := proxyurl.Parse(opts.ProxyURL)
	if err != nil {
		return nil, wrapClaudeOAuthPreSend(err)
	}

	headerOrder := cloneHeaderOrder(opts.HeaderOrder)

	if edgeRT := service.NewEdgeLandingRoundTripper(trimmed); edgeRT != nil {
		return &claudeOAuthEdgeRoundTripper{
			inner:       edgeRT,
			headerOrder: headerOrder,
		}, nil
	}

	if trimmed == "" && strings.EqualFold(strings.TrimSpace(os.Getenv(service.EnvEdgeDataPlaneStrict)), "true") {
		return nil, fmt.Errorf("%w: %w", service.ErrRefreshPreSend, service.ErrCentralDirectEgressBlocked)
	}

	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = claudeOAuthDialTimeout
	}
	handshakeTimeout := opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = claudeOAuthHandshakeTimeout
	}

	return &claudeOAuthDirectRoundTripper{
		parsedProxy:         parsedProxy,
		headerOrder:         headerOrder,
		sessionCache:        opts.SessionCache,
		rootCAs:             opts.RootCAs,
		proxyTLSConfig:      opts.ProxyTLSConfig,
		insecureSkipVerify:  opts.InsecureSkipVerify,
		dialTimeout:         dialTimeout,
		handshakeTimeout:    handshakeTimeout,
		onHandshakeFallback: opts.onHandshakeFallback,
	}, nil
}

type claudeOAuthEdgeRoundTripper struct {
	inner       http.RoundTripper
	headerOrder []string
}

func (rt *claudeOAuthEdgeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := service.WithEdgeOAuthRequestProfile(
		req.Context(),
		service.EdgeOAuthTLSProfileClaudeH1NoALPN,
		cloneHeaderOrder(rt.headerOrder),
	)
	reqCopy := req.Clone(ctx)
	reqCopy.GetBody = nil
	reqCopy.Close = true
	return rt.inner.RoundTrip(reqCopy)
}

type claudeOAuthDirectRoundTripper struct {
	parsedProxy         *url.URL
	headerOrder         []string
	sessionCache        utls.ClientSessionCache
	rootCAs             *x509.CertPool
	proxyTLSConfig      *tls.Config
	insecureSkipVerify  bool
	dialTimeout         time.Duration
	handshakeTimeout    time.Duration
	onHandshakeFallback func(pqErr error)
}

// writeEntryTrackingConn records the moment Write is entered BEFORE calling the
// underlying connection's Write. Once writeEntered becomes true, errors MUST NOT
// be classified as service.ErrRefreshPreSend.
type writeEntryTrackingConn struct {
	net.Conn
	writeEntered *atomic.Bool
}

func (c *writeEntryTrackingConn) Write(p []byte) (int, error) {
	if c.writeEntered != nil {
		c.writeEntered.Store(true)
	}
	return c.Conn.Write(p)
}

type closeIdleBody struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (b *closeIdleBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() {
		if b.onClose != nil {
			b.onClose()
		}
	})
	return err
}

func (rt *claudeOAuthDirectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	reqCopy := req.Clone(req.Context())
	reqCopy.GetBody = nil
	reqCopy.Close = true

	var writeEntered atomic.Bool

	tr := &http.Transport{
		DisableKeepAlives:  true,
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rawConn, err := rt.dialPlain(ctx, network, addr)
			if err != nil {
				return nil, wrapClaudeOAuthPreSend(err)
			}
			tracked := &writeEntryTrackingConn{Conn: rawConn, writeEntered: &writeEntered}
			return httpwire.NewOrderedRequestConn(tracked, rt.headerOrder), nil
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			tlsConn, err := rt.dialTLSWithPQFallback(ctx, network, addr)
			if err != nil {
				return nil, wrapClaudeOAuthPreSend(err)
			}
			tracked := &writeEntryTrackingConn{Conn: tlsConn, writeEntered: &writeEntered}
			return httpwire.NewOrderedRequestConn(tracked, rt.headerOrder), nil
		},
	}

	// CRITICAL: Only set tr.Proxy for plain http:// targets. For https:// targets,
	// Go's net/http.Transport skips DialTLSContext whenever Proxy != nil and falls
	// back to stdlib crypto/tls. Our DialTLSContext explicitly handles http://,
	// https://, socks5://, and socks5h:// proxy tunneling before Bun 1.5.0 uTLS.
	if rt.parsedProxy != nil && !strings.EqualFold(reqCopy.URL.Scheme, "https") {
		scheme := strings.ToLower(rt.parsedProxy.Scheme)
		if scheme == "http" || scheme == "https" {
			tr.Proxy = http.ProxyURL(rt.parsedProxy)
		}
	}

	resp, err := tr.RoundTrip(reqCopy)
	if err != nil {
		tr.CloseIdleConnections()
		if writeEntered.Load() {
			return nil, err
		}
		return nil, wrapClaudeOAuthPreSend(err)
	}

	resp.Body = &closeIdleBody{
		ReadCloser: resp.Body,
		onClose:    tr.CloseIdleConnections,
	}
	return resp, nil
}

func (rt *claudeOAuthDirectRoundTripper) dialTLSWithPQFallback(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, errSplit := net.SplitHostPort(addr)
	if errSplit != nil {
		host = addr
	}

	// Attempt 1: Bun 1.5.0 PQ (X25519MLKEM768) no-ALPN ClientHello.
	rawConn, err := rt.dialRaw(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("claude oauth tls: dial upstream: %w", err)
	}

	uConn, pqErr := rt.handshakeUTLS(ctx, rawConn, host, cage.PresetClaudeBun15OAuth)
	if pqErr == nil {
		return uConn, nil
	}
	_ = rawConn.Close()

	if !shouldFallbackPQToClassic(ctx, pqErr) {
		return nil, fmt.Errorf("claude oauth tls: handshake upstream: %w", pqErr)
	}

	// Attempt 2 (strictly before any HTTP request byte has been written):
	// Retry once with classic X25519/P256/P384 curves when an intermediary proxy
	// drops the ~1500B PQ ClientHello with EOF/reset/alert.
	if rt.onHandshakeFallback != nil {
		rt.onHandshakeFallback(pqErr)
	}

	classicRaw, classicDialErr := rt.dialRaw(ctx, network, addr)
	if classicDialErr != nil {
		return nil, fmt.Errorf("claude oauth tls: classic fallback dial (after PQ error: %v): %w", pqErr, classicDialErr)
	}
	classicConn, classicErr := rt.handshakeUTLS(ctx, classicRaw, host, cage.PresetClaudeBun15OAuthClassic)
	if classicErr != nil {
		_ = classicRaw.Close()
		return nil, fmt.Errorf("claude oauth tls: classic fallback handshake (after PQ error: %v): %w", pqErr, classicErr)
	}
	return classicConn, nil
}

func (rt *claudeOAuthDirectRoundTripper) handshakeUTLS(ctx context.Context, rawConn net.Conn, serverName, preset string) (*utls.UConn, error) {
	spec, err := cage.BuildClientHelloSpec(preset)
	if err != nil {
		return nil, fmt.Errorf("build uTLS spec %q: %w", preset, err)
	}

	tlsCfg := &utls.Config{
		ServerName:                         serverName,
		RootCAs:                            rt.rootCAs,
		InsecureSkipVerify:                 rt.insecureSkipVerify,
		ClientSessionCache:                 rt.sessionCache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}

	uConn := utls.UClient(rawConn, tlsCfg, utls.HelloCustom)
	if err := uConn.ApplyPreset(spec); err != nil {
		return nil, fmt.Errorf("apply uTLS preset %q: %w", preset, err)
	}

	hsCtx := ctx
	var cancel context.CancelFunc
	if rt.handshakeTimeout > 0 {
		hsCtx, cancel = context.WithTimeout(ctx, rt.handshakeTimeout)
		defer cancel()
	}
	if err := uConn.HandshakeContext(hsCtx); err != nil {
		return nil, err
	}
	return uConn, nil
}

func shouldFallbackPQToClassic(ctx context.Context, pqErr error) bool {
	if pqErr == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	// Never downgrade PQ on certificate verification errors.
	var (
		unknownAuthErr x509.UnknownAuthorityError
		certInvalidErr x509.CertificateInvalidError
		hostnameErr    x509.HostnameError
		sysRootsErr    x509.SystemRootsError
	)
	if errors.As(pqErr, &unknownAuthErr) ||
		errors.As(pqErr, &certInvalidErr) ||
		errors.As(pqErr, &hostnameErr) ||
		errors.As(pqErr, &sysRootsErr) {
		return false
	}
	return true
}

func (rt *claudeOAuthDirectRoundTripper) dialPlain(ctx context.Context, network, addr string) (net.Conn, error) {
	if rt.parsedProxy != nil {
		scheme := strings.ToLower(rt.parsedProxy.Scheme)
		if scheme == "socks5" || scheme == "socks5h" {
			return rt.dialSOCKS5(ctx, network, addr)
		}
	}
	nd := &net.Dialer{Timeout: rt.dialTimeout, KeepAlive: 30 * time.Second}
	return nd.DialContext(ctx, network, addr)
}

func (rt *claudeOAuthDirectRoundTripper) dialRaw(ctx context.Context, network, addr string) (net.Conn, error) {
	if rt.parsedProxy == nil {
		nd := &net.Dialer{Timeout: rt.dialTimeout, KeepAlive: 30 * time.Second}
		return nd.DialContext(ctx, network, addr)
	}

	scheme := strings.ToLower(rt.parsedProxy.Scheme)
	switch scheme {
	case "http":
		return rt.dialHTTPProxyConnect(ctx, addr, false)
	case "https":
		return rt.dialHTTPProxyConnect(ctx, addr, true)
	case "socks5", "socks5h":
		return rt.dialSOCKS5(ctx, network, addr)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
	}
}

func (rt *claudeOAuthDirectRoundTripper) dialSOCKS5(ctx context.Context, network, addr string) (net.Conn, error) {
	forward := &net.Dialer{Timeout: rt.dialTimeout, KeepAlive: 30 * time.Second}
	dialer, err := proxy.FromURL(rt.parsedProxy, forward)
	if err != nil {
		return nil, fmt.Errorf("create socks5 dialer: %w", err)
	}
	if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
		return ctxDialer.DialContext(ctx, network, addr)
	}
	return dialer.Dial(network, addr)
}

func (rt *claudeOAuthDirectRoundTripper) dialHTTPProxyConnect(ctx context.Context, targetAddr string, useTLS bool) (net.Conn, error) {
	proxyAddr := rt.parsedProxy.Host
	if rt.parsedProxy.Port() == "" {
		if useTLS {
			proxyAddr = net.JoinHostPort(rt.parsedProxy.Hostname(), "443")
		} else {
			proxyAddr = net.JoinHostPort(rt.parsedProxy.Hostname(), "80")
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancel = context.WithTimeout(ctx, rt.dialTimeout)
		defer cancel()
	}

	nd := &net.Dialer{Timeout: rt.dialTimeout, KeepAlive: 30 * time.Second}
	conn, err := nd.DialContext(dialCtx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial http proxy: %w", err)
	}

	if useTLS {
		tlsCfg := &tls.Config{
			ServerName: rt.parsedProxy.Hostname(),
			MinVersion: tls.VersionTLS12,
		}
		if rt.proxyTLSConfig != nil {
			tlsCfg = rt.proxyTLSConfig.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = rt.parsedProxy.Hostname()
			}
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("https proxy TLS handshake failed: %w", err)
		}
		conn = tlsConn
	}

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		if stopCancel() {
			_ = conn.SetDeadline(time.Time{})
		}
	}()

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if rt.parsedProxy.User != nil {
		user := rt.parsedProxy.User.Username()
		pass, _ := rt.parsedProxy.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		connectReq.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	if err := connectReq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write proxy CONNECT: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read proxy CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected with status %s", resp.Status)
	}

	if br.Buffered() > 0 {
		conn = &claudeOAuthBufferedConn{Conn: conn, br: br}
	}
	return conn, nil
}

type claudeOAuthBufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *claudeOAuthBufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func wrapClaudeOAuthPreSend(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, service.ErrRefreshPreSend) {
		return err
	}
	return fmt.Errorf("%w: %w", service.ErrRefreshPreSend, err)
}

func cloneHeaderOrder(order []string) []string {
	if len(order) == 0 {
		return nil
	}
	out := make([]string, len(order))
	copy(out, order)
	return out
}

// readClaudeOAuthResponseBody reads and decompresses an OAuth control-plane response
// body (supporting gzip, deflate [zlib + raw fallback], and br) with a strict maxBytes
// bound on both compressed wire bytes and decompressed output bytes.
func readClaudeOAuthResponseBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = claudeOAuthMaxResponseBytes
	}

	raw, err := readAllBounded(resp.Body, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return raw, nil
	}

	var encodings []string
	for _, hdrVal := range resp.Header.Values("Content-Encoding") {
		for _, part := range strings.Split(hdrVal, ",") {
			enc := strings.ToLower(strings.TrimSpace(part))
			if enc != "" && enc != "identity" {
				encodings = append(encodings, enc)
			}
		}
	}
	if len(encodings) == 0 {
		return raw, nil
	}

	data := raw
	for i := len(encodings) - 1; i >= 0; i-- {
		var decErr error
		data, decErr = decodeClaudeOAuthContentEncoding(encodings[i], data, maxBytes)
		if decErr != nil {
			return nil, decErr
		}
	}
	return data, nil
}

func decodeClaudeOAuthContentEncoding(encoding string, data []byte, maxBytes int64) ([]byte, error) {
	switch encoding {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("init gzip decoder: %w", err)
		}
		defer func() { _ = gr.Close() }()
		return readAllBounded(gr, maxBytes)

	case "br":
		br := brotli.NewReader(bytes.NewReader(data))
		return readAllBounded(br, maxBytes)

	case "deflate":
		// RFC 9110 deflate is zlib-wrapped, with raw DEFLATE fallback for legacy servers.
		zr, zErr := zlib.NewReader(bytes.NewReader(data))
		if zErr == nil {
			defer func() { _ = zr.Close() }()
			out, err := readAllBounded(zr, maxBytes)
			if err == nil {
				return out, nil
			}
			// If bounded limit exceeded, do not fall back to raw flate.
			if errors.Is(err, errClaudeOAuthBodyTooLarge) {
				return nil, err
			}
		}
		fr := flate.NewReader(bytes.NewReader(data))
		defer func() { _ = fr.Close() }()
		return readAllBounded(fr, maxBytes)

	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q", encoding)
	}
}

var errClaudeOAuthBodyTooLarge = errors.New("claude oauth response body exceeds maximum size")

func readAllBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (%d bytes)", errClaudeOAuthBodyTooLarge, maxBytes)
	}
	return data, nil
}
