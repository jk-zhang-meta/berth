package repository

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/proxyurl"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyutil"
	"github.com/jk-zhang-meta/berth/internal/service"
)

func isEdgeDataPlaneStrict() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(service.EnvEdgeDataPlaneStrict)), "true")
}

// openAIRefreshPreSendError marks an error proven to have occurred strictly before
// any HTTP request write was entered on the wire, preserving both the original cause
// and service.ErrRefreshPreSend for errors.Is/errors.As matching.
type openAIRefreshPreSendError struct {
	cause error
}

func (e *openAIRefreshPreSendError) Error() string {
	if e == nil || e.cause == nil {
		return service.ErrRefreshPreSend.Error()
	}
	return e.cause.Error()
}

func (e *openAIRefreshPreSendError) Unwrap() []error {
	if e == nil {
		return nil
	}
	if e.cause == nil {
		return []error{service.ErrRefreshPreSend}
	}
	return []error{e.cause, service.ErrRefreshPreSend}
}

func wrapOpenAIRefreshPreSendError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, service.ErrRefreshPreSend) {
		return err
	}
	return &openAIRefreshPreSendError{cause: err}
}

// openAIRefreshBodyTracker detects whether net/http began reading the POST body.
type openAIRefreshBodyTracker struct {
	body     io.ReadCloser
	readSeen *atomic.Bool
}

func (r *openAIRefreshBodyTracker) Read(p []byte) (int, error) {
	r.readSeen.Store(true)
	return r.body.Read(p)
}

func (r *openAIRefreshBodyTracker) Close() error {
	if r.body == nil {
		return nil
	}
	return r.body.Close()
}

// openAIRefreshWriteTrackingConn wraps a dialed net.Conn and records the exact
// moment net/http enters Write after GotConn (i.e. after any proxy CONNECT/SOCKS5
// and TLS handshake bytes have finished). Once Write is entered after arming,
// the error can NEVER be classified as service.ErrRefreshPreSend because the OS
// socket may have already transmitted single-use refresh token bytes.
type openAIRefreshWriteTrackingConn struct {
	net.Conn
	httpWriteArmed   atomic.Bool
	httpWriteEntered atomic.Bool
	closed           atomic.Bool
}

func (c *openAIRefreshWriteTrackingConn) armHTTPWriteTracking() {
	if c != nil {
		c.httpWriteArmed.Store(true)
	}
}

func (c *openAIRefreshWriteTrackingConn) Write(p []byte) (int, error) {
	if c.httpWriteArmed.Load() {
		c.httpWriteEntered.Store(true)
	}
	return c.Conn.Write(p)
}

func (c *openAIRefreshWriteTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func newIsolatedOpenAIH1Transport(
	parsedProxyURL *url.URL,
	activeConn *atomic.Pointer[openAIRefreshWriteTrackingConn],
) (*http.Transport, error) {
	var http1Only http.Protocols
	http1Only.SetHTTP1(true)

	tr := &http.Transport{
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		Protocols:             &http1Only,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
			ClientSessionCache:     nil,
			NextProtos:             []string{"http/1.1"},
		},
	}

	if parsedProxyURL != nil {
		if err := proxyutil.ConfigureTransportProxy(tr, parsedProxyURL); err != nil {
			return nil, err
		}
	}

	baseDial := tr.DialContext
	if baseDial == nil {
		dialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		baseDial = dialer.DialContext
	}
	if activeConn != nil {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := baseDial(ctx, network, addr)
			if err != nil || conn == nil {
				return conn, err
			}
			tracked := &openAIRefreshWriteTrackingConn{Conn: conn}
			activeConn.Store(tracked)
			return tracked, nil
		}
	}

	return tr, nil
}

// doOpenAIRefreshRequest executes an OpenAI or SIWC refresh_token POST over an isolated,
// non-keepalive HTTP/1.1 transport that forbids body replay and redirect following, and
// tags transport errors with service.ErrRefreshPreSend ONLY when proven to occur before
// HTTP request write is entered.
func doOpenAIRefreshRequest(req *http.Request, proxyURL string, timeout time.Duration) (*http.Response, error) {
	if req == nil {
		return nil, wrapOpenAIRefreshPreSendError(errors.New("nil refresh request"))
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}

	// Never allow net/http to internally rewind/replay a rotating refresh_token POST.
	req.GetBody = nil

	trimmed, parsedProxyURL, err := proxyurl.Parse(proxyURL)
	if err != nil {
		return nil, wrapOpenAIRefreshPreSendError(fmt.Errorf("parse proxy URL: %w", err))
	}

	if edgeRT := service.NewEdgeLandingRoundTripper(trimmed); edgeRT != nil {
		edgeCtx := service.WithEdgeOAuthRequestProfile(req.Context(), service.EdgeOAuthTLSProfileOpenAIH1, nil)
		edgeReq := req.WithContext(edgeCtx)
		edgeReq.GetBody = nil
		client := &http.Client{
			Transport: edgeRT,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		return client.Do(edgeReq)
	}

	if trimmed == "" && isEdgeDataPlaneStrict() {
		return nil, wrapOpenAIRefreshPreSendError(service.ErrCentralDirectEgressBlocked)
	}

	var activeConn atomic.Pointer[openAIRefreshWriteTrackingConn]
	tr, err := newIsolatedOpenAIH1Transport(parsedProxyURL, &activeConn)
	if err != nil {
		return nil, wrapOpenAIRefreshPreSendError(fmt.Errorf("configure isolated refresh transport: %w", err))
	}
	defer tr.CloseIdleConnections()

	var sawConnReady, sawHTTPWrite, sawBodyRead atomic.Bool
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = &openAIRefreshBodyTracker{body: req.Body, readSeen: &sawBodyRead}
	}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			sawConnReady.Store(true)
			if info.Reused {
				// Isolated transport disables keep-alives; treat any unexpected reused conn as fail-closed.
				sawHTTPWrite.Store(true)
				return
			}
			if tracked := activeConn.Load(); tracked != nil {
				tracked.armHTTPWriteTracking()
			}
		},
		WroteHeaderField: func(string, []string) {
			sawHTTPWrite.Store(true)
		},
		WroteHeaders: func() {
			sawHTTPWrite.Store(true)
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			sawHTTPWrite.Store(true)
		},
		GotFirstResponseByte: func() {
			sawHTTPWrite.Store(true)
		},
	}
	tracedReq := req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	tracedReq.GetBody = nil

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, errDo := client.Do(tracedReq)
	if errDo != nil {
		tracked := activeConn.Load()
		if tracked != nil {
			_ = tracked.Close()
		}
		writeEntered := sawHTTPWrite.Load() || sawBodyRead.Load()
		if tracked != nil && tracked.httpWriteEntered.Load() {
			writeEntered = true
		}
		if !writeEntered {
			if !sawConnReady.Load() {
				return nil, wrapOpenAIRefreshPreSendError(errDo)
			}
			if tracked != nil && tracked.httpWriteArmed.Load() && !tracked.httpWriteEntered.Load() {
				return nil, wrapOpenAIRefreshPreSendError(errDo)
			}
		}
		return nil, errDo
	}
	return resp, nil
}

// doOpenAISingleShotRequest executes a non-refresh OpenAI/SIWC OAuth HTTP request
// honoring Edge landing routing, EDGE_DATA_PLANE_STRICT, proxy settings, TLS ticket
// isolation, and no automatic redirect following, without Codex-specific headers.
func doOpenAISingleShotRequest(req *http.Request, proxyURL string, timeout time.Duration) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("nil request")
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	req.GetBody = nil

	trimmed, parsedProxyURL, err := proxyurl.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy URL: %w", err)
	}

	if edgeRT := service.NewEdgeLandingRoundTripper(trimmed); edgeRT != nil {
		edgeCtx := service.WithEdgeOAuthRequestProfile(req.Context(), service.EdgeOAuthTLSProfileOpenAIH1, nil)
		edgeReq := req.WithContext(edgeCtx)
		edgeReq.GetBody = nil
		client := &http.Client{
			Transport: edgeRT,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		return client.Do(edgeReq)
	}

	if trimmed == "" && isEdgeDataPlaneStrict() {
		return nil, service.ErrCentralDirectEgressBlocked
	}

	tr, err := newIsolatedOpenAIH1Transport(parsedProxyURL, nil)
	if err != nil {
		return nil, fmt.Errorf("configure isolated oauth transport: %w", err)
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client.Do(req)
}
