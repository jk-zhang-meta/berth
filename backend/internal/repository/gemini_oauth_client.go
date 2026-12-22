package repository

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/jk-zhang-meta/berth/internal/config"
	"github.com/jk-zhang-meta/berth/internal/pkg/geminicli"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyurl"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyutil"
	"github.com/jk-zhang-meta/berth/internal/service"
)

const geminiOAuthMaxResponseBytes = 2 << 20 // 2 MiB

type geminiOAuthClient struct {
	tokenURL string
	cfg      *config.Config
}

func NewGeminiOAuthClient(cfg *config.Config) service.GeminiOAuthClient {
	return &geminiOAuthClient{
		tokenURL: geminicli.TokenURL,
		cfg:      cfg,
	}
}

func (c *geminiOAuthClient) ExchangeCode(ctx context.Context, oauthType, code, codeVerifier, redirectURI, proxyURL string) (*geminicli.TokenResponse, error) {
	httpClient, cleanup, err := createGeminiOAuthHTTPClient(proxyURL, 60*time.Second)
	if err != nil {
		if errors.Is(err, service.ErrCentralDirectEgressBlocked) {
			return nil, fmt.Errorf("%w: %w", service.ErrRefreshPreSend, err)
		}
		return nil, fmt.Errorf("%w: create HTTP client: %w", service.ErrRefreshPreSend, err)
	}
	defer cleanup()

	// Use different OAuth clients based on oauthType:
	// - code_assist: always use built-in Gemini CLI OAuth client (public)
	// - google_one: always use built-in Gemini CLI OAuth client (public)
	// - ai_studio: requires a user-provided OAuth client
	oauthCfgInput := geminicli.OAuthConfig{
		ClientID:     c.cfg.Gemini.OAuth.ClientID,
		ClientSecret: c.cfg.Gemini.OAuth.ClientSecret,
		Scopes:       c.cfg.Gemini.OAuth.Scopes,
	}
	if oauthType == "code_assist" || oauthType == "google_one" {
		// Force use of built-in Gemini CLI OAuth client
		oauthCfgInput.ClientID = ""
		oauthCfgInput.ClientSecret = ""
	}

	oauthCfg, err := geminicli.EffectiveOAuthConfig(oauthCfgInput, oauthType)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", service.ErrRefreshPreSend, err)
	}

	formData := url.Values{}
	formData.Set("grant_type", "authorization_code")
	formData.Set("client_id", oauthCfg.ClientID)
	formData.Set("client_secret", oauthCfg.ClientSecret)
	formData.Set("code", code)
	formData.Set("code_verifier", codeVerifier)
	formData.Set("redirect_uri", redirectURI)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: create HTTP request: %w", service.ErrRefreshPreSend, err)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := readBoundedOAuthBody(resp.Body, geminiOAuthMaxResponseBytes)
	if readErr != nil {
		return nil, fmt.Errorf("read token exchange response: %w", readErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		baseErr := fmt.Errorf("token exchange failed: status %d, body: %s", resp.StatusCode, geminicli.SanitizeBodyForLogs(string(body)))
		if resp.StatusCode == http.StatusTooManyRequests {
			if cooldownErr := service.ParseRetryAfterCooldown(resp.StatusCode, resp.Header, baseErr); cooldownErr != nil {
				return nil, cooldownErr
			}
		}
		return nil, baseErr
	}

	var tokenResp geminicli.TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("decode token exchange response: %w", err)
	}
	return &tokenResp, nil
}

func (c *geminiOAuthClient) RefreshToken(ctx context.Context, oauthType, refreshToken, proxyURL string) (*geminicli.TokenResponse, error) {
	httpClient, cleanup, err := createGeminiOAuthHTTPClient(proxyURL, 60*time.Second)
	if err != nil {
		if errors.Is(err, service.ErrCentralDirectEgressBlocked) {
			return nil, fmt.Errorf("%w: %w", service.ErrRefreshPreSend, err)
		}
		return nil, fmt.Errorf("%w: create HTTP client: %w", service.ErrRefreshPreSend, err)
	}
	defer cleanup()

	oauthCfgInput := geminicli.OAuthConfig{
		ClientID:     c.cfg.Gemini.OAuth.ClientID,
		ClientSecret: c.cfg.Gemini.OAuth.ClientSecret,
		Scopes:       c.cfg.Gemini.OAuth.Scopes,
	}
	if oauthType == "code_assist" || oauthType == "google_one" {
		// Force use of built-in Gemini CLI OAuth client
		oauthCfgInput.ClientID = ""
		oauthCfgInput.ClientSecret = ""
	}

	oauthCfg, err := geminicli.EffectiveOAuthConfig(oauthCfgInput, oauthType)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", service.ErrRefreshPreSend, err)
	}

	formData := url.Values{}
	formData.Set("grant_type", "refresh_token")
	formData.Set("refresh_token", refreshToken)
	formData.Set("client_id", oauthCfg.ClientID)
	formData.Set("client_secret", oauthCfg.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: create HTTP request: %w", service.ErrRefreshPreSend, err)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := readBoundedOAuthBody(resp.Body, geminiOAuthMaxResponseBytes)
	if readErr != nil {
		return nil, fmt.Errorf("read token refresh response: %w", readErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		baseErr := fmt.Errorf("token refresh failed: status %d, body: %s", resp.StatusCode, geminicli.SanitizeBodyForLogs(string(body)))
		if resp.StatusCode == http.StatusTooManyRequests {
			if cooldownErr := service.ParseRetryAfterCooldown(resp.StatusCode, resp.Header, baseErr); cooldownErr != nil {
				return nil, cooldownErr
			}
		}
		return nil, baseErr
	}

	var tokenResp geminicli.TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("decode token refresh response: %w", err)
	}
	return &tokenResp, nil
}

func createGeminiOAuthHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, func(), error) {
	trimmed, parsed, err := proxyurl.Parse(proxyURL)
	if err != nil {
		return nil, nil, err
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if edgeRT := service.NewEdgeLandingRoundTripper(trimmed); edgeRT != nil {
		return &http.Client{
			Transport:     edgeRT,
			Timeout:       timeout,
			CheckRedirect: noRedirect,
		}, func() {}, nil
	}
	if trimmed == "" && isEdgeDataPlaneStrict() {
		return nil, nil, service.ErrCentralDirectEgressBlocked
	}
	var http1Only http.Protocols
	http1Only.SetHTTP1(true)
	tr := &http.Transport{
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		Protocols:             &http1Only,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
			ClientSessionCache:     nil,
			NextProtos:             []string{"http/1.1"},
		},
	}
	if parsed != nil {
		if err := proxyutil.ConfigureTransportProxy(tr, parsed); err != nil {
			return nil, nil, fmt.Errorf("configure gemini proxy: %w", err)
		}
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: noRedirect,
	}, tr.CloseIdleConnections, nil
}

// createGeminiReqClient is retained for upstream req_client_pool_test compatibility;
// OAuth ExchangeCode and RefreshToken use single-use createGeminiOAuthHTTPClient instead.
func createGeminiReqClient(proxyURL string) (*req.Client, error) {
	return getSharedReqClient(reqClientOptions{
		ProxyURL: proxyURL,
		Timeout:  60 * time.Second,
	})
}
