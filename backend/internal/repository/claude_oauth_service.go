package repository

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/httpwire"
	"github.com/jk-zhang-meta/berth/internal/pkg/logger"
	"github.com/jk-zhang-meta/berth/internal/pkg/oauth"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyurl"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/jk-zhang-meta/berth/internal/util/logredact"
	utls "github.com/refraction-networking/utls"

	"github.com/imroc/req/v3"
)

func NewClaudeOAuthClient() service.ClaudeOAuthClient {
	return &claudeOAuthService{
		baseURL:          "https://claude.ai",
		tokenURL:         oauth.TokenURL,
		companionBaseURL: claudeOAuthAPIBaseURL,
	}
}

type claudeOAuthService struct {
	baseURL               string
	tokenURL              string
	companionBaseURL      string
	clientFactory         func(proxyURL string) (*req.Client, error)
	oauthTransportFactory func(opts claudeOAuthTransportOptions) (http.RoundTripper, error)
}

// claudeOAuthExchangeRequest reproduces the exact JSON wire key order observed in
// native Claude Code authorization-code exchanges to platform.claude.com.
type claudeOAuthExchangeRequest struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	ClientID     string `json:"client_id"`
	CodeVerifier string `json:"code_verifier"`
	State        string `json:"state,omitempty"`
}

// claudeOAuthRefreshRequest reproduces the deterministic JSON body with explicit scope
// (matching CPA v8.1.33 ClaudeOAuthScope == oauth.ScopeAPI) for token refresh.
type claudeOAuthRefreshRequest struct {
	GrantType    string `json:"grant_type"`
	RefreshToken string `json:"refresh_token"`
	ClientID     string `json:"client_id"`
	Scope        string `json:"scope"`
}

type claudeOAuthCompanionProfile struct {
	Account struct {
		UUID  string `json:"uuid"`
		Email string `json:"email"`
	} `json:"account"`
	Organization struct {
		UUID string `json:"uuid"`
	} `json:"organization"`
}

func (s *claudeOAuthService) getLegacyReqClient(proxyURL string) (*req.Client, error) {
	if s.clientFactory != nil {
		return s.clientFactory(proxyURL)
	}
	return createReqClient(proxyURL)
}

func (s *claudeOAuthService) buildOAuthHTTPClient(
	proxyURL string,
	headerOrder []string,
	timeout time.Duration,
	sessionCache utls.ClientSessionCache,
) (*http.Client, error) {
	var (
		rt  http.RoundTripper
		err error
	)
	switch {
	case s.oauthTransportFactory != nil:
		rt, err = s.oauthTransportFactory(claudeOAuthTransportOptions{
			ProxyURL:     proxyURL,
			HeaderOrder:  headerOrder,
			SessionCache: sessionCache,
		})
	case s.clientFactory != nil:
		rc, cErr := s.clientFactory(proxyURL)
		if cErr != nil {
			return nil, cErr
		}
		rt = rc.GetClient().Transport
	default:
		rt, err = newClaudeOAuthRoundTripper(claudeOAuthTransportOptions{
			ProxyURL:     proxyURL,
			HeaderOrder:  headerOrder,
			SessionCache: sessionCache,
		})
	}
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport:     rt,
		Timeout:       timeout,
		CheckRedirect: claudeOAuthNoRedirect,
	}, nil
}

func (s *claudeOAuthService) GetOrganizationUUID(ctx context.Context, sessionKey, proxyURL string) (string, error) {
	client, err := s.getLegacyReqClient(proxyURL)
	if err != nil {
		return "", fmt.Errorf("create HTTP client: %w", err)
	}

	var orgs []struct {
		UUID      string  `json:"uuid"`
		Name      string  `json:"name"`
		RavenType *string `json:"raven_type"` // nil for personal, "team" for team organization
	}

	targetURL := s.baseURL + "/api/organizations"
	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 1: Getting organization UUID from %s", targetURL)

	resp, err := client.R().
		SetContext(ctx).
		SetCookies(&http.Cookie{
			Name:  "sessionKey",
			Value: sessionKey,
		}).
		SetSuccessResult(&orgs).
		Get(targetURL)

	if err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 1 FAILED - Request error: %v", err)
		return "", fmt.Errorf("request failed: %w", err)
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 1 Response - Status: %d", resp.StatusCode)

	if !resp.IsSuccessState() {
		return "", fmt.Errorf("failed to get organizations: status %d, body: %s", resp.StatusCode, resp.String())
	}

	if len(orgs) == 0 {
		return "", fmt.Errorf("no organizations found")
	}

	// 如果只有一个组织，直接使用
	if len(orgs) == 1 {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 1 SUCCESS - Single org found, UUID: %s, Name: %s", orgs[0].UUID, orgs[0].Name)
		return orgs[0].UUID, nil
	}

	// 如果有多个组织，优先选择 raven_type 为 "team" 的组织
	for _, org := range orgs {
		if org.RavenType != nil && *org.RavenType == "team" {
			logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 1 SUCCESS - Selected team org, UUID: %s, Name: %s, RavenType: %s",
				org.UUID, org.Name, *org.RavenType)
			return org.UUID, nil
		}
	}

	// 如果没有 team 类型的组织，使用第一个
	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 1 SUCCESS - No team org found, using first org, UUID: %s, Name: %s", orgs[0].UUID, orgs[0].Name)
	return orgs[0].UUID, nil
}

func (s *claudeOAuthService) GetAuthorizationCode(ctx context.Context, sessionKey, orgUUID, scope, codeChallenge, state, proxyURL string) (string, error) {
	client, err := s.getLegacyReqClient(proxyURL)
	if err != nil {
		return "", fmt.Errorf("create HTTP client: %w", err)
	}

	authURL := fmt.Sprintf("%s/v1/oauth/%s/authorize", s.baseURL, orgUUID)

	reqBody := map[string]any{
		"response_type":         "code",
		"client_id":             oauth.ClientID,
		"organization_uuid":     orgUUID,
		"redirect_uri":          oauth.RedirectURI,
		"scope":                 scope,
		"state":                 state,
		"code_challenge":        codeChallenge,
		"code_challenge_method": "S256",
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 2: Getting authorization code from %s", authURL)
	reqBodyJSON, _ := json.Marshal(logredact.RedactMap(reqBody))
	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 2 Request Body: %s", string(reqBodyJSON))

	var result struct {
		RedirectURI string `json:"redirect_uri"`
	}

	resp, err := client.R().
		SetContext(ctx).
		SetCookies(&http.Cookie{
			Name:  "sessionKey",
			Value: sessionKey,
		}).
		SetHeader("Accept", "application/json").
		SetHeader("Accept-Language", "en-US,en;q=0.9").
		SetHeader("Cache-Control", "no-cache").
		SetHeader("Origin", "https://claude.ai").
		SetHeader("Referer", "https://claude.ai/new").
		SetHeader("Content-Type", "application/json").
		SetBody(reqBody).
		SetSuccessResult(&result).
		Post(authURL)

	if err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 2 FAILED - Request error: %v", err)
		return "", fmt.Errorf("request failed: %w", err)
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 2 Response - Status: %d, Body: %s", resp.StatusCode, logredact.RedactJSON(resp.Bytes()))

	if !resp.IsSuccessState() {
		return "", fmt.Errorf("failed to get authorization code: status %d, body: %s", resp.StatusCode, resp.String())
	}

	if result.RedirectURI == "" {
		return "", fmt.Errorf("no redirect_uri in response")
	}

	parsedURL, err := url.Parse(result.RedirectURI)
	if err != nil {
		return "", fmt.Errorf("failed to parse redirect_uri: %w", err)
	}

	queryParams := parsedURL.Query()
	authCode := queryParams.Get("code")
	responseState := queryParams.Get("state")

	if authCode == "" {
		return "", fmt.Errorf("no authorization code in redirect_uri")
	}

	fullCode := authCode
	if responseState != "" {
		fullCode = authCode + "#" + responseState
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 2 SUCCESS - Got authorization code")
	return fullCode, nil
}

func (s *claudeOAuthService) ExchangeCodeForToken(ctx context.Context, code, codeVerifier, state, proxyURL string, isSetupToken bool) (*oauth.TokenResponse, error) {
	httpClient, err := s.buildOAuthHTTPClient(
		proxyURL,
		httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun),
		claudeOAuthRequestTimeout,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create HTTP client: %w", err)
	}

	// Parse code which may contain state in format "authCode#state"
	authCode := code
	codeState := ""
	if idx := strings.Index(code, "#"); idx != -1 {
		authCode = code[:idx]
		codeState = code[idx+1:]
	}

	effectiveState := strings.TrimSpace(state)
	if strings.TrimSpace(codeState) != "" {
		effectiveState = strings.TrimSpace(codeState)
	}

	reqBody := claudeOAuthExchangeRequest{
		GrantType:    "authorization_code",
		Code:         authCode,
		RedirectURI:  oauth.RedirectURI,
		ClientID:     oauth.ClientID,
		CodeVerifier: codeVerifier,
		State:        effectiveState,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal token exchange request: %w", err)
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 3: Exchanging code for token at %s", s.tokenURL)
	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 3 Request Body: %s", logredact.RedactJSON(jsonBody))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenURL, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("create token exchange request: %w", err)
	}
	req.ContentLength = int64(len(jsonBody))
	applyClaudeOAuthAxiosHeaders(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 3 FAILED - Request error: %v", err)
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readClaudeOAuthResponseBody(resp, claudeOAuthMaxResponseBytes)
	if err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 3 FAILED - Read error: %v", err)
		return nil, fmt.Errorf("read token exchange response: %w", err)
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 3 Response - Status: %d, Body: %s", resp.StatusCode, logredact.RedactJSON(body))

	if resp.StatusCode == http.StatusTooManyRequests {
		baseErr := fmt.Errorf("token exchange failed: status %d, body: %s", resp.StatusCode, string(body))
		if cooldownErr := service.ParseRetryAfterCooldown(resp.StatusCode, resp.Header, baseErr); cooldownErr != nil {
			return nil, cooldownErr
		}
		return nil, baseErr
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("token exchange failed: status %d, body: %s", resp.StatusCode, string(body))
	}

	var tokenResp oauth.TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("parse token exchange response: %w", err)
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return nil, fmt.Errorf("token exchange returned empty access_token")
	}

	// Replay native Claude Code post-login companion GETs (/api/oauth/profile and
	// /api/oauth/claude_cli/roles) on regular OAuth login when not using legacy mock
	// req.Client injection. Strictly best-effort: failures never fail login.
	if !isSetupToken && s.clientFactory == nil && strings.TrimSpace(s.companionBaseURL) != "" {
		s.probePostLoginCompanions(ctx, proxyURL, &tokenResp)
	}

	logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Step 3 SUCCESS - Got access token")
	return &tokenResp, nil
}

func (s *claudeOAuthService) RefreshToken(ctx context.Context, refreshToken, proxyURL string) (*oauth.TokenResponse, error) {
	httpClient, err := s.buildOAuthHTTPClient(
		proxyURL,
		httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthAxios115Bun),
		claudeOAuthRequestTimeout,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create HTTP client: %w", err)
	}

	scope := strings.TrimSpace(service.ClaudeRefreshScopeFromContext(ctx))
	if scope == "" {
		scope = oauth.ScopeAPI
	}

	tokenResp, statusCode, rawBody, err := s.doRefreshTokenRequest(ctx, httpClient, refreshToken, scope)
	if err != nil {
		// Mirror native Claude Code's single invalid_scope retry when an older grant
		// lacks newly added optional scopes (e.g. user:plugins): HTTP 400 invalid_scope
		// is rejected pre-rotation without consuming the refresh token.
		if statusCode == http.StatusBadRequest && isClaudeInvalidScopeResponse(rawBody) {
			if fallbackScope := oauth.StripOptionalRefreshScopes(scope); fallbackScope != "" && fallbackScope != scope {
				retryResp, _, _, retryErr := s.doRefreshTokenRequest(ctx, httpClient, refreshToken, fallbackScope)
				if retryErr == nil {
					return retryResp, nil
				}
				return nil, retryErr
			}
		}
		return nil, err
	}
	return tokenResp, nil
}

func isClaudeInvalidScopeResponse(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var parsed struct {
		Error any `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		switch v := parsed.Error.(type) {
		case string:
			if strings.EqualFold(strings.TrimSpace(v), "invalid_scope") {
				return true
			}
		case map[string]any:
			if t, ok := v["type"].(string); ok && strings.EqualFold(strings.TrimSpace(t), "invalid_scope") {
				return true
			}
		}
	}
	return strings.Contains(strings.ToLower(string(body)), "invalid_scope")
}

func (s *claudeOAuthService) doRefreshTokenRequest(
	ctx context.Context,
	httpClient *http.Client,
	refreshToken string,
	scope string,
) (*oauth.TokenResponse, int, []byte, error) {
	reqBody := claudeOAuthRefreshRequest{
		GrantType:    "refresh_token",
		RefreshToken: refreshToken,
		ClientID:     oauth.ClientID,
		Scope:        scope,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("marshal token refresh request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.tokenURL, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, 0, nil, fmt.Errorf("create token refresh request: %w", err)
	}
	req.ContentLength = int64(len(jsonBody))
	applyClaudeOAuthAxiosHeaders(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readClaudeOAuthResponseBody(resp, claudeOAuthMaxResponseBytes)
	if err != nil {
		return nil, resp.StatusCode, nil, fmt.Errorf("read token refresh response: %w", err)
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		baseErr := fmt.Errorf("token refresh failed: status %d, body: %s", resp.StatusCode, string(body))
		if cooldownErr := service.ParseRetryAfterCooldown(resp.StatusCode, resp.Header, baseErr); cooldownErr != nil {
			return nil, resp.StatusCode, body, cooldownErr
		}
		return nil, resp.StatusCode, body, baseErr
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, resp.StatusCode, body, fmt.Errorf("token refresh failed: status %d, body: %s", resp.StatusCode, string(body))
	}

	var tokenResp oauth.TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, resp.StatusCode, body, fmt.Errorf("parse token refresh response: %w", err)
	}
	if strings.TrimSpace(tokenResp.AccessToken) == "" {
		return nil, resp.StatusCode, body, fmt.Errorf("token refresh returned empty access_token")
	}

	return &tokenResp, resp.StatusCode, body, nil
}

// probePostLoginCompanions executes the advisory GET /api/oauth/profile and
// GET /api/oauth/claude_cli/roles lookups that native Claude Code performs immediately
// after a successful OAuth login. Failures are logged and never fail login.
func (s *claudeOAuthService) probePostLoginCompanions(ctx context.Context, proxyURL string, tokenResp *oauth.TokenResponse) {
	if tokenResp == nil || strings.TrimSpace(tokenResp.AccessToken) == "" {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, claudeOAuthCompanionTimeout)
	defer cancel()

	// Scoped strictly to this single login's two companion GETs (no cross-account reuse).
	loginSessionCache := utls.NewLRUClientSessionCache(4)
	httpClient, err := s.buildOAuthHTTPClient(
		proxyURL,
		httpwire.PresetHeaderOrder(httpwire.PresetClaudeOAuthProfileGet),
		claudeOAuthCompanionTimeout,
		loginSessionCache,
	)
	if err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Companion probe skipped (client init): %v", err)
		return
	}

	base := strings.TrimRight(strings.TrimSpace(s.companionBaseURL), "/")
	if profileBody, err := doClaudeOAuthCompanionGET(probeCtx, httpClient, base+"/api/oauth/profile", tokenResp.AccessToken, true); err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Companion /api/oauth/profile advisory probe failed: %v", err)
	} else {
		var profile claudeOAuthCompanionProfile
		if uErr := json.Unmarshal(profileBody, &profile); uErr == nil {
			if orgUUID := strings.TrimSpace(profile.Organization.UUID); orgUUID != "" {
				if tokenResp.Organization == nil {
					tokenResp.Organization = &oauth.OrgInfo{UUID: orgUUID}
				} else if strings.TrimSpace(tokenResp.Organization.UUID) == "" {
					tokenResp.Organization.UUID = orgUUID
				}
			}
			accUUID := strings.TrimSpace(profile.Account.UUID)
			accEmail := strings.TrimSpace(profile.Account.Email)
			if accUUID != "" || accEmail != "" {
				if tokenResp.Account == nil {
					tokenResp.Account = &oauth.AccountInfo{}
				}
				if strings.TrimSpace(tokenResp.Account.UUID) == "" && accUUID != "" {
					tokenResp.Account.UUID = accUUID
				}
				if strings.TrimSpace(tokenResp.Account.EmailAddress) == "" && accEmail != "" {
					tokenResp.Account.EmailAddress = accEmail
				}
			}
		}
	}

	if _, err := doClaudeOAuthCompanionGET(probeCtx, httpClient, base+"/api/oauth/claude_cli/roles", tokenResp.AccessToken, false); err != nil {
		logger.LegacyPrintf("repository.claude_oauth", "[OAuth] Companion /api/oauth/claude_cli/roles advisory probe failed: %v", err)
	}
}

func doClaudeOAuthCompanionGET(ctx context.Context, httpClient *http.Client, endpoint, accessToken string, includeProfileHeaders bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	applyClaudeOAuthCompanionHeaders(req, accessToken, includeProfileHeaders)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readClaudeOAuthResponseBody(resp, claudeOAuthMaxResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return body, nil
}

func createReqClient(proxyURL string) (*req.Client, error) {
	// 禁用 CookieJar，确保每次授权都是干净的会话
	client := req.C().
		SetTimeout(60 * time.Second).
		ImpersonateChrome().
		SetCookieJar(nil) // 禁用 CookieJar

	trimmed, _, err := proxyurl.Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	if edgeRT := service.NewEdgeLandingRoundTripper(trimmed); edgeRT != nil {
		client.GetTransport().WrapRoundTripFunc(func(_ http.RoundTripper) req.HttpRoundTripFunc {
			return edgeRT.RoundTrip
		})
	} else if trimmed != "" {
		client.SetProxyURL(trimmed)
	} else if strings.EqualFold(strings.TrimSpace(os.Getenv(service.EnvEdgeDataPlaneStrict)), "true") {
		return nil, service.ErrCentralDirectEgressBlocked
	}

	return instrumentReqClient(client), nil
}
