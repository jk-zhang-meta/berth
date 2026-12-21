package repository

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/service"
)

func (s *openaiOAuthService) deviceUserCodeURLOrDefault() string {
	if s != nil && strings.TrimSpace(s.deviceUserCodeURL) != "" {
		return strings.TrimSpace(s.deviceUserCodeURL)
	}
	return openai.DeviceAuthUserCodeURL
}

func (s *openaiOAuthService) deviceTokenURLOrDefault() string {
	if s != nil && strings.TrimSpace(s.deviceTokenURL) != "" {
		return strings.TrimSpace(s.deviceTokenURL)
	}
	return openai.DeviceAuthTokenURL
}

func (s *openaiOAuthService) siwcTokenURLOrDefault() string {
	if s != nil && strings.TrimSpace(s.siwcTokenURL) != "" {
		return strings.TrimSpace(s.siwcTokenURL)
	}
	return openai.SIWCTokenURL
}

// StartDeviceAuth requests a one-time Codex device authorization code from OpenAI.
func (s *openaiOAuthService) StartDeviceAuth(ctx context.Context, proxyURL, clientID string) (*openai.DeviceUserCodeResponse, error) {
	client, err := createOpenAIReqClient(proxyURL)
	if err != nil {
		if errors.Is(err, service.ErrCentralDirectEgressBlocked) {
			return nil, err
		}
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_OAUTH_CLIENT_INIT_FAILED", "create HTTP client: %v", err).WithCause(err)
	}

	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		clientID = openai.ClientID
	}

	authUA, authOriginator := service.CodexCanonicalAuthIdentity()
	resp, err := client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetHeader("Accept", "application/json").
		SetHeader("User-Agent", authUA).
		SetHeader("originator", authOriginator).
		SetBody(map[string]string{"client_id": clientID}).
		Post(s.deviceUserCodeURLOrDefault())
	if err != nil {
		if shouldReturnOpenAINoProxyHint(ctx, proxyURL, err) {
			return nil, newOpenAINoProxyHintError(err)
		}
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_DEVICE_AUTH_REQUEST_FAILED", "device code request failed: %v", err).WithCause(err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, infraerrors.New(
			http.StatusBadRequest,
			"OPENAI_DEVICE_AUTH_UNSUPPORTED",
			"device code login is not enabled for this OpenAI server; use browser OAuth instead",
		)
	}
	if !resp.IsSuccessState() {
		return nil, infraerrors.Newf(
			http.StatusBadGateway,
			"OPENAI_DEVICE_AUTH_START_FAILED",
			"device code request failed: status %d, body: %s",
			resp.StatusCode,
			strings.TrimSpace(resp.String()),
		)
	}

	parsed, err := openai.ParseDeviceUserCodeResponse(resp.Bytes())
	if err != nil {
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_DEVICE_AUTH_RESPONSE_INVALID", "invalid device code response: %v", err).WithCause(err)
	}
	return parsed, nil
}

// PollDeviceAuth polls POST /api/accounts/deviceauth/token once.
// HTTP 403/404 returns (nil, true, nil) indicating authorization is still pending.
func (s *openaiOAuthService) PollDeviceAuth(ctx context.Context, deviceAuthID, userCode, proxyURL string) (*openai.DeviceCodeTokenPollResponse, bool, error) {
	client, err := createOpenAIReqClient(proxyURL)
	if err != nil {
		if errors.Is(err, service.ErrCentralDirectEgressBlocked) {
			return nil, false, err
		}
		return nil, false, infraerrors.Newf(http.StatusBadGateway, "OPENAI_OAUTH_CLIENT_INIT_FAILED", "create HTTP client: %v", err).WithCause(err)
	}

	authUA, authOriginator := service.CodexCanonicalAuthIdentity()
	resp, err := client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetHeader("Accept", "application/json").
		SetHeader("User-Agent", authUA).
		SetHeader("originator", authOriginator).
		SetBody(map[string]string{
			"device_auth_id": strings.TrimSpace(deviceAuthID),
			"user_code":      strings.TrimSpace(userCode),
		}).
		Post(s.deviceTokenURLOrDefault())
	if err != nil {
		if shouldReturnOpenAINoProxyHint(ctx, proxyURL, err) {
			return nil, false, newOpenAINoProxyHintError(err)
		}
		return nil, false, infraerrors.Newf(http.StatusBadGateway, "OPENAI_DEVICE_AUTH_POLL_REQUEST_FAILED", "device auth poll failed: %v", err).WithCause(err)
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return nil, true, nil
	}
	if !resp.IsSuccessState() {
		return nil, false, infraerrors.Newf(
			http.StatusBadGateway,
			"OPENAI_DEVICE_AUTH_POLL_FAILED",
			"device auth poll failed: status %d, body: %s",
			resp.StatusCode,
			strings.TrimSpace(resp.String()),
		)
	}

	var codeResp openai.DeviceCodeTokenPollResponse
	if err := json.Unmarshal(resp.Bytes(), &codeResp); err != nil {
		return nil, false, infraerrors.Newf(http.StatusBadGateway, "OPENAI_DEVICE_AUTH_RESPONSE_INVALID", "invalid device auth token response: %v", err).WithCause(err)
	}
	codeResp.AuthorizationCode = strings.TrimSpace(codeResp.AuthorizationCode)
	codeResp.CodeVerifier = strings.TrimSpace(codeResp.CodeVerifier)
	if codeResp.AuthorizationCode == "" || codeResp.CodeVerifier == "" {
		return nil, false, infraerrors.New(http.StatusBadGateway, "OPENAI_DEVICE_AUTH_RESPONSE_INVALID", "device auth response missing authorization_code or code_verifier")
	}
	return &codeResp, false, nil
}

// ExchangeSIWCCode exchanges a Sign in with ChatGPT authorization code at
// POST https://auth.openai.com/api/accounts/oauth/token without Codex headers.
func (s *openaiOAuthService) ExchangeSIWCCode(
	ctx context.Context,
	code, codeVerifier, redirectURI, issuedClientID, proxyURL string,
) (*openai.SIWCTokenResponse, error) {
	issuedClientID = strings.TrimSpace(issuedClientID)
	if issuedClientID == "" || issuedClientID == openai.SIWCDynamicClientID {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_CLIENT_ID_REQUIRED", "SIWC token exchange requires an issued client_id")
	}
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = openai.SIWCRedirectURI
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {issuedClientID},
		"code":          {strings.TrimSpace(code)},
		"code_verifier": {strings.TrimSpace(codeVerifier)},
		"redirect_uri":  {strings.TrimSpace(redirectURI)},
		"resource":      {openai.SIWCResource},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.siwcTokenURLOrDefault(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_SIWC_REQUEST_BUILD_FAILED", "build SIWC token request: %v", err).WithCause(err)
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	// Explicitly suppress Go's default User-Agent so SIWC stays clean and never sends Codex headers.
	httpReq.Header.Set("User-Agent", "")

	resp, err := doOpenAISingleShotRequest(httpReq, proxyURL, 120*time.Second)
	if err != nil {
		if errors.Is(err, service.ErrCentralDirectEgressBlocked) {
			return nil, err
		}
		if shouldReturnOpenAINoProxyHint(ctx, proxyURL, err) {
			return nil, newOpenAINoProxyHintError(err)
		}
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_SIWC_REQUEST_FAILED", "SIWC token request failed: %v", err).WithCause(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_SIWC_REQUEST_FAILED", "read SIWC token response: %v", err).WithCause(err)
	}
	if resp.StatusCode != http.StatusOK {
		if requestID := strings.TrimSpace(resp.Header.Get("x-request-id")); requestID != "" {
			return nil, infraerrors.Newf(
				http.StatusBadGateway,
				"OPENAI_SIWC_TOKEN_EXCHANGE_FAILED",
				"SIWC token exchange failed (%d, request_id=%q): %s",
				resp.StatusCode,
				requestID,
				strings.TrimSpace(string(body)),
			)
		}
		return nil, infraerrors.Newf(
			http.StatusBadGateway,
			"OPENAI_SIWC_TOKEN_EXCHANGE_FAILED",
			"SIWC token exchange failed (%d): %s",
			resp.StatusCode,
			strings.TrimSpace(string(body)),
		)
	}

	parsed, err := openai.ParseSIWCTokenResponse(body, true)
	if err != nil {
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_SIWC_RESPONSE_INVALID", "%v", err).WithCause(err)
	}
	return parsed, nil
}

// RefreshSIWCToken refreshes a Sign in with ChatGPT token over the isolated non-keepalive
// HTTP/1.1 refresh transport, preserving ErrRefreshPreSend and returning HTTP 429 cooldowns.
func (s *openaiOAuthService) RefreshSIWCToken(
	ctx context.Context,
	refreshToken, clientID, proxyURL string,
) (*openai.SIWCTokenResponse, error) {
	refreshToken = strings.TrimSpace(refreshToken)
	clientID = strings.TrimSpace(clientID)
	if refreshToken == "" {
		return nil, wrapOpenAIRefreshPreSendError(infraerrors.New(http.StatusBadRequest, "OPENAI_OAUTH_NO_REFRESH_TOKEN", "SIWC refresh_token is required"))
	}
	if clientID == "" || clientID == openai.SIWCDynamicClientID {
		return nil, wrapOpenAIRefreshPreSendError(infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_CLIENT_ID_MISSING", "stored SIWC credential is missing issued client_id"))
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
		"resource":      {openai.SIWCResource},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.siwcTokenURLOrDefault(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, wrapOpenAIRefreshPreSendError(infraerrors.Newf(http.StatusInternalServerError, "OPENAI_SIWC_REQUEST_BUILD_FAILED", "build SIWC refresh request: %v", err).WithCause(err))
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "")

	resp, err := doOpenAIRefreshRequest(httpReq, proxyURL, 120*time.Second)
	if err != nil {
		if errors.Is(err, service.ErrCentralDirectEgressBlocked) {
			return nil, err
		}
		if shouldReturnOpenAINoProxyHint(ctx, proxyURL, err) {
			return nil, newOpenAINoProxyHintError(err)
		}
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_SIWC_REQUEST_FAILED", "SIWC token refresh failed: %v", err).WithCause(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_SIWC_REQUEST_FAILED", "read SIWC refresh response: %v", err).WithCause(err)
	}
	if resp.StatusCode != http.StatusOK {
		var baseErr error
		if requestID := strings.TrimSpace(resp.Header.Get("x-request-id")); requestID != "" {
			baseErr = infraerrors.Newf(
				http.StatusBadGateway,
				"OPENAI_SIWC_TOKEN_REFRESH_FAILED",
				"SIWC token refresh failed (%d, request_id=%q): %s",
				resp.StatusCode,
				requestID,
				strings.TrimSpace(string(body)),
			)
		} else {
			baseErr = infraerrors.Newf(
				http.StatusBadGateway,
				"OPENAI_SIWC_TOKEN_REFRESH_FAILED",
				"SIWC token refresh failed (%d): %s",
				resp.StatusCode,
				strings.TrimSpace(string(body)),
			)
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			if cooldownErr := service.ParseRetryAfterCooldown(resp.StatusCode, resp.Header, baseErr); cooldownErr != nil {
				return nil, cooldownErr
			}
		}
		return nil, baseErr
	}

	parsed, err := openai.ParseSIWCTokenResponse(body, false)
	if err != nil {
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_SIWC_RESPONSE_INVALID", "%v", err).WithCause(err)
	}
	return parsed, nil
}
