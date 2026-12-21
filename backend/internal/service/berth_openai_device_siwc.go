package service

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
)

// OpenAIDeviceSIWCClient is the optional extension interface implemented by the
// repository OpenAI OAuth client for Codex Device Code Auth and Sign in with ChatGPT (SIWC).
type OpenAIDeviceSIWCClient interface {
	StartDeviceAuth(ctx context.Context, proxyURL, clientID string) (*openai.DeviceUserCodeResponse, error)
	PollDeviceAuth(ctx context.Context, deviceAuthID, userCode, proxyURL string) (*openai.DeviceCodeTokenPollResponse, bool, error)
	ExchangeSIWCCode(ctx context.Context, code, codeVerifier, redirectURI, issuedClientID, proxyURL string) (*openai.SIWCTokenResponse, error)
	RefreshSIWCToken(ctx context.Context, refreshToken, clientID, proxyURL string) (*openai.SIWCTokenResponse, error)
}

func (s *OpenAIOAuthService) getDeviceSessionStore() *openai.DeviceSessionStore {
	s.storeInitMu.Lock()
	defer s.storeInitMu.Unlock()
	if s.deviceSessionStore == nil {
		s.deviceSessionStore = openai.NewDeviceSessionStore()
	}
	return s.deviceSessionStore
}

func (s *OpenAIOAuthService) getSIWCSessionStore() *openai.SIWCSessionStore {
	s.storeInitMu.Lock()
	defer s.storeInitMu.Unlock()
	if s.siwcSessionStore == nil {
		s.siwcSessionStore = openai.NewSIWCSessionStore()
	}
	return s.siwcSessionStore
}

func (s *OpenAIOAuthService) deviceSIWCClient() (OpenAIDeviceSIWCClient, error) {
	if s == nil || s.oauthClient == nil {
		return nil, infraerrors.New(http.StatusInternalServerError, "OPENAI_OAUTH_CLIENT_UNAVAILABLE", "OpenAI OAuth client is not configured").WithCause(ErrRefreshPreSend)
	}
	ext, ok := s.oauthClient.(OpenAIDeviceSIWCClient)
	if !ok {
		return nil, infraerrors.New(http.StatusNotImplemented, "OPENAI_OAUTH_EXTENSION_UNSUPPORTED", "configured OpenAI OAuth client does not support device auth or SIWC").WithCause(ErrRefreshPreSend)
	}
	return ext, nil
}

// OpenAIDeviceAuthStartInput configures a Codex Device Code Auth start request.
type OpenAIDeviceAuthStartInput struct {
	ProxyID *int64
}

// OpenAIDeviceAuthStartResult returns the one-time user code and verification link.
type OpenAIDeviceAuthStartResult struct {
	SessionID       string `json:"session_id"`
	VerificationURL string `json:"verification_url"`
	UserCode        string `json:"user_code"`
	Interval        int    `json:"interval"`
	ExpiresIn       int    `json:"expires_in"`
	ExpiresAt       int64  `json:"expires_at"`
}

// StartDeviceAuth initiates Codex Device Code Auth (15m TTL).
func (s *OpenAIOAuthService) StartDeviceAuth(ctx context.Context, input *OpenAIDeviceAuthStartInput) (*OpenAIDeviceAuthStartResult, error) {
	ext, err := s.deviceSIWCClient()
	if err != nil {
		return nil, err
	}

	var proxyID *int64
	if input != nil {
		proxyID = input.ProxyID
	}
	proxyURL, proxyErr := resolveRequiredProxyURL(ctx, s.proxyRepo, proxyID, nil)
	if proxyErr != nil {
		return nil, infraerrors.Newf(http.StatusBadRequest, "OPENAI_OAUTH_PROXY_NOT_FOUND", "proxy unavailable: %v", proxyErr)
	}

	uc, err := ext.StartDeviceAuth(ctx, proxyURL, openai.ClientID)
	if err != nil {
		return nil, err
	}

	sessionID, err := openai.GenerateSessionID()
	if err != nil {
		return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_OAUTH_SESSION_FAILED", "failed to generate session ID: %v", err)
	}

	now := time.Now()
	expiresAt := now.Add(openai.DeviceAuthSessionTTL)
	interval := uc.Interval
	if interval <= 0 {
		interval = openai.DeviceAuthDefaultInterval
	}

	s.getDeviceSessionStore().Set(sessionID, &openai.DeviceAuthSession{
		DeviceAuthID:    uc.DeviceAuthID,
		UserCode:        uc.UserCode,
		VerificationURL: openai.DeviceAuthVerificationURL,
		Interval:        interval,
		ClientID:        openai.ClientID,
		ProxyURL:        proxyURL,
		CreatedAt:       now,
		ExpiresAt:       expiresAt,
	})

	return &OpenAIDeviceAuthStartResult{
		SessionID:       sessionID,
		VerificationURL: openai.DeviceAuthVerificationURL,
		UserCode:        uc.UserCode,
		Interval:        interval,
		ExpiresIn:       int(openai.DeviceAuthSessionTTL.Seconds()),
		ExpiresAt:       expiresAt.Unix(),
	}, nil
}

// OpenAIDeviceAuthPollInput specifies the device auth session to poll.
type OpenAIDeviceAuthPollInput struct {
	SessionID string
	ProxyID   *int64
}

// OpenAIDeviceAuthPollResult reports poll state ("pending", "complete", or "expired").
type OpenAIDeviceAuthPollResult struct {
	Status    string           `json:"status"`
	Interval  int              `json:"interval,omitempty"`
	TokenInfo *OpenAITokenInfo `json:"token_info,omitempty"`
}

// PollDeviceAuth polls OpenAI once for device code completion.
// 403/404 returns status="pending". On 2xx it atomically consumes the session once,
// exchanges authorization_code + server code_verifier at /oauth/token with
// redirect_uri=https://auth.openai.com/deviceauth/callback, enriches, and returns OpenAITokenInfo.
func (s *OpenAIOAuthService) PollDeviceAuth(ctx context.Context, input *OpenAIDeviceAuthPollInput) (*OpenAIDeviceAuthPollResult, error) {
	ext, err := s.deviceSIWCClient()
	if err != nil {
		return nil, err
	}
	if input == nil || strings.TrimSpace(input.SessionID) == "" {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_DEVICE_AUTH_SESSION_NOT_FOUND", "device auth session_id is required")
	}

	store := s.getDeviceSessionStore()
	session, found, expired := store.Get(input.SessionID)
	if expired {
		return &OpenAIDeviceAuthPollResult{Status: "expired"}, nil
	}
	if !found || session == nil {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_DEVICE_AUTH_SESSION_NOT_FOUND", "device auth session not found or expired")
	}

	proxyURL := session.ProxyURL
	if input.ProxyID != nil && *input.ProxyID > 0 {
		resolved, proxyErr := resolveRequiredProxyURL(ctx, s.proxyRepo, input.ProxyID, nil)
		if proxyErr != nil {
			return nil, infraerrors.Newf(http.StatusBadRequest, "OPENAI_OAUTH_PROXY_NOT_FOUND", "proxy unavailable: %v", proxyErr)
		}
		proxyURL = resolved
	}

	codeResp, pending, err := ext.PollDeviceAuth(ctx, session.DeviceAuthID, session.UserCode, proxyURL)
	if err != nil {
		return nil, err
	}
	if pending {
		return &OpenAIDeviceAuthPollResult{
			Status:   "pending",
			Interval: session.Interval,
		}, nil
	}

	// Atomically consume session once before redeeming the authorization_code.
	consumed, ok := store.TryConsume(input.SessionID)
	if !ok || consumed == nil {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_DEVICE_AUTH_SESSION_NOT_FOUND", "device auth session already consumed or expired")
	}

	clientID := strings.TrimSpace(consumed.ClientID)
	if clientID == "" {
		clientID = openai.ClientID
	}

	tokenResp, err := s.oauthClient.ExchangeCode(
		ctx,
		codeResp.AuthorizationCode,
		codeResp.CodeVerifier,
		openai.DeviceAuthCallbackRedirectURI,
		proxyURL,
		clientID,
	)
	if err != nil {
		return nil, err
	}

	var userInfo *openai.UserInfo
	if tokenResp.IDToken != "" {
		claims, parseErr := openai.ParseIDToken(tokenResp.IDToken)
		if parseErr != nil {
			slog.Warn("openai_device_auth_id_token_parse_failed", "error", parseErr)
		} else {
			userInfo = claims.GetUserInfo()
		}
	}

	tokenInfo := &OpenAITokenInfo{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		IDToken:      tokenResp.IDToken,
		ExpiresIn:    tokenResp.ExpiresIn,
		ExpiresAt:    time.Now().Unix() + tokenResp.ExpiresIn,
		ClientID:     clientID,
	}
	if userInfo != nil {
		tokenInfo.Email = userInfo.Email
		tokenInfo.ChatGPTAccountID = userInfo.ChatGPTAccountID
		tokenInfo.ChatGPTUserID = userInfo.ChatGPTUserID
		tokenInfo.OrganizationID = userInfo.OrganizationID
		tokenInfo.PlanType = userInfo.PlanType
	}

	s.enrichTokenInfo(ctx, tokenInfo, proxyURL)

	return &OpenAIDeviceAuthPollResult{
		Status:    "complete",
		TokenInfo: tokenInfo,
	}, nil
}

// OpenAISIWCGenerateAuthURLInput configures SIWC initial or reauth URL generation.
type OpenAISIWCGenerateAuthURLInput struct {
	ProxyID       *int64
	RedirectURI   string
	AgentNameHint string
	AccountID     int64
	SavedClientID string
	SavedDeviceID string
}

// OpenAISIWCAuthURLResult contains the generated SIWC authorization URL and session info.
type OpenAISIWCAuthURLResult struct {
	AuthURL   string `json:"auth_url"`
	SessionID string `json:"session_id"`
	State     string `json:"state"`
	DeviceID  string `json:"device_id"`
	IsReauth  bool   `json:"is_reauth"`
}

// GenerateSIWCAuthURL constructs either an initial SIWC dynamic_agent_client authorize URL
// or a SIWC reauthorization URL reusing saved client_id & device_id (and omitting agent_name_hint).
func (s *OpenAIOAuthService) GenerateSIWCAuthURL(ctx context.Context, input *OpenAISIWCGenerateAuthURLInput) (*OpenAISIWCAuthURLResult, error) {
	if input == nil {
		input = &OpenAISIWCGenerateAuthURLInput{}
	}

	proxyURL, proxyErr := resolveRequiredProxyURL(ctx, s.proxyRepo, input.ProxyID, nil)
	if proxyErr != nil {
		return nil, infraerrors.Newf(http.StatusBadRequest, "OPENAI_OAUTH_PROXY_NOT_FOUND", "proxy unavailable: %v", proxyErr)
	}

	state, err := openai.GenerateSIWCRandomBase64URL()
	if err != nil {
		return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_OAUTH_STATE_FAILED", "failed to generate SIWC state: %v", err)
	}
	nonce, err := openai.GenerateSIWCRandomBase64URL()
	if err != nil {
		return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_OAUTH_STATE_FAILED", "failed to generate SIWC nonce: %v", err)
	}
	codeVerifier, err := openai.GenerateSIWCCodeVerifier()
	if err != nil {
		return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_OAUTH_VERIFIER_FAILED", "failed to generate SIWC code verifier: %v", err)
	}
	codeChallenge := openai.GenerateCodeChallenge(codeVerifier)

	sessionID, err := openai.GenerateSessionID()
	if err != nil {
		return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_OAUTH_SESSION_FAILED", "failed to generate SIWC session ID: %v", err)
	}

	redirectURI := strings.TrimSpace(input.RedirectURI)
	if redirectURI == "" {
		redirectURI = openai.SIWCRedirectURI
	}

	savedClientID := strings.TrimSpace(input.SavedClientID)
	isReauth := input.AccountID > 0 && savedClientID != "" && savedClientID != openai.SIWCDynamicClientID

	var deviceID string
	if isReauth && openai.IsValidUUID(input.SavedDeviceID) {
		deviceID = strings.ToLower(strings.TrimSpace(input.SavedDeviceID))
	} else {
		deviceID, err = openai.GenerateSIWCDeviceUUID()
		if err != nil {
			return nil, infraerrors.Newf(http.StatusInternalServerError, "OPENAI_SIWC_DEVICE_ID_FAILED", "failed to generate SIWC device UUID: %v", err)
		}
	}

	urlOpts := openai.SIWCAuthURLOptions{
		ClientID:      savedClientID,
		AgentNameHint: strings.TrimSpace(input.AgentNameHint),
		DeviceID:      deviceID,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: codeChallenge,
		RedirectURI:   redirectURI,
	}

	var authURL string
	sessionClientID := ""
	if isReauth {
		authURL, err = openai.BuildSIWCReauthURL(urlOpts)
		sessionClientID = savedClientID
	} else {
		authURL, err = openai.BuildSIWCAuthorizationURL(urlOpts)
	}
	if err != nil {
		return nil, infraerrors.Newf(http.StatusBadRequest, "OPENAI_SIWC_AUTH_URL_FAILED", "failed to build SIWC authorization URL: %v", err)
	}

	s.getSIWCSessionStore().Set(sessionID, &openai.SIWCSession{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: codeVerifier,
		DeviceID:     deviceID,
		ClientID:     sessionClientID,
		AccountID:    input.AccountID,
		RedirectURI:  redirectURI,
		ProxyURL:     proxyURL,
		CreatedAt:    time.Now(),
	})

	return &OpenAISIWCAuthURLResult{
		AuthURL:   authURL,
		SessionID: sessionID,
		State:     state,
		DeviceID:  deviceID,
		IsReauth:  isReauth,
	}, nil
}

// OpenAISIWCExchangeCodeInput holds parameters for exchanging a SIWC callback code.
type OpenAISIWCExchangeCodeInput struct {
	SessionID   string
	Code        string
	State       string
	ClientID    string
	RedirectURI string
	ProxyID     *int64
}

// ExchangeSIWCCode validates state, redirect_uri, and issued client_id, consumes the
// SIWC session atomically, exchanges the code at /api/accounts/oauth/token, and returns
// OpenAITokenInfo with auth_mode="siwc" (explicitly skipping ChatGPT enrichTokenInfo).
func (s *OpenAIOAuthService) ExchangeSIWCCode(ctx context.Context, input *OpenAISIWCExchangeCodeInput) (*OpenAITokenInfo, error) {
	ext, err := s.deviceSIWCClient()
	if err != nil {
		return nil, err
	}
	if input == nil {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_INVALID_REQUEST", "SIWC exchange input is required")
	}

	// Resolve requested proxy BEFORE atomic session consumption so a local proxy
	// lookup failure never destroys the user's one-time SIWC session.
	var overrideProxyURL string
	if input.ProxyID != nil && *input.ProxyID > 0 {
		resolved, proxyErr := resolveRequiredProxyURL(ctx, s.proxyRepo, input.ProxyID, nil)
		if proxyErr != nil {
			return nil, infraerrors.Newf(http.StatusBadRequest, "OPENAI_OAUTH_PROXY_NOT_FOUND", "proxy unavailable: %v", proxyErr)
		}
		overrideProxyURL = resolved
	}

	var resolvedClientID string
	session, found, checkErr := s.getSIWCSessionStore().TryConsumeIf(input.SessionID, func(sess *openai.SIWCSession) error {
		if input.State == "" {
			return infraerrors.New(http.StatusBadRequest, "OPENAI_OAUTH_STATE_REQUIRED", "oauth state is required")
		}
		if subtle.ConstantTimeCompare([]byte(input.State), []byte(sess.State)) != 1 {
			return infraerrors.New(http.StatusBadRequest, "OPENAI_OAUTH_INVALID_STATE", "invalid oauth state")
		}
		reqRedirect := strings.TrimSpace(input.RedirectURI)
		sessRedirect := strings.TrimSpace(sess.RedirectURI)
		if reqRedirect != "" && sessRedirect != "" && reqRedirect != sessRedirect {
			return infraerrors.New(http.StatusBadRequest, "OPENAI_OAUTH_INVALID_REDIRECT_URI", "invalid_redirect_uri: redirect_uri does not match SIWC session")
		}

		reqClientID := strings.TrimSpace(input.ClientID)
		sessClientID := strings.TrimSpace(sess.ClientID)
		if sessClientID != "" {
			if reqClientID != "" && reqClientID != sessClientID {
				return infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_CLIENT_ID_MISMATCH", "callback client_id does not match reauthorization session")
			}
			resolvedClientID = sessClientID
		} else {
			if reqClientID == "" || reqClientID == openai.SIWCDynamicClientID {
				return infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_CLIENT_ID_REQUIRED", "SIWC callback URL must contain an issued client_id; paste the full callback URL")
			}
			resolvedClientID = reqClientID
		}
		return nil
	})
	if !found {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_OAUTH_SESSION_NOT_FOUND", "session not found or expired")
	}
	if checkErr != nil {
		return nil, checkErr
	}

	proxyURL := session.ProxyURL
	if overrideProxyURL != "" {
		proxyURL = overrideProxyURL
	}

	redirectURI := strings.TrimSpace(session.RedirectURI)
	if redirectURI == "" {
		redirectURI = openai.SIWCRedirectURI
	}

	tokenResp, err := ext.ExchangeSIWCCode(ctx, input.Code, session.CodeVerifier, redirectURI, resolvedClientID, proxyURL)
	if err != nil {
		return nil, err
	}

	return buildSIWCTokenInfo(tokenResp, resolvedClientID, session.DeviceID), nil
}

// RefreshSIWCToken refreshes a Sign in with ChatGPT token over the isolated refresh
// transport and returns OpenAITokenInfo with auth_mode="siwc" (skipping enrichTokenInfo).
func (s *OpenAIOAuthService) RefreshSIWCToken(ctx context.Context, refreshToken, clientID, deviceID, proxyURL string) (*OpenAITokenInfo, error) {
	ext, err := s.deviceSIWCClient()
	if err != nil {
		return nil, err
	}

	tokenResp, err := ext.RefreshSIWCToken(ctx, refreshToken, clientID, proxyURL)
	if err != nil {
		return nil, err
	}

	return buildSIWCTokenInfo(tokenResp, strings.TrimSpace(clientID), strings.TrimSpace(deviceID)), nil
}

// RefreshSIWCAccountToken resolves the bound proxy (failing closed with ErrRefreshPreSend
// on local proxy lookup error) and refreshes an OpenAI SIWC account's token.
func (s *OpenAIOAuthService) RefreshSIWCAccountToken(ctx context.Context, account *Account) (*OpenAITokenInfo, error) {
	if account == nil || !account.IsOpenAISIWC() {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_INVALID_ACCOUNT", "account is not an OpenAI SIWC account").WithCause(ErrRefreshPreSend)
	}
	proxyURL, proxyErr := resolveRequiredProxyURL(ctx, s.proxyRepo, account.ProxyID, account.Proxy)
	if proxyErr != nil {
		return nil, infraerrors.Newf(http.StatusBadGateway, "OPENAI_OAUTH_PROXY_UNAVAILABLE", "bound proxy unavailable: %v", proxyErr).WithCause(fmt.Errorf("%w: %w", ErrRefreshPreSend, proxyErr))
	}
	if account.ID > 0 {
		ctx = WithEdgeOAuthAccountID(ctx, account.ID)
	}
	return s.refreshSIWCAccountToken(ctx, account, proxyURL)
}

func (s *OpenAIOAuthService) refreshSIWCAccountToken(ctx context.Context, account *Account, proxyURL string) (*OpenAITokenInfo, error) {
	refreshToken := strings.TrimSpace(account.GetCredential("refresh_token"))
	if refreshToken == "" {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_OAUTH_NO_REFRESH_TOKEN", "no refresh token available").WithCause(ErrRefreshPreSend)
	}
	clientID := strings.TrimSpace(account.GetCredential("client_id"))
	if clientID == "" || clientID == openai.SIWCDynamicClientID {
		return nil, infraerrors.New(http.StatusBadRequest, "OPENAI_SIWC_CLIENT_ID_MISSING", "stored SIWC credential does not contain an issued client_id; reauthorize account").WithCause(ErrRefreshPreSend)
	}
	deviceID := account.GetOpenAISIWCDeviceID()

	tokenInfo, err := s.RefreshSIWCToken(ctx, refreshToken, clientID, deviceID, proxyURL)
	if err != nil {
		return nil, err
	}
	if tokenInfo.Scope == "" {
		tokenInfo.Scope = strings.TrimSpace(account.GetCredential("scope"))
	}
	if tokenInfo.Email == "" {
		tokenInfo.Email = strings.TrimSpace(account.GetCredential("email"))
	}
	return tokenInfo, nil
}

func buildSIWCTokenInfo(tokenResp *openai.SIWCTokenResponse, clientID, deviceID string) *OpenAITokenInfo {
	var userInfo *openai.UserInfo
	if strings.TrimSpace(tokenResp.IDToken) != "" {
		claims, parseErr := openai.ParseIDToken(tokenResp.IDToken)
		if parseErr != nil {
			slog.Warn("openai_siwc_id_token_parse_failed", "error", parseErr)
		} else {
			userInfo = claims.GetUserInfo()
		}
	}

	tokenInfo := &OpenAITokenInfo{
		AccessToken:       tokenResp.AccessToken,
		RefreshToken:      tokenResp.RefreshToken,
		IDToken:           tokenResp.IDToken,
		ExpiresIn:         tokenResp.ExpiresIn,
		ExpiresAt:         time.Now().Unix() + tokenResp.ExpiresIn,
		ClientID:          clientID,
		AuthMode:          OpenAIAuthModeSIWC,
		DeviceID:          deviceID,
		Scope:             tokenResp.Scope,
		EarliestRefreshAt: tokenResp.EarliestRefreshAt,
	}
	if userInfo != nil {
		tokenInfo.Email = userInfo.Email
		tokenInfo.ChatGPTAccountID = userInfo.ChatGPTAccountID
		tokenInfo.ChatGPTUserID = userInfo.ChatGPTUserID
		tokenInfo.OrganizationID = userInfo.OrganizationID
		tokenInfo.PlanType = userInfo.PlanType
	}
	// Intentionally skip enrichTokenInfo: SIWC tokens target https://api.openai.com/v1,
	// not chatgpt.com/backend-api.
	return tokenInfo
}
