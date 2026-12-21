package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

type stubAdminDeviceSIWCClient struct {
	service.OpenAIOAuthClient
	pollReady bool
}

func (s *stubAdminDeviceSIWCClient) ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI, proxyURL, clientID string) (*openai.TokenResponse, error) {
	return &openai.TokenResponse{
		AccessToken:  "handler-dev-at",
		RefreshToken: "handler-dev-rt",
		ExpiresIn:    3600,
	}, nil
}

func (s *stubAdminDeviceSIWCClient) RefreshToken(ctx context.Context, refreshToken, proxyURL string) (*openai.TokenResponse, error) {
	return nil, nil
}

func (s *stubAdminDeviceSIWCClient) RefreshTokenWithClientID(ctx context.Context, refreshToken, proxyURL, clientID string) (*openai.TokenResponse, error) {
	return nil, nil
}

func (s *stubAdminDeviceSIWCClient) StartDeviceAuth(ctx context.Context, proxyURL, clientID string) (*openai.DeviceUserCodeResponse, error) {
	return &openai.DeviceUserCodeResponse{
		DeviceAuthID: "dev-h-1",
		UserCode:     "CODE-9999",
		Interval:     5,
	}, nil
}

func (s *stubAdminDeviceSIWCClient) PollDeviceAuth(ctx context.Context, deviceAuthID, userCode, proxyURL string) (*openai.DeviceCodeTokenPollResponse, bool, error) {
	if !s.pollReady {
		return nil, true, nil
	}
	return &openai.DeviceCodeTokenPollResponse{
		AuthorizationCode: "auth-code-h",
		CodeChallenge:     "ch",
		CodeVerifier:      "ver-h",
	}, false, nil
}

func (s *stubAdminDeviceSIWCClient) ExchangeSIWCCode(ctx context.Context, code, codeVerifier, redirectURI, issuedClientID, proxyURL string) (*openai.SIWCTokenResponse, error) {
	return &openai.SIWCTokenResponse{
		AccessToken:       "siwc-h-at",
		RefreshToken:      "siwc-h-rt",
		IDToken:           "id-tok",
		ExpiresIn:         3600,
		Scope:             openai.SIWCScope,
		EarliestRefreshAt: "2026-12-21T08:00:00Z",
	}, nil
}

func (s *stubAdminDeviceSIWCClient) RefreshSIWCToken(ctx context.Context, refreshToken, clientID, proxyURL string) (*openai.SIWCTokenResponse, error) {
	return nil, nil
}

type stubSIWCAdminService struct {
	service.AdminService
	accounts map[int64]*service.Account
}

func (s *stubSIWCAdminService) GetAccount(ctx context.Context, id int64) (*service.Account, error) {
	acc, ok := s.accounts[id]
	if !ok {
		return nil, service.ErrAccountNotFound
	}
	return acc, nil
}

func newAdminContext(method, path string, body any, isAdmin bool) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(method, path, bytes.NewReader(raw))
	c.Request.Header.Set("Content-Type", "application/json")
	if isAdmin {
		c.Set(string(middleware.ContextKeyUserRole), service.RoleAdmin)
	} else {
		c.Set(string(middleware.ContextKeyUserRole), service.RoleUser)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 99, Concurrency: 1})
	}
	return c, rec
}

func TestOpenAIOAuthHandler_DeviceAuthAndSIWC(t *testing.T) {
	client := &stubAdminDeviceSIWCClient{}
	oauthSvc := service.NewOpenAIOAuthService(nil, client)
	defer oauthSvc.Stop()

	adminSvc := &stubSIWCAdminService{
		accounts: map[int64]*service.Account{
			77: {
				ID:       77,
				Platform: service.PlatformOpenAI,
				Type:     service.AccountTypeOAuth,
				Credentials: map[string]any{
					"auth_mode": service.OpenAIAuthModeSIWC,
					"client_id": "app_saved_reauth",
					"device_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
				},
			},
		},
	}

	h := NewOpenAIOAuthHandler(oauthSvc, adminSvc, nil, nil)

	// 1. Device Auth start + poll pending -> complete
	c1, rec1 := newAdminContext(http.MethodPost, "/api/v1/admin/openai/device-auth/start", map[string]any{}, true)
	h.StartDeviceAuth(c1)
	require.Equal(t, http.StatusOK, rec1.Code)
	var startEnv struct {
		Data service.OpenAIDeviceAuthStartResult `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec1.Body.Bytes(), &startEnv))
	require.Equal(t, "CODE-9999", startEnv.Data.UserCode)

	c2, rec2 := newAdminContext(http.MethodPost, "/api/v1/admin/openai/device-auth/poll", map[string]any{
		"session_id": startEnv.Data.SessionID,
	}, true)
	h.PollDeviceAuth(c2)
	require.Equal(t, http.StatusOK, rec2.Code)
	require.Contains(t, rec2.Body.String(), `"status":"pending"`)

	client.pollReady = true
	c3, rec3 := newAdminContext(http.MethodPost, "/api/v1/admin/openai/device-auth/poll", map[string]any{
		"session_id": startEnv.Data.SessionID,
	}, true)
	h.PollDeviceAuth(c3)
	require.Equal(t, http.StatusOK, rec3.Code)
	require.Contains(t, rec3.Body.String(), `"status":"complete"`)
	require.Contains(t, rec3.Body.String(), `"handler-dev-at"`)

	// 2. SIWC reauth reuses saved client_id & device_id and omits agent_name_hint
	c4, rec4 := newAdminContext(http.MethodPost, "/api/v1/admin/openai/siwc/generate-auth-url", map[string]any{
		"account_id": 77,
	}, true)
	h.GenerateSIWCAuthURL(c4)
	require.Equal(t, http.StatusOK, rec4.Code)
	var siwcEnv struct {
		Data service.OpenAISIWCAuthURLResult `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec4.Body.Bytes(), &siwcEnv))
	require.True(t, siwcEnv.Data.IsReauth)
	parsed, err := url.Parse(siwcEnv.Data.AuthURL)
	require.NoError(t, err)
	require.Equal(t, "app_saved_reauth", parsed.Query().Get("client_id"))
	require.False(t, parsed.Query().Has("agent_name_hint"))

	// 3. SIWC exchange succeeds using saved reauth client_id
	c5, rec5 := newAdminContext(http.MethodPost, "/api/v1/admin/openai/siwc/exchange-code", map[string]any{
		"session_id": siwcEnv.Data.SessionID,
		"code":       "cb-code",
		"state":      siwcEnv.Data.State,
	}, true)
	h.ExchangeSIWCCode(c5)
	require.Equal(t, http.StatusOK, rec5.Code)
	require.Contains(t, rec5.Body.String(), `"siwc-h-at"`)
	require.Contains(t, rec5.Body.String(), `"auth_mode":"siwc"`)

	// 4. Non-admin steward authorization enforced for account_id reauth (fail-closed)
	proxyID := int64(0)
	c6, rec6 := newAdminContext(http.MethodPost, "/api/v1/openai/siwc/generate-auth-url", map[string]any{
		"account_id": 77,
		"proxy_id":   proxyID,
	}, false)
	h.GenerateSIWCAuthURL(c6)
	require.True(t, rec6.Code == http.StatusBadRequest || rec6.Code == http.StatusForbidden, "non-admin must fail closed on missing proxy or unauthorized account_id, got %d", rec6.Code)
}
