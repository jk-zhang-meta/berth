package admin

import (
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/pkg/response"
	"github.com/jk-zhang-meta/berth/internal/service"
)

// OpenAIDeviceAuthStartRequest represents the request for starting Codex Device Code Auth.
type OpenAIDeviceAuthStartRequest struct {
	ProxyID *int64 `json:"proxy_id"`
}

// StartDeviceAuth starts OpenAI Codex Device Code Auth.
// POST /api/v1/admin/openai/device-auth/start (and /api/v1/openai/device-auth/start)
func (h *OpenAIOAuthHandler) StartDeviceAuth(c *gin.Context) {
	var req OpenAIDeviceAuthStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		req = OpenAIDeviceAuthStartRequest{}
	}
	if !allowAccountProxy(c, h.stewards, req.ProxyID) {
		return
	}

	result, err := h.openaiOAuthService.StartDeviceAuth(c.Request.Context(), &service.OpenAIDeviceAuthStartInput{
		ProxyID: req.ProxyID,
	})
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}

	response.Success(c, result)
}

// OpenAIDeviceAuthPollRequest represents the request for polling Codex Device Code Auth.
type OpenAIDeviceAuthPollRequest struct {
	SessionID string `json:"session_id" binding:"required"`
	ProxyID   *int64 `json:"proxy_id"`
}

// PollDeviceAuth polls OpenAI Codex Device Code Auth for completion.
// POST /api/v1/admin/openai/device-auth/poll (and /api/v1/openai/device-auth/poll)
func (h *OpenAIOAuthHandler) PollDeviceAuth(c *gin.Context) {
	var req OpenAIDeviceAuthPollRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request: "+err.Error())
		return
	}
	if !allowAccountProxy(c, h.stewards, req.ProxyID) {
		return
	}

	result, err := h.openaiOAuthService.PollDeviceAuth(c.Request.Context(), &service.OpenAIDeviceAuthPollInput{
		SessionID: req.SessionID,
		ProxyID:   req.ProxyID,
	})
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}

	response.Success(c, result)
}

// OpenAISIWCGenerateAuthURLRequest represents the request for generating a SIWC authorization URL.
type OpenAISIWCGenerateAuthURLRequest struct {
	ProxyID       *int64 `json:"proxy_id"`
	RedirectURI   string `json:"redirect_uri"`
	AgentNameHint string `json:"agent_name_hint"`
	AccountID     int64  `json:"account_id"`
}

// GenerateSIWCAuthURL generates an initial or reauth Sign in with ChatGPT (SIWC) URL.
// POST /api/v1/admin/openai/siwc/generate-auth-url (and /api/v1/openai/siwc/generate-auth-url)
func (h *OpenAIOAuthHandler) GenerateSIWCAuthURL(c *gin.Context) {
	var req OpenAISIWCGenerateAuthURLRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		req = OpenAISIWCGenerateAuthURLRequest{}
	}
	if req.AccountID < 0 {
		response.BadRequest(c, "Invalid account ID")
		return
	}
	if !allowAccountProxy(c, h.stewards, req.ProxyID) {
		return
	}

	input := &service.OpenAISIWCGenerateAuthURLInput{
		ProxyID:       req.ProxyID,
		RedirectURI:   req.RedirectURI,
		AgentNameHint: req.AgentNameHint,
	}

	if req.AccountID > 0 {
		if !h.allowAccount(c, req.AccountID) {
			return
		}
		if h.adminService == nil {
			response.BadRequest(c, "account lookup unavailable")
			return
		}
		account, err := h.adminService.GetAccount(c.Request.Context(), req.AccountID)
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		if account == nil || account.Platform != service.PlatformOpenAI || !account.IsOAuth() {
			response.BadRequest(c, "Account is not an OpenAI OAuth account")
			return
		}
		savedClientID := strings.TrimSpace(account.GetCredential("client_id"))
		if account.IsOpenAISIWC() && savedClientID != "" && savedClientID != openai.SIWCDynamicClientID {
			input.AccountID = account.ID
			input.SavedClientID = savedClientID
			input.SavedDeviceID = account.GetOpenAISIWCDeviceID()
		}
	}

	result, err := h.openaiOAuthService.GenerateSIWCAuthURL(c.Request.Context(), input)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}

	response.Success(c, result)
}

// OpenAISIWCExchangeCodeRequest represents the request for exchanging a SIWC callback code.
type OpenAISIWCExchangeCodeRequest struct {
	SessionID   string `json:"session_id" binding:"required"`
	Code        string `json:"code" binding:"required"`
	State       string `json:"state" binding:"required"`
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	ProxyID     *int64 `json:"proxy_id"`
}

// ExchangeSIWCCode exchanges a Sign in with ChatGPT authorization code for tokens.
// POST /api/v1/admin/openai/siwc/exchange-code (and /api/v1/openai/siwc/exchange-code)
func (h *OpenAIOAuthHandler) ExchangeSIWCCode(c *gin.Context) {
	var req OpenAISIWCExchangeCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request: "+err.Error())
		return
	}
	if !allowAccountProxy(c, h.stewards, req.ProxyID) {
		return
	}

	tokenInfo, err := h.openaiOAuthService.ExchangeSIWCCode(c.Request.Context(), &service.OpenAISIWCExchangeCodeInput{
		SessionID:   req.SessionID,
		Code:        req.Code,
		State:       req.State,
		ClientID:    req.ClientID,
		RedirectURI: req.RedirectURI,
		ProxyID:     req.ProxyID,
	})
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}

	response.Success(c, tokenInfo)
}
