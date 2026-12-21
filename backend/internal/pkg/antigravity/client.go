// Package antigravity provides a client for the Antigravity API.
package antigravity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jk-zhang-meta/berth/internal/pkg/proxyurl"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyutil"
	"github.com/jk-zhang-meta/berth/internal/pkg/servertiming"
	"github.com/jk-zhang-meta/berth/internal/util/logredact"
)

// ForbiddenError 表示上游返回 403 Forbidden
type ForbiddenError struct {
	StatusCode int
	Body       string
}

func (e *ForbiddenError) Error() string {
	return fmt.Sprintf("fetchAvailableModels 失败 (HTTP %d): %s", e.StatusCode, e.Body)
}

// NewAPIRequestWithURL 使用指定的 base URL 创建 Antigravity API 请求（v1internal 端点）
func NewAPIRequestWithURL(ctx context.Context, baseURL, action, accessToken string, body []byte) (*http.Request, error) {
	// 构建 URL，流式请求添加 ?alt=sse 参数
	apiURL := fmt.Sprintf("%s/v1internal:%s", baseURL, action)
	isStream := action == "streamGenerateContent"
	if isStream {
		apiURL += "?alt=sse"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	// 基础 Headers（与 Antigravity-Manager 保持一致，只设置这 3 个）
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

	return req, nil
}

// NewAPIRequest 使用默认 URL 创建 Antigravity API 请求（v1internal 端点）
// 向后兼容：仅使用默认 BaseURL
func NewAPIRequest(ctx context.Context, action, accessToken string, body []byte) (*http.Request, error) {
	return NewAPIRequestWithURL(ctx, BaseURL, action, accessToken, body)
}

// TokenResponse Google OAuth token 响应
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// UserInfo Google 用户信息
type UserInfo struct {
	Email      string `json:"email"`
	Name       string `json:"name,omitempty"`
	GivenName  string `json:"given_name,omitempty"`
	FamilyName string `json:"family_name,omitempty"`
	Picture    string `json:"picture,omitempty"`
}

// LoadCodeAssistRequest loadCodeAssist 请求
type LoadCodeAssistRequest struct {
	Metadata struct {
		IDEType    string `json:"ideType"`
		IDEVersion string `json:"ideVersion"`
		IDEName    string `json:"ideName"`
	} `json:"metadata"`
}

// TierInfo 账户类型信息
type TierInfo struct {
	ID          string `json:"id"`          // free-tier, g1-pro-tier, g1-ultra-tier
	Name        string `json:"name"`        // 显示名称
	Description string `json:"description"` // 描述
}

// UnmarshalJSON supports both legacy string tiers and object tiers.
func (t *TierInfo) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		return nil
	}
	if data[0] == '"' {
		var id string
		if err := json.Unmarshal(data, &id); err != nil {
			return err
		}
		t.ID = id
		return nil
	}
	type alias TierInfo
	var decoded alias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*t = TierInfo(decoded)
	return nil
}

// IneligibleTier 不符合条件的层级信息
type IneligibleTier struct {
	Tier *TierInfo `json:"tier,omitempty"`
	// ReasonCode 不符合条件的原因代码，如 INELIGIBLE_ACCOUNT
	ReasonCode    string `json:"reasonCode,omitempty"`
	ReasonMessage string `json:"reasonMessage,omitempty"`
}

// LoadCodeAssistResponse loadCodeAssist 响应
type LoadCodeAssistResponse struct {
	CloudAICompanionProject string            `json:"cloudaicompanionProject"`
	CurrentTier             *TierInfo         `json:"currentTier,omitempty"`
	PaidTier                *PaidTierInfo     `json:"paidTier,omitempty"`
	IneligibleTiers         []*IneligibleTier `json:"ineligibleTiers,omitempty"`
}

// PaidTierInfo 付费等级信息，包含 AI Credits 余额。
type PaidTierInfo struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Description      string            `json:"description"`
	AvailableCredits []AvailableCredit `json:"availableCredits,omitempty"`
}

// UnmarshalJSON 兼容 paidTier 既可能是字符串也可能是对象的情况。
func (p *PaidTierInfo) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		return nil
	}
	if data[0] == '"' {
		var id string
		if err := json.Unmarshal(data, &id); err != nil {
			return err
		}
		p.ID = id
		return nil
	}
	type alias PaidTierInfo
	var raw alias
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*p = PaidTierInfo(raw)
	return nil
}

// AvailableCredit 表示一条 AI Credits 余额记录。
type AvailableCredit struct {
	CreditType                  string `json:"creditType,omitempty"`
	CreditAmount                string `json:"creditAmount,omitempty"`
	MinimumCreditAmountForUsage string `json:"minimumCreditAmountForUsage,omitempty"`
}

// GetAmount 将 creditAmount 解析为浮点数。
func (c *AvailableCredit) GetAmount() float64 {
	if c.CreditAmount == "" {
		return 0
	}
	var value float64
	_, _ = fmt.Sscanf(c.CreditAmount, "%f", &value)
	return value
}

// GetMinimumAmount 将 minimumCreditAmountForUsage 解析为浮点数。
func (c *AvailableCredit) GetMinimumAmount() float64 {
	if c.MinimumCreditAmountForUsage == "" {
		return 0
	}
	var value float64
	_, _ = fmt.Sscanf(c.MinimumCreditAmountForUsage, "%f", &value)
	return value
}

// OnboardUserRequest onboardUser 请求
type OnboardUserRequest struct {
	TierID   string `json:"tierId"`
	Metadata struct {
		IDEType    string `json:"ideType"`
		Platform   string `json:"platform,omitempty"`
		PluginType string `json:"pluginType,omitempty"`
	} `json:"metadata"`
}

// OnboardUserResponse onboardUser 响应
type OnboardUserResponse struct {
	Name     string         `json:"name,omitempty"`
	Done     bool           `json:"done"`
	Response map[string]any `json:"response,omitempty"`
}

// GetTier 获取账户类型
// 优先返回 paidTier（付费订阅级别），否则返回 currentTier
func (r *LoadCodeAssistResponse) GetTier() string {
	if r.PaidTier != nil && r.PaidTier.ID != "" {
		return r.PaidTier.ID
	}
	if r.CurrentTier != nil {
		return r.CurrentTier.ID
	}
	return ""
}

// GetAvailableCredits 返回 paid tier 中的 AI Credits 余额列表。
func (r *LoadCodeAssistResponse) GetAvailableCredits() []AvailableCredit {
	if r.PaidTier == nil {
		return nil
	}
	return r.PaidTier.AvailableCredits
}

// TierIDToPlanType 将 tier ID 映射为用户可见的套餐名。
func TierIDToPlanType(tierID string) string {
	switch strings.ToLower(strings.TrimSpace(tierID)) {
	case "free-tier":
		return "Free"
	case "g1-pro-tier":
		return "Pro"
	case "g1-ultra-tier":
		return "Ultra"
	default:
		if tierID == "" {
			return "Free"
		}
		// Google 新增的细分档位（如 g1-ultra-lite-tier、g1-pro-plus-tier）仍归入 Ultra / Pro。
		if plan := paidPlanFromTierID(tierID); plan != "" {
			return plan
		}
		return tierID
	}
}

// paidPlanFromTierID 识别 g1-ultra-*-tier / g1-pro-*-tier 形式的付费档位 ID，未知时返回空串。
func paidPlanFromTierID(tierID string) string {
	id := strings.ToLower(strings.TrimSpace(tierID))
	if !strings.HasSuffix(id, "-tier") {
		return ""
	}
	switch {
	case strings.HasPrefix(id, "g1-ultra-"):
		return "Ultra"
	case strings.HasPrefix(id, "g1-pro-"):
		return "Pro"
	default:
		return ""
	}
}

// IsPaidPlanType 判断账号记录的 plan_type 是否为付费套餐，兼容旧记录里直接保存的档位 ID。
func IsPaidPlanType(planType string) bool {
	switch strings.ToLower(strings.TrimSpace(planType)) {
	case "pro", "ultra":
		return true
	}
	return paidPlanFromTierID(planType) != ""
}

// Client Antigravity API 客户端
type Client struct {
	httpClient *http.Client
}

const (
	// proxyDialTimeout 代理 TCP 连接超时（含代理握手），代理不通时快速失败
	proxyDialTimeout = 5 * time.Second
	// proxyTLSHandshakeTimeout 代理 TLS 握手超时
	proxyTLSHandshakeTimeout = 5 * time.Second
	// clientTimeout 整体请求超时（含连接、发送、等待响应、读取 body）
	clientTimeout = 10 * time.Second

	// EnvEdgeDataPlaneStrict mirrors service.EnvEdgeDataPlaneStrict without introducing an import cycle.
	EnvEdgeDataPlaneStrict = "EDGE_DATA_PLANE_STRICT"

	// MaxAuthResponseBytes caps 2xx OAuth/API JSON responses at 1 MiB.
	MaxAuthResponseBytes int64 = 1 << 20
	// MaxAuthErrorBodyBytes caps non-2xx error response body reads at 64 KiB.
	MaxAuthErrorBodyBytes int64 = 64 << 10

	maxOAuthErrorCodeSnippetBytes        = 128
	maxOAuthErrorDescriptionSnippetBytes = 512
	maxOAuthErrorFallbackSnippetBytes    = 256
)

var (
	// ErrDirectEgressBlocked is returned when EDGE_DATA_PLANE_STRICT=true and no proxy/edge transport is bound.
	ErrDirectEgressBlocked = errors.New("antigravity: direct central egress blocked when EDGE_DATA_PLANE_STRICT=true")
	// ErrPreSend marks a transport error proven to have occurred before any HTTP request bytes were written.
	ErrPreSend = errors.New("antigravity: oauth request aborted before write")
)

// TerminalOAuthGrantError identifies an explicit terminal rejection by Google's token endpoint.
// Generic invalid_grant without an explicit revoked/expired description or invalid_rapt subtype
// is NOT treated as terminal.
type TerminalOAuthGrantError string

func (e TerminalOAuthGrantError) Error() string { return string(e) }

// ParseTerminalOAuthGrantError conservatively classifies terminal Google OAuth token rejections.
// It never treats generic invalid_grant, non-JSON diagnostics, or transport failures as permanent revocation.
func ParseTerminalOAuthGrantError(status int, body []byte) TerminalOAuthGrantError {
	if status != http.StatusBadRequest && status != http.StatusUnauthorized && status != http.StatusForbidden {
		return ""
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return ""
	}
	rawCode, ok := payload["error"].(string)
	if !ok {
		return ""
	}
	code := strings.ToLower(strings.TrimSpace(rawCode))
	switch code {
	case "invalid_client", "unauthorized_client", "invalid_rapt", "token_revoked", "refresh_token_revoked", "refresh_token_expired":
		return TerminalOAuthGrantError(code)
	case "invalid_grant":
		if subtype, ok := payload["error_subtype"].(string); ok && strings.EqualFold(strings.TrimSpace(subtype), "invalid_rapt") {
			return TerminalOAuthGrantError("invalid_rapt")
		}
		if desc, ok := payload["error_description"].(string); ok {
			normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(desc)), ".")
			switch normalized {
			case "token has been expired or revoked",
				"refresh token expired",
				"refresh token revoked",
				"refresh token has been revoked":
				return TerminalOAuthGrantError("invalid_grant")
			}
		}
	}
	return ""
}

// IsTerminalOAuthGrantError reports whether err wraps an explicit TerminalOAuthGrantError.
func IsTerminalOAuthGrantError(err error) bool {
	var termErr TerminalOAuthGrantError
	return errors.As(err, &termErr) && termErr != ""
}

// OAuthHTTPStatusError represents a sanitized non-2xx HTTP response from Antigravity OAuth/API endpoints.
type OAuthHTTPStatusError struct {
	Op            string
	StatusCode    int
	Detail        string
	Header        http.Header
	TerminalGrant TerminalOAuthGrantError
}

func (e *OAuthHTTPStatusError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail == "" {
		return fmt.Sprintf("%s (HTTP %d)", e.Op, e.StatusCode)
	}
	return fmt.Sprintf("%s (HTTP %d): %s", e.Op, e.StatusCode, e.Detail)
}

func (e *OAuthHTTPStatusError) Unwrap() error {
	if e == nil || e.TerminalGrant == "" {
		return nil
	}
	return e.TerminalGrant
}

func noRedirectCheck(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func isEdgeDataPlaneStrict() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(EnvEdgeDataPlaneStrict)), "true")
}

func applyH1NoALPNTransport(tr *http.Transport, disableKeepAlives bool) {
	if tr == nil {
		return
	}
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	tr.Protocols = &protocols
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	} else {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.NextProtos = nil
	tr.TLSClientConfig.SessionTicketsDisabled = true
	tr.TLSClientConfig.ClientSessionCache = nil
	if disableKeepAlives {
		tr.DisableKeepAlives = true
		tr.MaxIdleConnsPerHost = -1
	}
}

func (c *Client) newOAuthHTTPClient(disableKeepAlives bool) (*http.Client, func()) {
	noop := func() {}
	if c == nil || c.httpClient == nil {
		tr := &http.Transport{
			DialContext:         (&net.Dialer{Timeout: proxyDialTimeout}).DialContext,
			TLSHandshakeTimeout: proxyTLSHandshakeTimeout,
		}
		applyH1NoALPNTransport(tr, disableKeepAlives)
		return &http.Client{
			Timeout:       clientTimeout,
			Transport:     tr,
			CheckRedirect: noRedirectCheck,
		}, tr.CloseIdleConnections
	}
	copied := *c.httpClient
	copied.CheckRedirect = noRedirectCheck

	switch rt := copied.Transport.(type) {
	case nil:
		var tr *http.Transport
		if defTr, ok := http.DefaultTransport.(*http.Transport); ok && defTr != nil {
			tr = defTr.Clone()
		} else {
			tr = &http.Transport{}
		}
		applyH1NoALPNTransport(tr, disableKeepAlives)
		copied.Transport = tr
		return &copied, tr.CloseIdleConnections
	case *http.Transport:
		tr := rt.Clone()
		applyH1NoALPNTransport(tr, disableKeepAlives)
		copied.Transport = tr
		return &copied, tr.CloseIdleConnections
	default:
		// Preserve custom RoundTrippers (e.g. Berth Edge Landing RoundTripper or test interceptors).
		return &copied, noop
	}
}

func readBoundedResponseBody(body io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// FormatOAuthErrorBody extracts a bounded, redacted summary from an OAuth/API error body.
// Never dumps raw credentials, unallowlisted JSON fields, malformed JSON, or huge HTML pages.
func FormatOAuthErrorBody(body []byte) string {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return ""
	}
	if json.Valid(trimmed) {
		var top map[string]any
		if err := json.Unmarshal(trimmed, &top); err == nil && top != nil {
			if errStr, ok := top["error"].(string); ok {
				code := strings.TrimSpace(logredact.RedactText(errStr))
				if len(code) > maxOAuthErrorCodeSnippetBytes {
					code = truncateUTF8Bytes(code, maxOAuthErrorCodeSnippetBytes-3) + "..."
				}
				desc := ""
				if descStr, ok := top["error_description"].(string); ok {
					desc = strings.TrimSpace(logredact.RedactText(descStr))
					if len(desc) > maxOAuthErrorDescriptionSnippetBytes {
						desc = truncateUTF8Bytes(desc, maxOAuthErrorDescriptionSnippetBytes-3) + "..."
					}
				}
				switch {
				case code != "" && desc != "" && !strings.EqualFold(code, desc):
					return code + ": " + desc
				case code != "":
					return code
				case desc != "":
					return desc
				default:
					return ""
				}
			}
			if errObj, ok := top["error"].(map[string]any); ok {
				parts := make([]string, 0, 3)
				if codeNum, ok := errObj["code"].(float64); ok && codeNum != 0 {
					parts = append(parts, fmt.Sprintf("code=%d", int(codeNum)))
				}
				if statusStr, ok := errObj["status"].(string); ok {
					st := strings.TrimSpace(logredact.RedactText(statusStr))
					if len(st) > 64 {
						st = truncateUTF8Bytes(st, 64)
					}
					if st != "" {
						parts = append(parts, "status="+st)
					}
				}
				if msgStr, ok := errObj["message"].(string); ok {
					msg := strings.TrimSpace(logredact.RedactText(msgStr))
					if len(msg) > maxOAuthErrorFallbackSnippetBytes {
						msg = truncateUTF8Bytes(msg, maxOAuthErrorFallbackSnippetBytes-3) + "..."
					}
					if msg != "" {
						parts = append(parts, msg)
					}
				}
				if len(parts) > 0 {
					return strings.Join(parts, ", ")
				}
			}
			if descStr, ok := top["error_description"].(string); ok {
				desc := strings.TrimSpace(logredact.RedactText(descStr))
				if len(desc) > maxOAuthErrorDescriptionSnippetBytes {
					desc = truncateUTF8Bytes(desc, maxOAuthErrorDescriptionSnippetBytes-3) + "..."
				}
				return desc
			}
		}
		return ""
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return ""
	}
	lower := strings.ToLower(string(trimmed[:min(len(trimmed), 256)]))
	if strings.Contains(lower, "<!doctype html") || strings.Contains(lower, "<html") || strings.Contains(lower, "<head") || strings.Contains(lower, "<body") {
		return "upstream returned HTML error page"
	}
	fallback := strings.Join(strings.Fields(logredact.RedactText(string(trimmed))), " ")
	if len(fallback) > maxOAuthErrorFallbackSnippetBytes {
		fallback = truncateUTF8Bytes(fallback, maxOAuthErrorFallbackSnippetBytes-3) + "..."
	}
	return fallback
}

func buildOAuthStatusError(op string, statusCode int, header http.Header, body []byte) *OAuthHTTPStatusError {
	termGrant := ParseTerminalOAuthGrantError(statusCode, body)
	detail := FormatOAuthErrorBody(body)
	if termGrant == "" && detail != "" && strings.Contains(strings.ToLower(detail), "invalid_grant") {
		// Prevent non-terminal generic invalid_grant strings from triggering legacy
		// substring-based permanent ban classifiers downstream.
		detail = replaceCaseInsensitive(detail, "invalid_grant", "oauth_grant_rejected_non_terminal")
	}
	var clonedHeader http.Header
	if header != nil {
		clonedHeader = header.Clone()
	}
	return &OAuthHTTPStatusError{
		Op:            op,
		StatusCode:    statusCode,
		Detail:        detail,
		Header:        clonedHeader,
		TerminalGrant: termGrant,
	}
}

func replaceCaseInsensitive(s, needle, replacement string) string {
	lowerS := strings.ToLower(s)
	lowerNeedle := strings.ToLower(needle)
	idx := strings.Index(lowerS, lowerNeedle)
	if idx < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(replacement))
	pos := 0
	for {
		idx := strings.Index(lowerS[pos:], lowerNeedle)
		if idx < 0 {
			b.WriteString(s[pos:])
			break
		}
		b.WriteString(s[pos : pos+idx])
		b.WriteString(replacement)
		pos += idx + len(needle)
	}
	return b.String()
}

func isProvenDialOrTLSError(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var certUnknown x509.UnknownAuthorityError
	if errors.As(err, &certUnknown) {
		return true
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return true
	}
	var certHost x509.HostnameError
	if errors.As(err, &certHost) {
		return true
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	var alertErr tls.AlertError
	return errors.As(err, &alertErr)
}

func NewClient(proxyURL string) (*Client, error) {
	client := &http.Client{
		Timeout:       clientTimeout,
		CheckRedirect: noRedirectCheck,
	}

	trimmed, parsed, err := proxyurl.Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	if edgeRT := proxyutil.NewEdgeRoundTripper(trimmed); edgeRT != nil {
		client.Timeout = 30 * time.Second
		client.Transport = edgeRT
		return &Client{httpClient: client}, nil
	}
	if parsed != nil {
		transport := &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: proxyDialTimeout,
			}).DialContext,
			TLSHandshakeTimeout: proxyTLSHandshakeTimeout,
		}
		applyH1NoALPNTransport(transport, false)
		if err := proxyutil.ConfigureTransportProxy(transport, parsed); err != nil {
			return nil, fmt.Errorf("configure proxy: %w", err)
		}
		client.Transport = transport
		return &Client{httpClient: client}, nil
	}
	if isEdgeDataPlaneStrict() {
		return nil, ErrDirectEgressBlocked
	}
	return &Client{
		httpClient: client,
	}, nil
}

// IsConnectionError 判断是否为连接错误（网络超时、DNS 失败、连接拒绝）
func IsConnectionError(err error) bool {
	if err == nil {
		return false
	}

	// 检查超时错误
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	// 检查连接错误（DNS 失败、连接拒绝）
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}

	// 检查 URL 错误
	var urlErr *url.Error
	return errors.As(err, &urlErr)
}

// shouldFallbackToNextURL 判断是否应切换到下一个 URL
// 与 Antigravity-Manager 保持一致：连接错误、429、408、404、5xx 触发 URL 降级
func shouldFallbackToNextURL(err error, statusCode int) bool {
	if IsConnectionError(err) {
		return true
	}
	return statusCode == http.StatusTooManyRequests ||
		statusCode == http.StatusRequestTimeout ||
		statusCode == http.StatusNotFound ||
		statusCode >= 500
}

// ExchangeCode 用 authorization code 交换 token
func (c *Client) ExchangeCode(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	clientSecret, err := getClientSecret()
	if err != nil {
		return nil, err
	}

	params := url.Values{}
	params.Set("client_id", ClientID)
	params.Set("client_secret", clientSecret)
	params.Set("code", code)
	params.Set("redirect_uri", RedirectURI)
	params.Set("grant_type", "authorization_code")
	params.Set("code_verifier", codeVerifier)

	var connected, wroteAny, tlsFailed atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				connected.Store(true)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				tlsFailed.Store(true)
			}
		},
		WroteHeaders: func() {
			connected.Store(true)
			wroteAny.Store(true)
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			connected.Store(true)
			wroteAny.Store(true)
		},
		GotFirstResponseByte: func() {
			connected.Store(true)
			wroteAny.Store(true)
		},
	}
	reqCtx := httptrace.WithClientTrace(ctx, trace)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, TokenURL, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

	httpClient, cleanup := c.newOAuthHTTPClient(true)
	defer cleanup()

	resp, err := servertiming.Do(httpClient, req)
	if err != nil {
		if !wroteAny.Load() && (tlsFailed.Load() || (!connected.Load() && isProvenDialOrTLSError(err))) {
			return nil, fmt.Errorf("token 交换请求失败: %w: %w", ErrPreSend, err)
		}
		return nil, fmt.Errorf("token 交换请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
		if readErr != nil {
			return nil, fmt.Errorf("读取响应失败: %w", readErr)
		}
		return nil, buildOAuthStatusError("token 交换失败", resp.StatusCode, resp.Header, errBody)
	}

	bodyBytes, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(bodyBytes, &tokenResp); err != nil {
		return nil, fmt.Errorf("token 解析失败: %w", err)
	}
	if err := validateTokenResponse(&tokenResp); err != nil {
		return nil, fmt.Errorf("token 交换失败: %w", err)
	}

	return &tokenResp, nil
}

func validateTokenResponse(tokenResp *TokenResponse) error {
	if tokenResp == nil {
		return errors.New("token response is empty")
	}
	tokenResp.AccessToken = strings.TrimSpace(tokenResp.AccessToken)
	if tokenResp.AccessToken == "" {
		return errors.New("token response missing access_token")
	}
	if tokenResp.ExpiresIn <= 0 {
		return fmt.Errorf("token response invalid expires_in: %d", tokenResp.ExpiresIn)
	}
	return nil
}

// RefreshToken 刷新 access_token
func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	clientSecret, err := getClientSecret()
	if err != nil {
		return nil, err
	}

	params := url.Values{}
	params.Set("client_id", ClientID)
	params.Set("client_secret", clientSecret)
	params.Set("refresh_token", refreshToken)
	params.Set("grant_type", "refresh_token")

	var connected, wroteAny, tlsFailed atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				connected.Store(true)
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				tlsFailed.Store(true)
			}
		},
		WroteHeaders: func() {
			connected.Store(true)
			wroteAny.Store(true)
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			connected.Store(true)
			wroteAny.Store(true)
		},
		GotFirstResponseByte: func() {
			connected.Store(true)
			wroteAny.Store(true)
		},
	}
	reqCtx := httptrace.WithClientTrace(ctx, trace)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, TokenURL, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

	httpClient, cleanup := c.newOAuthHTTPClient(true)
	defer cleanup()

	resp, err := servertiming.Do(httpClient, req)
	if err != nil {
		if !wroteAny.Load() && (tlsFailed.Load() || (!connected.Load() && isProvenDialOrTLSError(err))) {
			return nil, fmt.Errorf("token 刷新请求失败: %w: %w", ErrPreSend, err)
		}
		return nil, fmt.Errorf("token 刷新请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
		if readErr != nil {
			return nil, fmt.Errorf("读取响应失败: %w", readErr)
		}
		return nil, buildOAuthStatusError("token 刷新失败", resp.StatusCode, resp.Header, errBody)
	}

	bodyBytes, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}

	var tokenResp TokenResponse
	if err := json.Unmarshal(bodyBytes, &tokenResp); err != nil {
		return nil, fmt.Errorf("token 解析失败: %w", err)
	}
	if err := validateTokenResponse(&tokenResp); err != nil {
		return nil, fmt.Errorf("token 刷新失败: %w", err)
	}

	return &tokenResp, nil
}

// GetUserInfo 获取用户信息
func (c *Client) GetUserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, UserInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

	httpClient, cleanup := c.newOAuthHTTPClient(false)
	defer cleanup()

	resp, err := servertiming.Do(httpClient, req)
	if err != nil {
		return nil, fmt.Errorf("用户信息请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
		if readErr != nil {
			return nil, fmt.Errorf("读取响应失败: %w", readErr)
		}
		return nil, buildOAuthStatusError("获取用户信息失败", resp.StatusCode, resp.Header, errBody)
	}

	bodyBytes, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}

	var userInfo UserInfo
	if err := json.Unmarshal(bodyBytes, &userInfo); err != nil {
		return nil, fmt.Errorf("用户信息解析失败: %w", err)
	}

	return &userInfo, nil
}

// LoadCodeAssist 获取账户信息，返回解析后的结构体和原始 JSON
// 支持 URL fallback：sandbox → daily → prod
func (c *Client) LoadCodeAssist(ctx context.Context, accessToken string) (*LoadCodeAssistResponse, map[string]any, error) {
	reqBody := LoadCodeAssistRequest{}
	reqBody.Metadata.IDEType = "ANTIGRAVITY"
	reqBody.Metadata.IDEVersion = GetUserAgentVersionForContext(ctx)
	reqBody.Metadata.IDEName = "antigravity"

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, fmt.Errorf("序列化请求失败: %w", err)
	}

	httpClient, cleanup := c.newOAuthHTTPClient(false)
	defer cleanup()

	// 固定顺序：prod -> daily
	availableURLs := BaseURLs

	var lastErr error
	for urlIdx, baseURL := range availableURLs {
		apiURL := baseURL + "/v1internal:loadCodeAssist"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(string(bodyBytes)))
		if err != nil {
			lastErr = fmt.Errorf("创建请求失败: %w", err)
			continue
		}
		req.GetBody = nil
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

		resp, err := servertiming.Do(httpClient, req)
		if err != nil {
			lastErr = fmt.Errorf("loadCodeAssist 请求失败: %w", err)
			if shouldFallbackToNextURL(err, 0) && urlIdx < len(availableURLs)-1 {
				log.Printf("[antigravity] loadCodeAssist URL fallback: %s -> %s", baseURL, availableURLs[urlIdx+1])
				continue
			}
			return nil, nil, lastErr
		}

		// 检查是否需要 URL 降级
		if shouldFallbackToNextURL(nil, resp.StatusCode) && urlIdx < len(availableURLs)-1 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
			_ = resp.Body.Close()
			log.Printf("[antigravity] loadCodeAssist URL fallback (HTTP %d): %s -> %s", resp.StatusCode, baseURL, availableURLs[urlIdx+1])
			continue
		}

		if resp.StatusCode != http.StatusOK {
			errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
			_ = resp.Body.Close()
			if readErr != nil {
				return nil, nil, fmt.Errorf("读取响应失败: %w", readErr)
			}
			return nil, nil, buildOAuthStatusError("loadCodeAssist 失败", resp.StatusCode, resp.Header, errBody)
		}

		respBodyBytes, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
		_ = resp.Body.Close() // 立即关闭，避免循环内 defer 导致的资源泄漏
		if err != nil {
			return nil, nil, fmt.Errorf("读取响应失败: %w", err)
		}

		var loadResp LoadCodeAssistResponse
		if err := json.Unmarshal(respBodyBytes, &loadResp); err != nil {
			return nil, nil, fmt.Errorf("响应解析失败: %w", err)
		}

		// 解析原始 JSON 为 map
		var rawResp map[string]any
		_ = json.Unmarshal(respBodyBytes, &rawResp)

		// 标记成功的 URL，下次优先使用
		DefaultURLAvailability.MarkSuccess(baseURL)
		return &loadResp, rawResp, nil
	}

	return nil, nil, lastErr
}

// OnboardUser 触发账号 onboarding，并返回 project_id
// 说明：
// 1) 部分账号 loadCodeAssist 不会立即返回 cloudaicompanionProject；
// 2) 这时需要调用 onboardUser 完成初始化，之后才能拿到 project_id。
func (c *Client) OnboardUser(ctx context.Context, accessToken, tierID string) (string, error) {
	tierID = strings.TrimSpace(tierID)
	if tierID == "" {
		return "", fmt.Errorf("tier_id 为空")
	}

	reqBody := OnboardUserRequest{TierID: tierID}
	reqBody.Metadata.IDEType = "ANTIGRAVITY"
	reqBody.Metadata.Platform = "PLATFORM_UNSPECIFIED"
	reqBody.Metadata.PluginType = "GEMINI"

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("序列化请求失败: %w", err)
	}

	httpClient, cleanup := c.newOAuthHTTPClient(false)
	defer cleanup()

	availableURLs := BaseURLs
	var lastErr error

	for urlIdx, baseURL := range availableURLs {
		apiURL := baseURL + "/v1internal:onboardUser"

		for attempt := 1; attempt <= 5; attempt++ {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(bodyBytes))
			if err != nil {
				lastErr = fmt.Errorf("创建请求失败: %w", err)
				break
			}
			req.GetBody = nil
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

			resp, err := servertiming.Do(httpClient, req)
			if err != nil {
				lastErr = fmt.Errorf("onboardUser 请求失败: %w", err)
				if shouldFallbackToNextURL(err, 0) && urlIdx < len(availableURLs)-1 {
					log.Printf("[antigravity] onboardUser URL fallback: %s -> %s", baseURL, availableURLs[urlIdx+1])
					break
				}
				return "", lastErr
			}

			if shouldFallbackToNextURL(nil, resp.StatusCode) && urlIdx < len(availableURLs)-1 {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
				_ = resp.Body.Close()
				log.Printf("[antigravity] onboardUser URL fallback (HTTP %d): %s -> %s", resp.StatusCode, baseURL, availableURLs[urlIdx+1])
				break
			}

			if resp.StatusCode != http.StatusOK {
				errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
				_ = resp.Body.Close()
				if readErr != nil {
					return "", fmt.Errorf("读取响应失败: %w", readErr)
				}
				lastErr = buildOAuthStatusError("onboardUser 失败", resp.StatusCode, resp.Header, errBody)
				return "", lastErr
			}

			respBodyBytes, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
			_ = resp.Body.Close()
			if err != nil {
				return "", fmt.Errorf("读取响应失败: %w", err)
			}

			var onboardResp OnboardUserResponse
			if err := json.Unmarshal(respBodyBytes, &onboardResp); err != nil {
				lastErr = fmt.Errorf("onboardUser 响应解析失败: %w", err)
				return "", lastErr
			}

			if onboardResp.Done {
				if projectID := extractProjectIDFromOnboardResponse(onboardResp.Response); projectID != "" {
					DefaultURLAvailability.MarkSuccess(baseURL)
					return projectID, nil
				}
				lastErr = fmt.Errorf("onboardUser 完成但未返回 project_id")
				return "", lastErr
			}

			// done=false 时等待后重试，避免在上游仍未完成时提前结束轮询。
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-timer.C:
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return "", ctx.Err()
			}
		}
	}

	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("onboardUser 未返回 project_id")
}

func extractProjectIDFromOnboardResponse(resp map[string]any) string {
	if len(resp) == 0 {
		return ""
	}

	if v, ok := resp["cloudaicompanionProject"]; ok {
		switch project := v.(type) {
		case string:
			return strings.TrimSpace(project)
		case map[string]any:
			if id, ok := project["id"].(string); ok {
				return strings.TrimSpace(id)
			}
		}
	}

	return ""
}

// ModelQuotaInfo 模型配额信息
type ModelQuotaInfo struct {
	RemainingFraction float64 `json:"remainingFraction"`
	ResetTime         string  `json:"resetTime,omitempty"`
}

// ModelInfo 模型信息
type ModelInfo struct {
	QuotaInfo          *ModelQuotaInfo `json:"quotaInfo,omitempty"`
	DisplayName        string          `json:"displayName,omitempty"`
	SupportsImages     *bool           `json:"supportsImages,omitempty"`
	SupportsThinking   *bool           `json:"supportsThinking,omitempty"`
	ThinkingBudget     *int            `json:"thinkingBudget,omitempty"`
	Recommended        *bool           `json:"recommended,omitempty"`
	MaxTokens          *int            `json:"maxTokens,omitempty"`
	MaxOutputTokens    *int            `json:"maxOutputTokens,omitempty"`
	SupportedMimeTypes map[string]bool `json:"supportedMimeTypes,omitempty"`
}

// DeprecatedModelInfo 废弃模型转发信息
type DeprecatedModelInfo struct {
	NewModelID string `json:"newModelId"`
}

// FetchAvailableModelsRequest fetchAvailableModels 请求
type FetchAvailableModelsRequest struct {
	Project string `json:"project"`
}

// FetchAvailableModelsResponse fetchAvailableModels 响应
type FetchAvailableModelsResponse struct {
	Models             map[string]ModelInfo           `json:"models"`
	DeprecatedModelIDs map[string]DeprecatedModelInfo `json:"deprecatedModelIds,omitempty"`
}

// FetchAvailableModels 获取可用模型和配额信息，返回解析后的结构体和原始 JSON
// 保留旧调用的 URL fallback：prod → daily。
func (c *Client) FetchAvailableModels(ctx context.Context, accessToken, projectID string, bodyLimit int64) (*FetchAvailableModelsResponse, map[string]any, error) {
	return c.fetchAvailableModels(ctx, BaseURLs, accessToken, projectID, bodyLimit, false)
}

// FetchAvailableModelsFromURL 获取指定端点的模型目录，不回退到其他端点。
// 模型发现应使用与生成请求相同的端点，避免返回该端点无法访问的模型。
func (c *Client) FetchAvailableModelsFromURL(ctx context.Context, baseURL, accessToken, projectID string, bodyLimit int64) (*FetchAvailableModelsResponse, map[string]any, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, nil, errors.New("fetchAvailableModels base URL is required")
	}
	return c.fetchAvailableModels(ctx, []string{baseURL}, accessToken, projectID, bodyLimit, true)
}

func (c *Client) fetchAvailableModels(ctx context.Context, availableURLs []string, accessToken, projectID string, bodyLimit int64, fixedEndpoint bool) (*FetchAvailableModelsResponse, map[string]any, error) {
	if c == nil || c.httpClient == nil {
		return nil, nil, errors.New("antigravity client is not configured")
	}
	if bodyLimit <= 0 {
		return nil, nil, errors.New("fetchAvailableModels body limit must be positive")
	}

	reqBody := FetchAvailableModelsRequest{Project: projectID}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, fmt.Errorf("序列化请求失败: %w", err)
	}

	fetchClient := c.fetchAvailableModelsHTTPClient()
	if fixedEndpoint {
		fetchClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	var lastErr error
	for urlIdx, baseURL := range availableURLs {
		apiURL := baseURL + "/v1internal:fetchAvailableModels"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, strings.NewReader(string(bodyBytes)))
		if err != nil {
			lastErr = fmt.Errorf("创建请求失败: %w", err)
			continue
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", GetUserAgentForContext(ctx))

		resp, err := servertiming.Do(fetchClient, req)
		if err != nil {
			lastErr = fmt.Errorf("fetchAvailableModels 请求失败: %w", err)
			if shouldFallbackToNextURL(err, 0) && urlIdx < len(availableURLs)-1 {
				log.Printf("[antigravity] fetchAvailableModels URL fallback: %s -> %s", baseURL, availableURLs[urlIdx+1])
				continue
			}
			return nil, nil, lastErr
		}

		respBodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, bodyLimit+1))
		_ = resp.Body.Close() // 立即关闭，避免循环内 defer 导致的资源泄漏
		if err != nil {
			return nil, nil, fmt.Errorf("读取响应失败: %w", err)
		}
		if int64(len(respBodyBytes)) > bodyLimit {
			return nil, nil, fmt.Errorf("响应超过 %d 字节", bodyLimit)
		}

		// 检查是否需要 URL 降级
		if shouldFallbackToNextURL(nil, resp.StatusCode) && urlIdx < len(availableURLs)-1 {
			log.Printf("[antigravity] fetchAvailableModels URL fallback (HTTP %d): %s -> %s", resp.StatusCode, baseURL, availableURLs[urlIdx+1])
			continue
		}

		if resp.StatusCode == http.StatusForbidden {
			return nil, nil, &ForbiddenError{
				StatusCode: resp.StatusCode,
				Body:       string(respBodyBytes),
			}
		}

		if resp.StatusCode != http.StatusOK {
			return nil, nil, fmt.Errorf("fetchAvailableModels 失败 (HTTP %d): %s", resp.StatusCode, string(respBodyBytes))
		}

		var modelsResp FetchAvailableModelsResponse
		if err := json.Unmarshal(respBodyBytes, &modelsResp); err != nil {
			return nil, nil, fmt.Errorf("响应解析失败: %w", err)
		}

		// 解析原始 JSON 为 map
		var rawResp map[string]any
		_ = json.Unmarshal(respBodyBytes, &rawResp)

		// 标记成功的 URL，下次优先使用
		DefaultURLAvailability.MarkSuccess(baseURL)
		return &modelsResp, rawResp, nil
	}

	return nil, nil, lastErr
}

func (c *Client) fetchAvailableModelsHTTPClient() *http.Client {
	fetchClient := *c.httpClient
	fetchClient.CheckRedirect = checkFetchAvailableModelsRedirect
	return &fetchClient
}

func checkFetchAvailableModelsRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req == nil || req.URL == nil {
		return errors.New("redirect url is nil")
	}
	if !isAllowedFetchAvailableModelsRedirectHost(req.URL.Hostname()) {
		return fmt.Errorf("redirect to unsupported host: %s", req.URL.Hostname())
	}
	return nil
}

func isAllowedFetchAvailableModelsRedirectHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, baseURL := range BaseURLs {
		parsed, err := url.Parse(baseURL)
		if err != nil {
			continue
		}
		if strings.EqualFold(host, parsed.Hostname()) {
			return true
		}
	}
	return false
}

// ── Privacy API ──────────────────────────────────────────────────────

// privacyBaseURL 隐私设置 API 仅使用 daily 端点（与 Antigravity 客户端行为一致）
const privacyBaseURL = antigravityDailyBaseURL

// SetUserSettingsRequest setUserSettings 请求体
type SetUserSettingsRequest struct {
	UserSettings map[string]any `json:"user_settings"`
}

// FetchUserInfoRequest fetchUserInfo 请求体
type FetchUserInfoRequest struct {
	Project string `json:"project"`
}

// FetchUserInfoResponse fetchUserInfo 响应体
type FetchUserInfoResponse struct {
	UserSettings map[string]any `json:"userSettings,omitempty"`
	RegionCode   string         `json:"regionCode,omitempty"`
}

// IsPrivate 判断隐私是否已设置：userSettings 为空或不含 telemetryEnabled 表示已设置
func (r *FetchUserInfoResponse) IsPrivate() bool {
	if r == nil || r.UserSettings == nil {
		return true
	}
	_, hasTelemetry := r.UserSettings["telemetryEnabled"]
	return !hasTelemetry
}

// SetUserSettingsResponse setUserSettings 响应体
type SetUserSettingsResponse struct {
	UserSettings map[string]any `json:"userSettings,omitempty"`
}

// IsSuccess 判断 setUserSettings 是否成功：返回 {"userSettings":{}} 且无 telemetryEnabled
func (r *SetUserSettingsResponse) IsSuccess() bool {
	if r == nil {
		return false
	}
	// userSettings 为 nil 或空 map 均视为成功
	if len(r.UserSettings) == 0 {
		return true
	}
	// 如果包含 telemetryEnabled 字段，说明未成功清除
	_, hasTelemetry := r.UserSettings["telemetryEnabled"]
	return !hasTelemetry
}

// SetUserSettings 调用 setUserSettings API 设置用户隐私，返回解析后的响应
func (c *Client) SetUserSettings(ctx context.Context, accessToken string) (*SetUserSettingsResponse, error) {
	// 发送空 user_settings 以清除隐私设置
	payload := SetUserSettingsRequest{UserSettings: map[string]any{}}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("序列化请求失败: %w", err)
	}

	apiURL := privacyBaseURL + "/v1internal:setUserSettings"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", GetUserAgentForContext(ctx))
	req.Header.Set("X-Goog-Api-Client", "gl-node/22.21.1")
	req.Host = "daily-cloudcode-pa.googleapis.com"

	httpClient, cleanup := c.newOAuthHTTPClient(false)
	defer cleanup()

	resp, err := servertiming.Do(httpClient, req)
	if err != nil {
		return nil, fmt.Errorf("setUserSettings 请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
		if readErr != nil {
			return nil, fmt.Errorf("读取响应失败: %w", readErr)
		}
		return nil, buildOAuthStatusError("setUserSettings 失败", resp.StatusCode, resp.Header, errBody)
	}

	respBody, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}

	var result SetUserSettingsResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("响应解析失败: %w", err)
	}

	return &result, nil
}

// FetchUserInfo 调用 fetchUserInfo API 获取用户隐私设置状态
func (c *Client) FetchUserInfo(ctx context.Context, accessToken, projectID string) (*FetchUserInfoResponse, error) {
	reqBody := FetchUserInfoRequest{Project: projectID}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("序列化请求失败: %w", err)
	}

	apiURL := privacyBaseURL + "/v1internal:fetchUserInfo"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %w", err)
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", GetUserAgentForContext(ctx))
	req.Header.Set("X-Goog-Api-Client", "gl-node/22.21.1")
	req.Host = "daily-cloudcode-pa.googleapis.com"

	httpClient, cleanup := c.newOAuthHTTPClient(false)
	defer cleanup()

	resp, err := servertiming.Do(httpClient, req)
	if err != nil {
		return nil, fmt.Errorf("fetchUserInfo 请求失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxAuthErrorBodyBytes))
		if readErr != nil {
			return nil, fmt.Errorf("读取响应失败: %w", readErr)
		}
		return nil, buildOAuthStatusError("fetchUserInfo 失败", resp.StatusCode, resp.Header, errBody)
	}

	respBody, err := readBoundedResponseBody(resp.Body, MaxAuthResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}

	var result FetchUserInfoResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, fmt.Errorf("响应解析失败: %w", err)
	}

	return &result, nil
}
