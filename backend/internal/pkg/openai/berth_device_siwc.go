package openai

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Codex Device Code Auth (deviceauth) constants.
const (
	DeviceAuthIssuer              = "https://auth.openai.com"
	DeviceAuthUserCodeURL         = "https://auth.openai.com/api/accounts/deviceauth/usercode"
	DeviceAuthTokenURL            = "https://auth.openai.com/api/accounts/deviceauth/token"
	DeviceAuthVerificationURL     = "https://auth.openai.com/codex/device"
	DeviceAuthCallbackRedirectURI = "https://auth.openai.com/deviceauth/callback"
	DeviceAuthSessionTTL          = 15 * time.Minute
	DeviceAuthDefaultInterval     = 5
)

// Sign in with ChatGPT (SIWC / dynamic_agent_client) constants.
const (
	SIWCDynamicClientID      = "dynamic_agent_client"
	SIWCDefaultAgentNameHint = "Berth"
	SIWCAuthorizeURL         = "https://auth.openai.com/api/accounts/authorize"
	SIWCTokenURL             = "https://auth.openai.com/api/accounts/oauth/token"
	SIWCResource             = "https://api.openai.com/v1"
	SIWCRedirectURI          = "http://127.0.0.1:1455/auth/callback"
	SIWCDirectTokenScope     = "chatgpt.tokens.use.direct"
	SIWCScope                = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
	SIWCExpiryMargin         = 3 * time.Minute
	SIWCRefreshLead          = 5 * time.Minute
	SIWCSessionTTL           = 30 * time.Minute
)

var siwcUUIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsValidUUID reports whether raw is a canonical 36-char UUID string.
func IsValidUUID(raw string) bool {
	return siwcUUIDPattern.MatchString(strings.TrimSpace(raw))
}

// GenerateSIWCDeviceUUID generates a canonical lowercase RFC 4122 UUIDv4.
func GenerateSIWCDeviceUUID() (string, error) {
	b, err := GenerateRandomBytes(16)
	if err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}

// GenerateSIWCRandomBase64URL generates a 32-byte cryptographically random unpadded base64url string
// used for SIWC state and nonce parameters.
func GenerateSIWCRandomBase64URL() (string, error) {
	b, err := GenerateRandomBytes(32)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// GenerateSIWCCodeVerifier generates a 96-byte (128 base64url chars) PKCE verifier for SIWC.
func GenerateSIWCCodeVerifier() (string, error) {
	b, err := GenerateRandomBytes(96)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DeviceUserCodeResponse is the normalized response from POST /api/accounts/deviceauth/usercode.
type DeviceUserCodeResponse struct {
	DeviceAuthID string `json:"device_auth_id"`
	UserCode     string `json:"user_code"`
	Interval     int    `json:"interval"`
}

// ParseDeviceUserCodeResponse parses the OpenAI deviceauth usercode JSON response,
// supporting both user_code and usercode aliases and string-or-integer interval values.
func ParseDeviceUserCodeResponse(body []byte) (*DeviceUserCodeResponse, error) {
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil, fmt.Errorf("invalid device auth usercode response JSON")
	}

	var deviceAuthID string
	if v, ok := raw["device_auth_id"]; ok {
		if err := json.Unmarshal(v, &deviceAuthID); err != nil {
			return nil, fmt.Errorf("invalid device_auth_id: %w", err)
		}
	}
	deviceAuthID = strings.TrimSpace(deviceAuthID)
	if deviceAuthID == "" {
		return nil, fmt.Errorf("device auth response missing device_auth_id")
	}

	var userCode string
	if v, ok := raw["user_code"]; ok {
		if err := json.Unmarshal(v, &userCode); err != nil {
			return nil, fmt.Errorf("invalid user_code: %w", err)
		}
	}
	if strings.TrimSpace(userCode) == "" {
		if v, ok := raw["usercode"]; ok {
			if err := json.Unmarshal(v, &userCode); err != nil {
				return nil, fmt.Errorf("invalid usercode: %w", err)
			}
		}
	}
	userCode = strings.TrimSpace(userCode)
	if userCode == "" {
		return nil, fmt.Errorf("device auth response missing user_code")
	}

	interval := DeviceAuthDefaultInterval
	if v, ok := raw["interval"]; ok {
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			parsed, err := parseFlexiblePositiveInt(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid device auth interval: %w", err)
			}
			if parsed > 0 {
				interval = parsed
			}
		}
	}

	return &DeviceUserCodeResponse{
		DeviceAuthID: deviceAuthID,
		UserCode:     userCode,
		Interval:     interval,
	}, nil
}

func parseFlexiblePositiveInt(raw []byte) (int, error) {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		s := strings.TrimSpace(asString)
		if s == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid numeric string %q", asString)
		}
		return n, nil
	}
	var asNum json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&asNum); err == nil {
		if n, err := asNum.Int64(); err == nil && n >= 0 && n <= math.MaxInt {
			return int(n), nil
		}
		if f, err := asNum.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 && f == math.Trunc(f) && f <= float64(math.MaxInt) {
			return int(f), nil
		}
	}
	return 0, fmt.Errorf("expected string or integer interval")
}

// DeviceCodeTokenPollResponse is returned by POST /api/accounts/deviceauth/token on 2xx.
type DeviceCodeTokenPollResponse struct {
	AuthorizationCode string `json:"authorization_code"`
	CodeChallenge     string `json:"code_challenge"`
	CodeVerifier      string `json:"code_verifier"`
}

// DeviceAuthSession stores an active Codex device code login session.
type DeviceAuthSession struct {
	DeviceAuthID    string    `json:"device_auth_id"`
	UserCode        string    `json:"user_code"`
	VerificationURL string    `json:"verification_url"`
	Interval        int       `json:"interval"`
	ClientID        string    `json:"client_id"`
	ProxyURL        string    `json:"proxy_url,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// DeviceSessionStore manages active device code auth sessions in memory.
type DeviceSessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*DeviceAuthSession
	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewDeviceSessionStore creates a DeviceSessionStore with periodic expiry cleanup.
func NewDeviceSessionStore() *DeviceSessionStore {
	store := &DeviceSessionStore{
		sessions: make(map[string]*DeviceAuthSession),
		stopCh:   make(chan struct{}),
	}
	go store.cleanup()
	return store
}

func (s *DeviceSessionStore) isExpired(session *DeviceAuthSession, now time.Time) bool {
	if session == nil {
		return true
	}
	if !session.ExpiresAt.IsZero() {
		return !now.Before(session.ExpiresAt)
	}
	return now.Sub(session.CreatedAt) > DeviceAuthSessionTTL
}

// Set stores a device auth session.
func (s *DeviceSessionStore) Set(sessionID string, session *DeviceAuthSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sessionID] = session
}

// Get retrieves a device auth session without consuming it.
// Returns (session, exists, expired) so callers can distinguish expired vs unknown sessions.
func (s *DeviceSessionStore) Get(sessionID string) (*DeviceAuthSession, bool, bool) {
	s.mu.RLock()
	session, ok := s.sessions[sessionID]
	if !ok {
		s.mu.RUnlock()
		return nil, false, false
	}
	expired := s.isExpired(session, time.Now())
	s.mu.RUnlock()
	if expired {
		s.Delete(sessionID)
		return nil, true, true
	}
	return session, true, false
}

// TryConsume atomically retrieves and deletes an unexpired device auth session.
func (s *DeviceSessionStore) TryConsume(sessionID string) (*DeviceAuthSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[sessionID]
	if !ok {
		return nil, false
	}
	delete(s.sessions, sessionID)
	if s.isExpired(session, time.Now()) {
		return nil, false
	}
	return session, true
}

// Delete removes a device auth session.
func (s *DeviceSessionStore) Delete(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sessionID)
}

// Stop stops the background cleanup goroutine.
func (s *DeviceSessionStore) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

func (s *DeviceSessionStore) cleanup() {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			now := time.Now()
			s.mu.Lock()
			for id, session := range s.sessions {
				if s.isExpired(session, now) {
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
		}
	}
}

// SIWCAuthURLOptions configures SIWC initial or reauthorization URL generation.
type SIWCAuthURLOptions struct {
	ClientID      string
	AgentNameHint string
	DeviceID      string
	State         string
	Nonce         string
	CodeChallenge string
	RedirectURI   string
}

// BuildSIWCAuthorizationURL builds an initial SIWC dynamic_agent_client authorization URL.
func BuildSIWCAuthorizationURL(opts SIWCAuthURLOptions) (string, error) {
	deviceID := strings.TrimSpace(opts.DeviceID)
	if !IsValidUUID(deviceID) {
		return "", fmt.Errorf("Sign in with ChatGPT requires a valid device UUID")
	}
	state := strings.TrimSpace(opts.State)
	if state == "" {
		return "", fmt.Errorf("state is required")
	}
	nonce := strings.TrimSpace(opts.Nonce)
	if nonce == "" {
		return "", fmt.Errorf("nonce is required")
	}
	challenge := strings.TrimSpace(opts.CodeChallenge)
	if challenge == "" {
		return "", fmt.Errorf("code_challenge is required")
	}
	redirectURI := strings.TrimSpace(opts.RedirectURI)
	if redirectURI == "" {
		redirectURI = SIWCRedirectURI
	}
	agentNameHint := strings.TrimSpace(opts.AgentNameHint)
	if agentNameHint == "" {
		agentNameHint = SIWCDefaultAgentNameHint
	}

	params := url.Values{
		"client_id":             {SIWCDynamicClientID},
		"agent_name_hint":       {agentNameHint},
		"ext_agent_host_id":     {"urn:uuid:" + strings.ToLower(deviceID)},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"resource":              {SIWCResource},
		"scope":                 {SIWCScope},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"nonce":                 {nonce},
	}
	return fmt.Sprintf("%s?%s", SIWCAuthorizeURL, params.Encode()), nil
}

// BuildSIWCReauthURL builds a SIWC reauthorization URL reusing the saved issued client_id
// and omitting agent_name_hint.
func BuildSIWCReauthURL(opts SIWCAuthURLOptions) (string, error) {
	clientID := strings.TrimSpace(opts.ClientID)
	if clientID == "" || clientID == SIWCDynamicClientID {
		return "", fmt.Errorf("SIWC reauthorization requires the saved issued client ID")
	}
	rawURL, err := BuildSIWCAuthorizationURL(opts)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse SIWC authorization URL: %w", err)
	}
	q := parsed.Query()
	q.Set("client_id", clientID)
	q.Del("agent_name_hint")
	parsed.RawQuery = q.Encode()
	return parsed.String(), nil
}

// SIWCTokenResponse holds validated token fields from POST /api/accounts/oauth/token.
type SIWCTokenResponse struct {
	AccessToken       string
	RefreshToken      string
	IDToken           string
	TokenType         string
	ExpiresIn         int64
	Scope             string
	Scopes            []string
	EarliestRefreshAt string
}

// ParseSIWCTokenResponse strictly validates an OpenAI SIWC token response payload.
// On exchange (requireIDToken=true), id_token and scope (containing chatgpt.tokens.use.direct)
// are required. On refresh (requireIDToken=false), id_token is optional and an omitted scope
// is allowed, while a present scope must still contain chatgpt.tokens.use.direct.
func ParseSIWCTokenResponse(body []byte, requireIDToken bool) (*SIWCTokenResponse, error) {
	trimmedBody := bytes.TrimSpace(body)
	if len(trimmedBody) == 0 || trimmedBody[0] != '{' {
		return nil, fmt.Errorf("failed to parse SIWC token response: expected a JSON object")
	}
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmedBody))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil, fmt.Errorf("failed to parse SIWC token response: expected a JSON object")
	}

	accessToken, err := parseRequiredJSONString(raw, "access_token")
	if err != nil {
		return nil, fmt.Errorf("OpenAI OAuth token response has invalid access_token")
	}
	refreshToken, err := parseRequiredJSONString(raw, "refresh_token")
	if err != nil {
		return nil, fmt.Errorf("OpenAI OAuth token response has invalid refresh_token")
	}

	var idToken string
	if v, ok := raw["id_token"]; ok {
		trimmed := bytes.TrimSpace(v)
		if !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &idToken); err != nil {
				return nil, fmt.Errorf("OpenAI OAuth token response has invalid id_token")
			}
		}
	}
	if requireIDToken && strings.TrimSpace(idToken) == "" {
		return nil, fmt.Errorf("OpenAI OAuth token response did not contain an ID token")
	}

	var tokenType string
	if v, ok := raw["token_type"]; ok {
		_ = json.Unmarshal(v, &tokenType)
	}

	scopeRaw, scopePresent := raw["scope"]
	var scope string
	if requireIDToken || scopePresent {
		if !scopePresent {
			return nil, fmt.Errorf("OpenAI OAuth token response has invalid scope")
		}
		if err := json.Unmarshal(bytes.TrimSpace(scopeRaw), &scope); err != nil || strings.TrimSpace(scope) == "" {
			return nil, fmt.Errorf("OpenAI OAuth token response has invalid scope")
		}
	}
	scope = strings.TrimSpace(scope)
	scopes := strings.Fields(scope)
	if scopePresent && !slices.Contains(scopes, SIWCDirectTokenScope) {
		return nil, fmt.Errorf("OpenAI OAuth grant did not include %s", SIWCDirectTokenScope)
	}

	expiresInRaw, hasExpiresIn := raw["expires_in"]
	if !hasExpiresIn {
		return nil, fmt.Errorf("OpenAI OAuth token response has invalid expires_in")
	}
	expiresIn, err := parseSIWCExpiresIn(bytes.TrimSpace(expiresInRaw))
	if err != nil {
		return nil, fmt.Errorf("OpenAI OAuth token response has invalid expires_in")
	}

	earliestRefreshAt := parseOptionalSIWCTimestamp(raw["earliest_refresh_at"])

	return &SIWCTokenResponse{
		AccessToken:       accessToken,
		RefreshToken:      refreshToken,
		IDToken:           idToken,
		TokenType:         strings.TrimSpace(tokenType),
		ExpiresIn:         expiresIn,
		Scope:             scope,
		Scopes:            scopes,
		EarliestRefreshAt: earliestRefreshAt,
	}, nil
}

func parseRequiredJSONString(raw map[string]json.RawMessage, key string) (string, error) {
	v, ok := raw[key]
	if !ok {
		return "", fmt.Errorf("missing %s", key)
	}
	trimmed := bytes.TrimSpace(v)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", fmt.Errorf("non-string %s", key)
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	if strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("empty %s", key)
	}
	return s, nil
}

func parseSIWCExpiresIn(raw []byte) (int64, error) {
	maxExpiresInSeconds := int64(^uint64(0)>>1) / int64(time.Second)
	if len(raw) == 0 {
		return 0, fmt.Errorf("empty expires_in")
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, fmt.Errorf("empty expires_in string")
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			if i <= 0 || i > maxExpiresInSeconds {
				return 0, fmt.Errorf("expires_in out of range")
			}
			return i, nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f <= 0 || math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) || f > float64(maxExpiresInSeconds) {
			return 0, fmt.Errorf("invalid expires_in float")
		}
		return int64(f), nil
	}
	// Must be JSON number (reject bool, null, object, array)
	if (raw[0] < '0' || raw[0] > '9') && raw[0] != '-' {
		return 0, fmt.Errorf("non-numeric expires_in")
	}
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || f <= 0 || math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) || f > float64(maxExpiresInSeconds) {
		return 0, fmt.Errorf("invalid numeric expires_in")
	}
	return int64(f), nil
}

func parseOptionalSIWCTimestamp(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			s = strings.TrimSpace(s)
			if s == "" {
				return ""
			}
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				return t.UTC().Format(time.RFC3339)
			}
			if ts, err := strconv.ParseInt(s, 10, 64); err == nil && ts > 0 {
				return normalizeUnixTimestampToRFC3339(ts)
			}
			return s
		}
		return ""
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		if ts, err := num.Int64(); err == nil && ts > 0 {
			return normalizeUnixTimestampToRFC3339(ts)
		}
		if f, err := num.Float64(); err == nil && f > 0 && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return normalizeUnixTimestampToRFC3339(int64(f))
		}
	}
	return ""
}

func normalizeUnixTimestampToRFC3339(ts int64) string {
	// Treat millisecond timestamps (>= 1e12) appropriately.
	if ts >= 1_000_000_000_000 {
		return time.UnixMilli(ts).UTC().Format(time.RFC3339)
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

// SIWCSession stores PKCE & device registration state for a SIWC flow.
type SIWCSession struct {
	State        string    `json:"state"`
	Nonce        string    `json:"nonce"`
	CodeVerifier string    `json:"code_verifier"`
	DeviceID     string    `json:"device_id"`
	ClientID     string    `json:"client_id,omitempty"` // non-empty only for reauth
	AccountID    int64     `json:"account_id,omitempty"`
	RedirectURI  string    `json:"redirect_uri"`
	ProxyURL     string    `json:"proxy_url,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// SIWCSessionStore manages SIWC sessions in memory with atomic consumption.
type SIWCSessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*SIWCSession
	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewSIWCSessionStore creates a SIWCSessionStore with periodic cleanup.
func NewSIWCSessionStore() *SIWCSessionStore {
	store := &SIWCSessionStore{
		sessions: make(map[string]*SIWCSession),
		stopCh:   make(chan struct{}),
	}
	go store.cleanup()
	return store
}

// Set stores a SIWC session.
func (s *SIWCSessionStore) Set(sessionID string, session *SIWCSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sessionID] = session
}

// Get retrieves an unexpired SIWC session.
func (s *SIWCSessionStore) Get(sessionID string) (*SIWCSession, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.sessions[sessionID]
	if !ok {
		return nil, false
	}
	if time.Since(session.CreatedAt) > SIWCSessionTTL {
		return nil, false
	}
	return session, true
}

// TryConsume atomically retrieves and deletes an unexpired SIWC session.
func (s *SIWCSessionStore) TryConsume(sessionID string) (*SIWCSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[sessionID]
	if !ok {
		return nil, false
	}
	delete(s.sessions, sessionID)
	if time.Since(session.CreatedAt) > SIWCSessionTTL {
		return nil, false
	}
	return session, true
}

// TryConsumeIf atomically validates an unexpired SIWC session with check and deletes it on success.
func (s *SIWCSessionStore) TryConsumeIf(sessionID string, check func(*SIWCSession) error) (*SIWCSession, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[sessionID]
	if !ok {
		return nil, false, nil
	}
	if time.Since(session.CreatedAt) > SIWCSessionTTL {
		delete(s.sessions, sessionID)
		return nil, false, nil
	}
	if check != nil {
		if err := check(session); err != nil {
			return nil, true, err
		}
	}
	delete(s.sessions, sessionID)
	return session, true, nil
}

// Delete removes a SIWC session.
func (s *SIWCSessionStore) Delete(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sessionID)
}

// Stop stops the cleanup goroutine.
func (s *SIWCSessionStore) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

func (s *SIWCSessionStore) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			for id, session := range s.sessions {
				if time.Since(session.CreatedAt) > SIWCSessionTTL {
					delete(s.sessions, id)
				}
			}
			s.mu.Unlock()
		}
	}
}
