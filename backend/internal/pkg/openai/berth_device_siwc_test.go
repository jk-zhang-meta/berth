package openai

import (
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSessionStore_TryConsume_AtomicOneTime(t *testing.T) {
	store := NewSessionStore()
	defer store.Stop()

	store.Set("s1", &OAuthSession{
		State:        "st",
		CodeVerifier: "ver",
		RedirectURI:  DefaultRedirectURI,
		CreatedAt:    time.Now(),
	})

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sess, ok := store.TryConsume("s1"); ok && sess != nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), wins.Load())

	_, ok := store.Get("s1")
	require.False(t, ok)
}

func TestSessionStore_TryConsume_Expired(t *testing.T) {
	store := NewSessionStore()
	defer store.Stop()

	store.Set("expired", &OAuthSession{
		State:     "st",
		CreatedAt: time.Now().Add(-SessionTTL - time.Minute),
	})

	sess, ok := store.TryConsume("expired")
	require.False(t, ok)
	require.Nil(t, sess)
}

func TestParseDeviceUserCodeResponse_AliasesAndIntervalTypes(t *testing.T) {
	// Official OpenAI format: user_code + string interval
	r1, err := ParseDeviceUserCodeResponse([]byte(`{"device_auth_id":"dev-1","user_code":"ABCD-1234","interval":"7"}`))
	require.NoError(t, err)
	require.Equal(t, "dev-1", r1.DeviceAuthID)
	require.Equal(t, "ABCD-1234", r1.UserCode)
	require.Equal(t, 7, r1.Interval)

	// Alias usercode + integer interval
	r2, err := ParseDeviceUserCodeResponse([]byte(`{"device_auth_id":"dev-2","usercode":"EFGH-5678","interval":10}`))
	require.NoError(t, err)
	require.Equal(t, "dev-2", r2.DeviceAuthID)
	require.Equal(t, "EFGH-5678", r2.UserCode)
	require.Equal(t, 10, r2.Interval)

	// Omitted interval defaults to 5
	r3, err := ParseDeviceUserCodeResponse([]byte(`{"device_auth_id":"dev-3","user_code":"ZZZZ-9999"}`))
	require.NoError(t, err)
	require.Equal(t, DeviceAuthDefaultInterval, r3.Interval)

	// Missing required fields
	_, err = ParseDeviceUserCodeResponse([]byte(`{"device_auth_id":"dev-4"}`))
	require.Error(t, err)
	_, err = ParseDeviceUserCodeResponse([]byte(`{"user_code":"ONLY-CODE"}`))
	require.Error(t, err)
}

func TestBuildSIWCAuthorizationURL_InitialAndReauth(t *testing.T) {
	deviceID, err := GenerateSIWCDeviceUUID()
	require.NoError(t, err)
	require.True(t, IsValidUUID(deviceID))

	state, err := GenerateSIWCRandomBase64URL()
	require.NoError(t, err)
	require.Len(t, state, 43) // 32 bytes base64url unpadded

	nonce, err := GenerateSIWCRandomBase64URL()
	require.NoError(t, err)
	require.Len(t, nonce, 43)

	verifier, err := GenerateSIWCCodeVerifier()
	require.NoError(t, err)
	require.Len(t, verifier, 128) // 96 bytes base64url unpadded
	challenge := GenerateCodeChallenge(verifier)

	// Initial registration URL
	rawURL, err := BuildSIWCAuthorizationURL(SIWCAuthURLOptions{
		DeviceID:      strings.ToUpper(deviceID),
		State:         state,
		Nonce:         nonce,
		CodeChallenge: challenge,
	})
	require.NoError(t, err)
	parsed, err := url.Parse(rawURL)
	require.NoError(t, err)
	require.Equal(t, SIWCAuthorizeURL, parsed.Scheme+"://"+parsed.Host+parsed.Path)
	q := parsed.Query()
	require.Equal(t, SIWCDynamicClientID, q.Get("client_id"))
	require.Equal(t, SIWCDefaultAgentNameHint, q.Get("agent_name_hint"))
	require.Equal(t, "urn:uuid:"+strings.ToLower(deviceID), q.Get("ext_agent_host_id"))
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, SIWCRedirectURI, q.Get("redirect_uri"))
	require.Equal(t, SIWCResource, q.Get("resource"))
	require.Equal(t, SIWCScope, q.Get("scope"))
	require.Equal(t, state, q.Get("state"))
	require.Equal(t, challenge, q.Get("code_challenge"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.Equal(t, nonce, q.Get("nonce"))

	// Reauth URL: reuses issued client_id and OMITS agent_name_hint
	reauthURL, err := BuildSIWCReauthURL(SIWCAuthURLOptions{
		ClientID:      "app_issued_12345",
		AgentNameHint: "ShouldBeOmitted",
		DeviceID:      deviceID,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: challenge,
	})
	require.NoError(t, err)
	parsedReauth, err := url.Parse(reauthURL)
	require.NoError(t, err)
	rq := parsedReauth.Query()
	require.Equal(t, "app_issued_12345", rq.Get("client_id"))
	require.False(t, rq.Has("agent_name_hint"), "reauth URL must omit agent_name_hint")
	require.Equal(t, "urn:uuid:"+strings.ToLower(deviceID), rq.Get("ext_agent_host_id"))

	// Reauth rejects dynamic_agent_client
	_, err = BuildSIWCReauthURL(SIWCAuthURLOptions{
		ClientID:      SIWCDynamicClientID,
		DeviceID:      deviceID,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: challenge,
	})
	require.Error(t, err)
}

func TestParseSIWCTokenResponse_Validation(t *testing.T) {
	// Valid exchange with numeric expires_in and RFC3339 earliest_refresh_at
	tok, err := ParseSIWCTokenResponse([]byte(`{
		"access_token":"at-1",
		"refresh_token":"rt-1",
		"id_token":"id-1",
		"expires_in":3600,
		"scope":"openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
		"earliest_refresh_at":"2026-12-21T03:00:00Z"
	}`), true)
	require.NoError(t, err)
	require.Equal(t, "at-1", tok.AccessToken)
	require.Equal(t, "rt-1", tok.RefreshToken)
	require.Equal(t, "id-1", tok.IDToken)
	require.Equal(t, int64(3600), tok.ExpiresIn)
	require.Equal(t, "2026-12-21T03:00:00Z", tok.EarliestRefreshAt)

	// Valid refresh with numeric string expires_in, omitted id_token, omitted scope, unix earliest_refresh_at
	tok2, err := ParseSIWCTokenResponse([]byte(`{
		"access_token":"at-2",
		"refresh_token":"rt-2",
		"expires_in":"7200",
		"earliest_refresh_at":1797822000
	}`), false)
	require.NoError(t, err)
	require.Equal(t, int64(7200), tok2.ExpiresIn)
	require.Equal(t, "", tok2.IDToken)
	require.Equal(t, "", tok2.Scope)
	require.NotEmpty(t, tok2.EarliestRefreshAt)

	// Exchange rejects missing id_token
	_, err = ParseSIWCTokenResponse([]byte(`{
		"access_token":"at",
		"refresh_token":"rt",
		"expires_in":3600,
		"scope":"openid chatgpt.tokens.use.direct"
	}`), true)
	require.Error(t, err)

	// Exchange rejects missing direct scope
	_, err = ParseSIWCTokenResponse([]byte(`{
		"access_token":"at",
		"refresh_token":"rt",
		"id_token":"id",
		"expires_in":3600,
		"scope":"openid profile email"
	}`), true)
	require.Error(t, err)

	// Refresh rejects present scope missing direct scope
	_, err = ParseSIWCTokenResponse([]byte(`{
		"access_token":"at",
		"refresh_token":"rt",
		"expires_in":3600,
		"scope":"openid profile email"
	}`), false)
	require.Error(t, err)

	// Rejects non-positive / fractional expires_in
	_, err = ParseSIWCTokenResponse([]byte(`{"access_token":"at","refresh_token":"rt","expires_in":0}`), false)
	require.Error(t, err)
	_, err = ParseSIWCTokenResponse([]byte(`{"access_token":"at","refresh_token":"rt","expires_in":12.5}`), false)
	require.Error(t, err)
	_, err = ParseSIWCTokenResponse([]byte(`{"access_token":"at","refresh_token":"","expires_in":3600}`), false)
	require.Error(t, err)
}
