package oauth

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthorizeURLMatchesClaudeCodeCLI(t *testing.T) {
	const want = "https://claude.com/cai/oauth/authorize"
	if AuthorizeURL != want {
		t.Fatalf("AuthorizeURL = %q, want %q", AuthorizeURL, want)
	}

	authURL := BuildAuthorizationURL("state-value", "challenge-value", ScopeOAuth)
	if !strings.HasPrefix(authURL, want+"?") {
		t.Fatalf("BuildAuthorizationURL() = %q, want prefix %q", authURL, want+"?")
	}
	for _, part := range []string{
		"code=true",
		"client_id=" + ClientID,
		"response_type=code",
		"code_challenge=challenge-value",
		"code_challenge_method=S256",
		"state=state-value",
		"user%3Aplugins",
		"user%3Aprivacy_consents%3Awrite",
	} {
		if !strings.Contains(authURL, part) {
			t.Fatalf("BuildAuthorizationURL() missing %q\nURL: %s", part, authURL)
		}
	}
}

func TestNormalizeAndStripRefreshScopes(t *testing.T) {
	if got := NormalizeRefreshScope("", true); got != ScopeInference {
		t.Fatalf("empty setup-token scope = %q, want %q", got, ScopeInference)
	}
	if got := NormalizeRefreshScope("", false); got != ScopeAPI {
		t.Fatalf("empty oauth scope = %q, want %q", got, ScopeAPI)
	}
	if got := NormalizeRefreshScope("org:create_api_key user:profile user:inference user:profile", false); got != "user:profile user:inference" {
		t.Fatalf("normalized scope = %q, want %q", got, "user:profile user:inference")
	}
	// Pre-plugins existing grant must keep its exact granted scope (no ungranted user:plugins).
	legacy := "user:file_upload user:inference user:mcp_servers user:profile user:sessions:claude_code"
	if got := NormalizeRefreshScope(legacy, false); got != legacy {
		t.Fatalf("legacy scope = %q, want %q", got, legacy)
	}
	if got := StripOptionalRefreshScopes(ScopeAPI); got != ScopeAPICore {
		t.Fatalf("StripOptionalRefreshScopes(ScopeAPI) = %q, want %q", got, ScopeAPICore)
	}
	if got := StripOptionalRefreshScopes(ScopeOAuth); got != ScopeAPICore {
		t.Fatalf("StripOptionalRefreshScopes(ScopeOAuth) = %q, want %q", got, ScopeAPICore)
	}
	if got := StripOptionalRefreshScopes(ScopeInference); got != ScopeInference {
		t.Fatalf("StripOptionalRefreshScopes(ScopeInference) = %q, want %q", got, ScopeInference)
	}
}

func TestSessionStore_Stop_Idempotent(t *testing.T) {
	store := NewSessionStore()

	store.Stop()
	store.Stop()

	select {
	case <-store.stopCh:
		// ok
	case <-time.After(time.Second):
		t.Fatal("stopCh 未关闭")
	}
}

func TestSessionStore_Stop_Concurrent(t *testing.T) {
	store := NewSessionStore()

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			store.Stop()
		}()
	}

	wg.Wait()

	select {
	case <-store.stopCh:
		// ok
	case <-time.After(time.Second):
		t.Fatal("stopCh 未关闭")
	}
}
