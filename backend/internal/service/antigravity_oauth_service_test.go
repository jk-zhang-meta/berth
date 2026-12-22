package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jk-zhang-meta/berth/internal/pkg/proxyutil"
	"github.com/stretchr/testify/require"
)

func TestResolveDefaultTierID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		loadRaw map[string]any
		want    string
	}{
		{
			name:    "nil loadRaw",
			loadRaw: nil,
			want:    "",
		},
		{
			name: "missing allowedTiers",
			loadRaw: map[string]any{
				"paidTier": map[string]any{"id": "g1-pro-tier"},
			},
			want: "",
		},
		{
			name:    "empty allowedTiers",
			loadRaw: map[string]any{"allowedTiers": []any{}},
			want:    "",
		},
		{
			name: "tier missing id field",
			loadRaw: map[string]any{
				"allowedTiers": []any{
					map[string]any{"isDefault": true},
				},
			},
			want: "",
		},
		{
			name: "allowedTiers but no default",
			loadRaw: map[string]any{
				"allowedTiers": []any{
					map[string]any{"id": "free-tier", "isDefault": false},
					map[string]any{"id": "standard-tier", "isDefault": false},
				},
			},
			want: "",
		},
		{
			name: "default tier found",
			loadRaw: map[string]any{
				"allowedTiers": []any{
					map[string]any{"id": "free-tier", "isDefault": true},
					map[string]any{"id": "standard-tier", "isDefault": false},
				},
			},
			want: "free-tier",
		},
		{
			name: "default tier id with spaces",
			loadRaw: map[string]any{
				"allowedTiers": []any{
					map[string]any{"id": "  standard-tier  ", "isDefault": true},
				},
			},
			want: "standard-tier",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := resolveDefaultTierID(tc.loadRaw)
			if got != tc.want {
				t.Fatalf("resolveDefaultTierID() = %q, want %q", got, tc.want)
			}
		})
	}
}

// The OAuth handler serializes this DTO before the browser creates or reauthorizes an account.
func TestAntigravityTokenInfoPreservesPlanTypeJSON(t *testing.T) {
	for _, plan := range []string{"pro", "ultra", "free", ""} {
		t.Run(plan, func(t *testing.T) {
			data, err := json.Marshal(AntigravityTokenInfo{PlanType: plan})
			if err != nil {
				t.Fatal(err)
			}
			var response map[string]any
			if err := json.Unmarshal(data, &response); err != nil {
				t.Fatal(err)
			}
			if plan == "" {
				if _, exists := response["plan_type"]; exists {
					t.Fatal("unknown plan must remain omitted")
				}
			} else if response["plan_type"] != plan {
				t.Fatalf("OAuth response plan_type = %v, want %q", response["plan_type"], plan)
			}
		})
	}
}

func TestAntigravityOAuthService_RefreshAccountToken_SkipsLoadCodeAssistWhenProjectIDPresent(t *testing.T) {
	var tokenCalls atomic.Int32
	var loadCodeAssistCalls atomic.Int32

	proxyutil.RegisterEdgeRoundTripperFactory(func(proxyURL string) http.RoundTripper {
		if !strings.Contains(proxyURL, "edge.internal") {
			return nil
		}
		return authHardeningRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.String(), "oauth2.googleapis.com/token") {
				tokenCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"ya29.fresh","expires_in":3600,"token_type":"Bearer"}`)),
				}, nil
			}
			if strings.Contains(req.URL.String(), "loadCodeAssist") {
				loadCodeAssistCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"cloudaicompanionProject":"proj-from-lca","paidTier":{"id":"g1-pro-tier"}}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		})
	})
	t.Cleanup(func() { proxyutil.RegisterEdgeRoundTripperFactory(nil) })

	svc := NewAntigravityOAuthService(nil)
	defer svc.Stop()
	pid := int64(5)
	baseProxy := &Proxy{ID: 5, Protocol: "http", Host: "node-1.edge.internal", Port: 1, Status: StatusActive}

	// 1. Routine refresh with project_id already in credentials -> skips LoadCodeAssist.
	info, err := svc.RefreshAccountToken(context.Background(), &Account{
		ID:       5001,
		Platform: PlatformAntigravity,
		Type:     AccountTypeOAuth,
		ProxyID:  &pid,
		Proxy:    baseProxy,
		Credentials: map[string]any{
			"refresh_token": "ag-rt-1",
			"project_id":    "proj-existing",
			"plan_type":     "Pro",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "proj-existing", info.ProjectID)
	require.Equal(t, "Pro", info.PlanType)
	require.Equal(t, int32(1), tokenCalls.Load())
	require.Equal(t, int32(0), loadCodeAssistCalls.Load(), "routine refresh with populated project_id must skip LoadCodeAssist")

	// 2. Routine refresh with project_id in Extra -> also skips LoadCodeAssist.
	infoExtra, err := svc.RefreshAccountToken(context.Background(), &Account{
		ID:       5002,
		Platform: PlatformAntigravity,
		Type:     AccountTypeOAuth,
		ProxyID:  &pid,
		Proxy:    baseProxy,
		Credentials: map[string]any{
			"refresh_token": "ag-rt-2",
		},
		Extra: map[string]any{
			"project_id": "proj-from-extra",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "proj-from-extra", infoExtra.ProjectID)
	require.Equal(t, int32(0), loadCodeAssistCalls.Load())

	// 3. Explicit force_token_refresh -> DOES call LoadCodeAssist even when project_id is populated.
	infoForced, err := svc.RefreshAccountToken(context.Background(), &Account{
		ID:       5003,
		Platform: PlatformAntigravity,
		Type:     AccountTypeOAuth,
		ProxyID:  &pid,
		Proxy:    baseProxy,
		Credentials: map[string]any{
			"refresh_token": "ag-rt-3",
			"project_id":    "proj-existing",
		},
		Extra: map[string]any{
			antigravityForceTokenRefreshExtraKey: true,
		},
	})
	require.NoError(t, err)
	require.Equal(t, "proj-from-lca", infoForced.ProjectID)
	require.Equal(t, int32(1), loadCodeAssistCalls.Load(), "force_token_refresh must still call LoadCodeAssist")

	// 4. Missing project_id -> DOES call LoadCodeAssist.
	infoMissing, err := svc.RefreshAccountToken(context.Background(), &Account{
		ID:       5004,
		Platform: PlatformAntigravity,
		Type:     AccountTypeOAuth,
		ProxyID:  &pid,
		Proxy:    baseProxy,
		Credentials: map[string]any{
			"refresh_token": "ag-rt-4",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "proj-from-lca", infoMissing.ProjectID)
	require.Equal(t, int32(2), loadCodeAssistCalls.Load(), "missing project_id must still call LoadCodeAssist")
}
