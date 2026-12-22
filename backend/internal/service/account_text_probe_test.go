//go:build unit

package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/config"
	"github.com/jk-zhang-meta/berth/internal/pkg/claude"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/pkg/tlsfingerprint"
	"github.com/stretchr/testify/require"
)

type multiAccountProbeRepo struct {
	AccountRepository
	mu       sync.Mutex
	accounts map[int64]*Account
}

func (r *multiAccountProbeRepo) GetByID(_ context.Context, id int64) (*Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if acc, ok := r.accounts[id]; ok && acc != nil {
		cp := *acc
		return &cp, nil
	}
	return nil, ErrAccountNotFound
}

type capturedUpstreamReq struct {
	req       *http.Request
	body      []byte
	proxyURL  string
	accountID int64
}

type probeRecordingHTTPUpstream struct {
	mu       sync.Mutex
	captured []capturedUpstreamReq
	respFn   func(req *http.Request, body []byte) (*http.Response, error)
}

func (u *probeRecordingHTTPUpstream) Do(req *http.Request, proxyURL string, accountID int64, _ int) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	u.mu.Lock()
	u.captured = append(u.captured, capturedUpstreamReq{
		req:       req,
		body:      body,
		proxyURL:  proxyURL,
		accountID: accountID,
	})
	u.mu.Unlock()
	return u.respFn(req, body)
}

func (u *probeRecordingHTTPUpstream) DoWithTLS(req *http.Request, proxyURL string, accountID int64, conc int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.Do(req, proxyURL, accountID, conc)
}

func expectActiveCageRow(mock sqlmock.Sqlmock, accountID, proxyID int64, gateState string) {
	now := time.Now().UTC()
	cols := []string{
		"id", "account_id", "proxy_id",
		"landing_binding_mode", "egress_policy", "allow_ipv6", "allow_udp", "dns_mode", "drift_policy",
		"timezone", "locale", "accept_language", "oai_language",
		"tls_oauth_profile_id", "tls_inference_profile_id",
		"client_os", "client_os_version", "client_arch", "client_runtime", "client_runtime_version",
		"client_app_version", "user_agent_oauth", "user_agent_inference", "originator", "hostname_alias",
		"convergence_seed", "claude_device_id", "codex_installation_id", "xai_client_identifier", "extra_identity",
		"gate_state", "gate_epoch", "lease_expires_at", "last_verified_at", "last_error",
		"credential_version", "locked_at", "created_at", "updated_at",
	}
	mock.ExpectQuery(`FROM account_cages`).
		WithArgs(accountID).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			int64(7001), accountID, proxyID,
			CageBindingModeExclusive, CageEgressPolicyStrictProxyOnly, false, false, CageDNSModeSOCKS5hRemote, CageDriftPolicySameIP,
			"America/Los_Angeles", "en_US.UTF-8", "en-US,en;q=0.9", "en-US",
			nil, nil,
			"darwin", "15.0", "arm64", "node", "v22.0.0",
			"1.0.0", "", "", "", "",
			[]byte("seed"), "", "", "", []byte("{}"),
			gateState, int64(3), now.Add(time.Hour), now, "",
			int64(1), nil, now, now,
		))
}

func newProbeTestConfig() *config.Config {
	return &config.Config{
		Security: config.SecurityConfig{
			URLAllowlist: config.URLAllowlistConfig{
				Enabled:           false,
				AllowInsecureHTTP: true,
			},
		},
	}
}

func sseHTTPResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestBerthAccountTextProbe_T41_CageGateShadowParentAndDirectEgressBlock(t *testing.T) {
	t.Run("non-open cage gates (closed, checking, quarantined) block probe fail-closed", func(t *testing.T) {
		for _, gateState := range []string{CageGateStateClosed, CageGateStateChecking, CageGateStateQuarantined} {
			t.Run(gateState, func(t *testing.T) {
				db, mock, err := sqlmock.New()
				require.NoError(t, err)
				defer func() { _ = db.Close() }()

				proxyID := int64(10)
				repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
					100: {
						ID: 100, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive,
						Credentials: map[string]any{"api_key": "sk-test"},
						ProxyID:     &proxyID,
						Proxy:       &Proxy{ID: 10, Protocol: "http", Host: "node-1.edge.internal", Port: 8080, Status: StatusActive},
					},
				}}
				expectActiveCageRow(mock, 100, 10, gateState)

				up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
					t.Fatalf("upstream must not be called when cage gate is %s", gateState)
					return nil, nil
				}}
				probe := NewBerthAccountTextProbe(
					&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
					nil,
					&BerthAccountCageService{db: db},
				)
				_, err = probe.Run(context.Background(), TextProbeInput{
					AccountID: 100,
					ModelID:   "gpt-5.2",
					Prompt:    "pick numbers",
				})
				require.ErrorIs(t, err, ErrFingerprintCageQuarantined)
				require.Empty(t, up.captured)
				require.NoError(t, mock.ExpectationsWereMet())
			})
		}
	})

	t.Run("active cage rejects empty proxyURL to prevent Central direct-IP egress", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
			101: {
				ID: 101, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "sk-test"},
				ProxyID:     nil,
			},
		}}
		expectActiveCageRow(mock, 101, 10, CageGateStateOpen)

		up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
			t.Fatalf("direct Central egress must be blocked when active cage exists")
			return nil, nil
		}}
		probe := NewBerthAccountTextProbe(
			&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
			nil,
			&BerthAccountCageService{db: db},
		)
		_, err = probe.Run(context.Background(), TextProbeInput{
			AccountID: 101,
			ModelID:   "gpt-5.2",
			Prompt:    "pick numbers",
		})
		require.ErrorIs(t, err, ErrFingerprintAccountUnavailable)
		require.Contains(t, err.Error(), "direct Central egress is blocked")
		require.Empty(t, up.captured)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("spark shadow checks parent cage and passes parent account ID to Edge/upstream", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		parentID := int64(200)
		proxyID := int64(20)
		proxyObj := &Proxy{ID: 20, Protocol: "http", Host: "node-7.edge.internal", Port: 8080, Status: StatusActive}
		repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
			parentID: {
				ID: parentID, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
				Concurrency: 3,
				Credentials: map[string]any{"access_token": "tok-parent"},
				ProxyID:     &proxyID,
				Proxy:       proxyObj,
			},
			201: {
				ID: 201, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
				ParentAccountID: &parentID,
				QuotaDimension:  QuotaDimensionSpark,
				Concurrency:     2,
				Credentials:     map[string]any{},
				ProxyID:         &proxyID,
				Proxy:           proxyObj,
			},
		}}

		// First: closed parent cage MUST block shadow probe.
		expectActiveCageRow(mock, parentID, proxyID, CageGateStateClosed)
		up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
			return sseHTTPResponse(
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2 3\"}\n" +
					"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
			), nil
		}}
		probe := NewBerthAccountTextProbe(
			&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
			nil,
			&BerthAccountCageService{db: db},
		)
		_, err = probe.Run(context.Background(), TextProbeInput{
			AccountID: 201,
			ModelID:   "gpt-5.3-codex-spark",
			Prompt:    "pick numbers",
		})
		require.ErrorIs(t, err, ErrFingerprintCageQuarantined)
		require.Empty(t, up.captured)

		// Second: open parent cage allows probe AND routes upstream using parentID + inference TLS profile.
		expectActiveCageRow(mock, parentID, proxyID, CageGateStateOpen)
		res, err := probe.Run(context.Background(), TextProbeInput{
			AccountID: 201,
			ModelID:   "gpt-5.3-codex-spark",
			Prompt:    "pick numbers",
		})
		require.NoError(t, err)
		require.Equal(t, "1 2 3", res.Text)
		require.Len(t, up.captured, 1)
		require.Equal(t, parentID, up.captured[0].accountID, "upstream must receive parent account ID so Edge verifies parent cage/epoch")
		require.Equal(t, parentID, EdgeOAuthAccountIDFromContext(up.captured[0].req.Context()))
		tlsProfile, _ := EdgeOAuthRequestProfileFromContext(up.captured[0].req.Context())
		require.Equal(t, EdgeOAuthTLSProfileInferenceH2, tlsProfile)
		_, hasDeadline := up.captured[0].req.Context().Deadline()
		require.True(t, hasDeadline, "probe request context must carry per-sample deadline")
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestBerthAccountTextProbe_T43_OpenAISIWC_OfficialAPIKey_CNResponses_OllamaCloud(t *testing.T) {
	t.Run("OpenAI SIWC targets api.openai.com/v1/responses without Codex headers or instructions", func(t *testing.T) {
		repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
			301: {
				ID: 301, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{
					"auth_mode":    "siwc",
					"access_token": "siwc-token-123",
				},
			},
		}}
		up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
			return sseHTTPResponse(
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"10 20 30\"}\n" +
					"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
			), nil
		}}
		probe := NewBerthAccountTextProbe(
			&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
			nil, nil,
		)
		res, err := probe.Run(context.Background(), TextProbeInput{
			AccountID: 301, ModelID: "gpt-5.2", Prompt: "numbers",
		})
		require.NoError(t, err)
		require.Equal(t, "direct_user", res.PromptProfile)
		require.Len(t, up.captured, 1)
		req := up.captured[0].req
		require.Equal(t, "https://api.openai.com/v1/responses", req.URL.String())
		require.Empty(t, req.Header.Get("Originator"))
		require.Empty(t, req.Header.Get("OpenAI-Beta"))
		require.Equal(t, "Bearer siwc-token-123", req.Header.Get("Authorization"))
		var body map[string]any
		require.NoError(t, json.Unmarshal(up.captured[0].body, &body))
		require.NotContains(t, body, "instructions")
	})

	t.Run("official OpenAI API key omits Codex probe headers while Codex OAuth uses model-specific instructions", func(t *testing.T) {
		repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
			302: {
				ID: 302, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "sk-official", "base_url": "https://api.openai.com"},
				Extra:       map[string]any{"openai_responses_supported": true},
			},
			303: {
				ID: 303, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{"access_token": "oauth-tok"},
			},
		}}
		up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
			return sseHTTPResponse(
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2 3\"}\n" +
					"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
			), nil
		}}
		probe := NewBerthAccountTextProbe(
			&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
			nil, nil,
		)

		_, err := probe.Run(context.Background(), TextProbeInput{AccountID: 302, ModelID: "gpt-5.2", Prompt: "numbers"})
		require.NoError(t, err)
		require.Len(t, up.captured, 1)
		require.Equal(t, "https://api.openai.com/v1/responses", up.captured[0].req.URL.String())
		require.Empty(t, up.captured[0].req.Header.Get("Originator"))

		_, err = probe.Run(context.Background(), TextProbeInput{AccountID: 303, ModelID: "gpt-6-astra", Prompt: "numbers"})
		require.NoError(t, err)
		require.Len(t, up.captured, 2)
		var oauthBody map[string]any
		require.NoError(t, json.Unmarshal(up.captured[1].body, &oauthBody))
		wantInstr := strings.TrimSpace(openai.CodexBaseInstructionsForModel(normalizeOpenAIModelForUpstream(repo.accounts[303], "gpt-6-astra")))
		if wantInstr == "" {
			wantInstr = openai.DefaultInstructions
		}
		require.Equal(t, wantInstr, oauthBody["instructions"])
	})

	t.Run("CN provider with api_protocol=responses routes to probeCNResponses and ollama_cloud defaults to outbound model", func(t *testing.T) {
		ollamaAcc := &Account{
			ID: 304, Platform: PlatformOllamaCloud, Type: AccountTypeAPIKey, Status: StatusActive,
			Credentials: map[string]any{
				"api_key":      "ollama-key",
				"api_protocol": APIProtocolResponses,
				"base_url":     "https://ollama.com",
				"model_mapping": map[string]any{
					"qwen3-coder": "qwen3-coder:480b",
				},
			},
		}
		require.Equal(t, "qwen3-coder:480b", defaultFingerprintModelForAccount(ollamaAcc))

		deepseekAcc := &Account{
			ID: 305, Platform: PlatformDeepseek, Type: AccountTypeAPIKey, Status: StatusActive,
			Credentials: map[string]any{
				"api_key":      "ds-key",
				"api_protocol": APIProtocolResponses,
				"base_url":     "https://api.deepseek.com",
			},
		}
		repo := &multiAccountProbeRepo{accounts: map[int64]*Account{305: deepseekAcc}}
		up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
			return sseHTTPResponse(
				"data: {\"type\":\"response.output_text.delta\",\"delta\":\"7 8 9\"}\n" +
					"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
			), nil
		}}
		probe := NewBerthAccountTextProbe(
			&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
			nil, nil,
		)
		res, err := probe.Run(context.Background(), TextProbeInput{AccountID: 305, ModelID: "deepseek-chat", Prompt: "numbers"})
		require.NoError(t, err)
		require.Equal(t, "openai_responses", res.Protocol)
		require.Len(t, up.captured, 1)
		require.Contains(t, up.captured[0].req.URL.String(), "api.deepseek.com")
	})
}

func TestBerthAccountTextProbe_T44_CooldownGuardAndPausedStatus(t *testing.T) {
	future := time.Now().Add(10 * time.Minute)
	past := time.Now().Add(-10 * time.Minute)

	cases := []struct {
		name    string
		account *Account
		wantErr error
	}{
		{
			name: "rate limited blocks before upstream",
			account: &Account{
				ID: 401, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "sk-ant"}, RateLimitResetAt: &future,
			},
			wantErr: ErrFingerprintAccountCooldown,
		},
		{
			name: "overloaded blocks before upstream",
			account: &Account{
				ID: 402, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "sk-ant"}, OverloadUntil: &future,
			},
			wantErr: ErrFingerprintAccountCooldown,
		},
		{
			name: "temp unschedulable blocks before upstream",
			account: &Account{
				ID: 403, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "sk-ant"}, TempUnschedulableUntil: &future,
			},
			wantErr: ErrFingerprintAccountCooldown,
		},
		{
			name: "status error blocked",
			account: &Account{
				ID: 404, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusError,
				Credentials: map[string]any{"api_key": "sk-ant"},
			},
			wantErr: ErrFingerprintAccountUnavailable,
		},
		{
			name: "manually paused (inactive) with expired cooldown allowed",
			account: &Account{
				ID: 405, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: "inactive",
				Credentials: map[string]any{"api_key": "sk-ant"}, RateLimitResetAt: &past,
			},
			wantErr: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &multiAccountProbeRepo{accounts: map[int64]*Account{tc.account.ID: tc.account}}
			up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
				return sseHTTPResponse(
					"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"42 99\"}}\n" +
						"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n" +
						"data: {\"type\":\"message_stop\"}\n",
				), nil
			}}
			probe := NewBerthAccountTextProbe(
				&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
				nil, nil,
			)
			res, err := probe.Run(context.Background(), TextProbeInput{
				AccountID: tc.account.ID, ModelID: "claude-sonnet-4-6", Prompt: "numbers",
			})
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Empty(t, up.captured)
			} else {
				require.NoError(t, err)
				require.Equal(t, "42 99", res.Text)
				require.Len(t, up.captured, 1)
			}
		})
	}
}

func TestBerthAccountTextProbe_T45_GeminiOmitMaxTokens_ClaudeMimicry_SSEFallbacksAndThinkStrip(t *testing.T) {
	t.Run("probeGemini omits maxOutputTokens and probeClaude OAuth uses FullClaudeCodeMimicryBetas and GetMappedModel", func(t *testing.T) {
		repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
			501: {
				ID: 501, Platform: PlatformGemini, Type: AccountTypeAPIKey, Status: StatusActive,
				Credentials: map[string]any{"api_key": "gem-key"},
			},
			502: {
				ID: 502, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
				Credentials: map[string]any{
					"access_token": "claude-oauth-tok",
					"model_mapping": map[string]any{
						"claude-opus-4-6": "claude-sonnet-4-6",
					},
				},
			},
		}}
		up := &probeRecordingHTTPUpstream{respFn: func(req *http.Request, _ []byte) (*http.Response, error) {
			if strings.Contains(req.URL.Host, "anthropic") {
				return sseHTTPResponse(
					"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"1 2 3\"}}\n" +
						"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n" +
						"data: {\"type\":\"message_stop\"}\n",
				), nil
			}
			return sseHTTPResponse(
				"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"1 2 3\"}]},\"finishReason\":\"STOP\"}]}\n",
			), nil
		}}
		probe := NewBerthAccountTextProbe(
			&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
			nil, nil,
		)

		_, err := probe.Run(context.Background(), TextProbeInput{AccountID: 501, ModelID: "gemini-2.5-pro", Prompt: "numbers"})
		require.NoError(t, err)
		var gemBody map[string]any
		require.NoError(t, json.Unmarshal(up.captured[0].body, &gemBody))
		require.NotContains(t, gemBody, "generationConfig", "Gemini probe must omit maxOutputTokens so thinking models do not exhaust budget")
		tlsProfile, _ := EdgeOAuthRequestProfileFromContext(up.captured[0].req.Context())
		require.Equal(t, EdgeOAuthTLSProfileInferenceH2, tlsProfile)

		res, err := probe.Run(context.Background(), TextProbeInput{AccountID: 502, ModelID: "claude-opus-4-6", Prompt: "numbers"})
		require.NoError(t, err)
		require.Equal(t, "claude-sonnet-4-6", res.UpstreamModel, "Claude OAuth must apply account model mapping consistently")
		require.Equal(t, strings.Join(claude.FullClaudeCodeMimicryBetas(), ","), up.captured[1].req.Header.Get("anthropic-beta"))

		// Antigravity Gemini branch must also omit generationConfig.maxOutputTokens
		agAcc := &Account{
			ID: 503, Platform: PlatformAntigravity, Type: AccountTypeOAuth, Status: StatusActive,
			Credentials: map[string]any{
				"access_token": "ag-tok",
				"expires_at":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"project_id":   "proj-ag-1",
			},
		}
		repo.accounts[503] = agAcc
		agProbe := NewBerthAccountTextProbe(
			&AccountTestService{
				accountRepo:               repo,
				httpUpstream:              up,
				cfg:                       newProbeTestConfig(),
				antigravityGatewayService: &AntigravityGatewayService{tokenProvider: &AntigravityTokenProvider{}},
			},
			nil, nil,
		)
		_, err = agProbe.Run(context.Background(), TextProbeInput{AccountID: 503, ModelID: "gemini-2.5-pro", Prompt: "numbers"})
		require.NoError(t, err)
		require.Len(t, up.captured, 3)
		var agEnvelope map[string]any
		require.NoError(t, json.Unmarshal(up.captured[2].body, &agEnvelope))
		innerReq, ok := agEnvelope["request"].(map[string]any)
		require.True(t, ok)
		require.NotContains(t, innerReq, "generationConfig", "Antigravity Gemini probe must omit maxOutputTokens")
	})

	t.Run("Responses SSE falls back to output_text.done / output_item.done / completed and classifies refusals", func(t *testing.T) {
		now := time.Now()

		// 1. output_text.done fallback without duplicating from output_item.done / response.completed
		doneOnly := strings.Join([]string{
			`data: {"type":"response.output_text.done","text":"11 22 33"}`,
			`data: {"type":"response.output_item.done","item":{"type":"message","content":[{"type":"output_text","text":"11 22 33"}]}}`,
			`data: {"type":"response.completed","response":{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"11 22 33"}]}]}}`,
		}, "\n")
		res, err := consumeOpenAIResponsesFingerprintSSE(strings.NewReader(doneOnly), now)
		require.NoError(t, err)
		require.False(t, res.Truncated)
		require.Equal(t, "11 22 33", res.Text)

		// 2. response.completed output[].content[].text fallback
		completedOnly := `data: {"type":"response.completed","response":{"status":"completed","output":[{"type":"reasoning","content":[{"type":"text","text":"999"}]},{"type":"message","content":[{"type":"output_text","text":"44 55 66"}]}]}}` + "\n"
		res, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(completedOnly), now)
		require.NoError(t, err)
		require.False(t, res.Truncated)
		require.Equal(t, "44 55 66", res.Text)

		// 3. refusal delta classification
		refusalSSE := strings.Join([]string{
			`data: {"type":"response.refusal.delta","delta":"I cannot "}`,
			`data: {"type":"response.refusal.delta","delta":"comply with that request."}`,
			`data: {"type":"response.completed","response":{"status":"completed"}}`,
		}, "\n")
		res, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(refusalSSE), now)
		require.NoError(t, err)
		require.True(t, res.Truncated)
		require.Equal(t, "refusal", res.FinishReason)
		require.Equal(t, "I cannot comply with that request.", res.Refusal)
	})

	t.Run("Chat Completions SSE strips chunked inline <think>...</think> blocks and detects delta.refusal", func(t *testing.T) {
		now := time.Now()

		chunkedThink := strings.Join([]string{
			`data: {"choices":[{"delta":{"content":"<th"}}]}`,
			`data: {"choices":[{"delta":{"content":"ink>1 2 3 4 5\n6 7 8</th"}}]}`,
			`data: {"choices":[{"delta":{"content":"ink>42 108 "}}]}`,
			`data: {"choices":[{"delta":{"content":"<THINK>999</THINK>215"}}]}`,
			`data: {"choices":[{"delta":{},"finish_reason":"stop"}]}`,
			`data: [DONE]`,
		}, "\n")
		res, err := consumeChatCompletionsFingerprintSSE(strings.NewReader(chunkedThink), now)
		require.NoError(t, err)
		require.False(t, res.Truncated)
		require.Equal(t, "42 108 215", res.Text)

		chatRefusal := strings.Join([]string{
			`data: {"choices":[{"delta":{"refusal":"Sorry, I cannot generate this."}}]}`,
			`data: {"choices":[{"delta":{},"finish_reason":"stop"}]}`,
			`data: [DONE]`,
		}, "\n")
		res, err = consumeChatCompletionsFingerprintSSE(strings.NewReader(chatRefusal), now)
		require.NoError(t, err)
		require.True(t, res.Truncated)
		require.Equal(t, "refusal", res.FinishReason)
		require.Equal(t, "Sorry, I cannot generate this.", res.Refusal)
	})
}

func TestBerthAccountTextProbe_T44_PerSampleMidRunCooldownAbort(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	now := time.Now().UTC()
	mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
		WithArgs(int64(601), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(6011), now, now, now))
	mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
		WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

	repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
		601: {
			ID: 601, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
			Credentials: map[string]any{"api_key": "sk-ant"},
		},
	}}
	up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
		// Simulate production traffic rate-limiting the account after sample 1 returns a transient 500.
		future := time.Now().Add(5 * time.Minute)
		repo.mu.Lock()
		repo.accounts[601].RateLimitResetAt = &future
		repo.mu.Unlock()
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":"transient 500"}`)),
		}, nil
	}}
	probe := NewBerthAccountTextProbe(
		&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
		nil, nil,
	)
	mgr := newStubDetectorManager(&stubFingerprintScorer{})
	svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
	rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
		AccountID: 601,
		ModelID:   "claude-opus-4-6",
	}, nil)
	require.NoError(t, err)
	require.Len(t, up.captured, 1, "sample 2 must abort on fresh cooldown before calling upstream")
	require.Equal(t, "failed", rec.Status)
	require.Equal(t, "account_cooldown", rec.VerdictReason, "terminating cooldown abort must take precedence over earlier transient 500")
	require.Equal(t, "cancelled", rec.Samples[2].State)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthAccountTextProbe_M6_ShadowInheritsParentProxyCapacity(t *testing.T) {
	parentID := int64(700)
	proxyID := int64(77)
	parentProxy := &Proxy{
		ID: proxyID, Protocol: "http", Host: "node-77.edge.internal", Port: 8080,
		Status: StatusActive, MaxConcurrency: 1, MaxRPM: 10,
	}
	repo := &multiAccountProbeRepo{accounts: map[int64]*Account{
		parentID: {
			ID: parentID, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
			Concurrency: 2, Credentials: map[string]any{"access_token": "tok-parent"},
			ProxyID: &proxyID, Proxy: parentProxy,
		},
		701: {
			ID: 701, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
			ParentAccountID: &parentID, QuotaDimension: QuotaDimensionSpark, Concurrency: 2,
			Credentials: map[string]any{},
			ProxyID:     nil, // Shadow inherits parent's proxy!
			Proxy:       nil,
		},
	}}

	up := &probeRecordingHTTPUpstream{respFn: func(*http.Request, []byte) (*http.Response, error) {
		return sseHTTPResponse(
			"data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2 3\"}\n" +
				"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n",
		), nil
	}}

	// 1. When inherited parent proxy has capacity, AcquireProxySlot and ReleaseProxySlot are invoked for proxy 77.
	cache := &stubConcurrencyCacheForTest{
		acquireResult:      true,
		proxyAcquireResult: true,
	}
	concSvc := NewConcurrencyService(cache)
	concSvc.SetRPMCache(&proxyRPMCacheForTest{reserved: true, counts: map[int64]int{proxyID: 1}})
	probe := NewBerthAccountTextProbe(
		&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
		concSvc,
		nil,
	)
	res, err := probe.Run(context.Background(), TextProbeInput{
		AccountID: 701,
		ModelID:   "gpt-5.3-codex-spark",
		Prompt:    "numbers",
	})
	require.NoError(t, err)
	require.Equal(t, "1 2 3", res.Text)
	require.Equal(t, []int64{proxyID}, cache.acquiredProxyIDs, "shadow probe must enforce capacity on inherited parent proxy")
	require.Equal(t, []int64{proxyID}, cache.releasedProxyIDs, "shadow probe must release inherited parent proxy slot")

	// 2. When inherited parent proxy is at concurrency capacity, shadow probe rejects with ErrFingerprintAccountBusy before hitting upstream.
	busyCache := &stubConcurrencyCacheForTest{
		acquireResult:      true,
		proxyAcquireResult: false,
	}
	busyConcSvc := NewConcurrencyService(busyCache)
	busyConcSvc.SetRPMCache(&proxyRPMCacheForTest{reserved: true, counts: map[int64]int{proxyID: 1}})
	busyProbe := NewBerthAccountTextProbe(
		&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
		busyConcSvc,
		nil,
	)
	_, err = busyProbe.Run(context.Background(), TextProbeInput{
		AccountID: 701,
		ModelID:   "gpt-5.3-codex-spark",
		Prompt:    "numbers",
	})
	require.ErrorIs(t, err, ErrFingerprintAccountBusy)
	require.Equal(t, []int64{proxyID}, busyCache.acquiredProxyIDs)
	require.Len(t, up.captured, 1, "busy inherited proxy must block upstream request")

	// 3. When inherited parent proxy RPM is exhausted, shadow probe rejects with ErrFingerprintAccountBusy and releases slot.
	rpmFullCache := &stubConcurrencyCacheForTest{
		acquireResult:      true,
		proxyAcquireResult: true,
	}
	rpmFullConcSvc := NewConcurrencyService(rpmFullCache)
	rpmFullConcSvc.SetRPMCache(&proxyRPMCacheForTest{reserved: false, counts: map[int64]int{proxyID: 10}})
	rpmFullProbe := NewBerthAccountTextProbe(
		&AccountTestService{accountRepo: repo, httpUpstream: up, cfg: newProbeTestConfig()},
		rpmFullConcSvc,
		nil,
	)
	_, err = rpmFullProbe.Run(context.Background(), TextProbeInput{
		AccountID: 701,
		ModelID:   "gpt-5.3-codex-spark",
		Prompt:    "numbers",
	})
	require.ErrorIs(t, err, ErrFingerprintAccountBusy)
	require.Equal(t, []int64{proxyID}, rpmFullCache.acquiredProxyIDs)
	require.Equal(t, []int64{proxyID}, rpmFullCache.releasedProxyIDs)
	require.Len(t, up.captured, 1, "RPM-limited inherited proxy must block upstream request")
}

func TestBerthFingerprintService_M7_PreSSECooldownRejectsBeforeDBAndSSE(t *testing.T) {
	future := time.Now().Add(10 * time.Minute)
	parentID := int64(800)

	cases := []struct {
		name      string
		accountID int64
		accounts  map[int64]*Account
	}{
		{
			name:      "direct rate-limited account rejected pre-SSE",
			accountID: 801,
			accounts: map[int64]*Account{
				801: {
					ID: 801, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
					Credentials: map[string]any{"api_key": "sk-ant"}, RateLimitResetAt: &future,
				},
			},
		},
		{
			name:      "shadow account whose parent is in cooldown rejected pre-SSE",
			accountID: 802,
			accounts: map[int64]*Account{
				parentID: {
					ID: parentID, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
					Credentials: map[string]any{"access_token": "tok"}, OverloadUntil: &future,
				},
				802: {
					ID: 802, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive,
					ParentAccountID: &parentID, QuotaDimension: QuotaDimensionSpark,
					Credentials: map[string]any{},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Zero sqlmock expectations -> any DB INSERT/UPDATE fails the test!
			db, mock, err := sqlmock.New()
			require.NoError(t, err)
			defer func() { _ = db.Close() }()

			repo := &multiAccountProbeRepo{accounts: tc.accounts}
			probe := NewBerthAccountTextProbe(&AccountTestService{accountRepo: repo, cfg: newProbeTestConfig()}, nil, nil)
			mgr := newStubDetectorManager(&stubFingerprintScorer{})
			svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)

			var events []FingerprintProgressEvent
			rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
				AccountID: tc.accountID,
				ModelID:   "claude-opus-4-6",
			}, func(ev FingerprintProgressEvent) {
				events = append(events, ev)
			})
			require.ErrorIs(t, err, ErrFingerprintAccountCooldown)
			require.Nil(t, rec)
			require.Empty(t, events, "pre-SSE cooldown rejection must not emit started or any SSE event")
			require.NoError(t, mock.ExpectationsWereMet(), "pre-SSE cooldown rejection must not create a DB run record")
		})
	}
}

func TestInlineThinkFilter_M9_UnicodeExpandingLowercaseNoPanic(t *testing.T) {
	// 'Ⱥ' (U+023A) is 2 UTF-8 bytes, while unicode strings.ToLower("Ⱥ") = "ⱥ" (U+2C65) is 3 bytes.
	// Using ASCII-only folding guarantees byte offsets stay identical with zero slice panics.
	t.Run("single chunk with expanding Unicode rune before think tag", func(t *testing.T) {
		var f inlineThinkFilter
		got := f.Write("Ⱥ<think>123</think>456") + f.Flush()
		require.Equal(t, "Ⱥ456", got)
	})

	t.Run("uppercase tag and multi-rune chunked stream", func(t *testing.T) {
		var f inlineThinkFilter
		var b strings.Builder
		for _, ch := range []string{"Ⱥ", "Ⱥ<TH", "INK>123", "</TH", "INK>456"} {
			b.WriteString(f.Write(ch))
		}
		b.WriteString(f.Flush())
		require.Equal(t, "ȺȺ456", b.String())
	})

	t.Run("unclosed think tag after expanding Unicode rune does not panic", func(t *testing.T) {
		var f inlineThinkFilter
		got := f.Write("ȺȺȺ<think>") + f.Flush()
		require.Equal(t, "ȺȺȺ", got)
	})
}
