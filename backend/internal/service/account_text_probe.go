package service

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/antigravity"
	"github.com/jk-zhang-meta/berth/internal/pkg/claude"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai"
	"github.com/jk-zhang-meta/berth/internal/pkg/openai_compat"
)

const (
	fingerprintDefaultMaxTokens  = 8192
	fingerprintMaxResponseBytes  = 256 << 10 // 256 KiB bounded text accumulation per challenge
	fingerprintMaxRawStreamBytes = 4 << 20   // 4 MiB hard cap on total raw SSE stream per challenge
	fingerprintMaxSSELineBytes   = 512 << 10 // 512 KiB hard cap on any single SSE line
	fingerprintMaxErrorBody      = 4096
)

type fingerprintProbeModelError struct {
	requestedModel string
	err            error
}

func (e *fingerprintProbeModelError) Error() string { return e.err.Error() }
func (e *fingerprintProbeModelError) Unwrap() error { return e.err }

func withResolvedProbeModel(requestedModel string, err error) error {
	if err == nil || strings.TrimSpace(requestedModel) == "" {
		return err
	}
	return &fingerprintProbeModelError{requestedModel: strings.TrimSpace(requestedModel), err: err}
}

func resolvedProbeModelFromError(err error) string {
	var me *fingerprintProbeModelError
	if errors.As(err, &me) {
		return me.requestedModel
	}
	return ""
}

var (
	ErrFingerprintAccountBusy        = errors.New("account or proxy is currently at capacity; retry when idle")
	ErrFingerprintAccountCooldown    = errors.New("account is currently in cooldown (rate limited, overloaded, or temporarily unschedulable)")
	ErrFingerprintAccountUnavailable = errors.New("account is disabled or unavailable for diagnostic probes")
	ErrFingerprintCageQuarantined    = errors.New("account cage is quarantined; diagnostic traffic is blocked")
	ErrFingerprintUnsupportedTarget  = errors.New("platform or model is not supported for text model fingerprint detection")
	ErrFingerprintUpstreamAuth       = errors.New("upstream authentication or permission rejected")
	ErrFingerprintUpstreamRateLimit  = errors.New("upstream rate limit reached")
)

func isAccountTempUnschedulable(account *Account) bool {
	if account == nil || account.TempUnschedulableUntil == nil {
		return false
	}
	return time.Now().Before(*account.TempUnschedulableUntil)
}

func checkAccountCooldownForProbe(account *Account) error {
	if account == nil {
		return nil
	}
	if account.IsRateLimited() {
		return fmt.Errorf("%w: rate limited until %s", ErrFingerprintAccountCooldown, account.RateLimitResetAt.UTC().Format(time.RFC3339))
	}
	if account.IsOverloaded() {
		return fmt.Errorf("%w: overloaded until %s", ErrFingerprintAccountCooldown, account.OverloadUntil.UTC().Format(time.RFC3339))
	}
	if isAccountTempUnschedulable(account) {
		return fmt.Errorf("%w: temporarily unschedulable until %s", ErrFingerprintAccountCooldown, account.TempUnschedulableUntil.UTC().Format(time.RFC3339))
	}
	return nil
}

func withDiagnosticProbeRequestContext(ctx context.Context, upstreamAccountID int64) context.Context {
	ctx = WithEdgeOAuthRequestProfile(ctx, EdgeOAuthTLSProfileInferenceH2, nil)
	if upstreamAccountID > 0 {
		ctx = WithEdgeOAuthAccountID(ctx, upstreamAccountID)
	}
	return ctx
}

// TextProbeInput specifies one bounded single-turn text challenge executed against an account.
type TextProbeInput struct {
	AccountID int64
	ModelID   string
	Prompt    string
	MaxTokens int
}

// TextProbeResult holds the clean answer text and execution telemetry for one challenge.
type TextProbeResult struct {
	Text                string
	Refusal             string
	RequestedModel      string
	UpstreamModel       string
	Protocol            string
	PromptProfile       string
	FinishReason        string
	FirstByteMs         *int64
	DurationMs          int64
	ObservedConcurrency int
	Truncated           bool
	StatusCode          int
}

// AccountTextProbeExecutor runs one single-turn text challenge through an account's real credentials,
// proxy/TLS profile, and production admission controls without mutating account health state.
type AccountTextProbeExecutor interface {
	Run(ctx context.Context, input TextProbeInput) (*TextProbeResult, error)
}

// AccountTextProbePreflightChecker optionally verifies pre-run eligibility (such as active
// cooldown on the account or its shadow parent) before a fingerprint run creates a DB record
// or commits an SSE stream.
type AccountTextProbePreflightChecker interface {
	PreflightCheck(ctx context.Context, accountID int64) error
}

// BerthAccountTextProbe executes isolated text fingerprint probes while enforcing:
//   - AccountCage quarantine checks (fail-closed)
//   - Required bound proxy checks (never silently falling back to direct egress)
//   - Production concurrency / shadow-parent / proxy capacity admission
//   - Zero account health side effects (never calls SetError, UpdateExtra, or RecoverAccount)
//   - Strict provider terminal-state verification and non-answer (thinking/tool) filtering
type BerthAccountTextProbe struct {
	accountTest        *AccountTestService
	concurrencyService *ConcurrencyService
	cageService        *BerthAccountCageService
}

func NewBerthAccountTextProbe(
	accountTest *AccountTestService,
	concurrencyService *ConcurrencyService,
	cageService *BerthAccountCageService,
) *BerthAccountTextProbe {
	return &BerthAccountTextProbe{
		accountTest:        accountTest,
		concurrencyService: concurrencyService,
		cageService:        cageService,
	}
}

// PreflightCheck verifies whether accountID (or its credential-shadow parent) is
// currently in cooldown before a fingerprint run creates a DB record or starts SSE.
func (p *BerthAccountTextProbe) PreflightCheck(ctx context.Context, accountID int64) error {
	if p == nil || p.accountTest == nil || p.accountTest.accountRepo == nil {
		return nil
	}
	account, err := p.accountTest.accountRepo.GetByID(ctx, accountID)
	if err != nil || account == nil {
		return nil
	}
	if cooldownErr := checkAccountCooldownForProbe(account); cooldownErr != nil {
		return cooldownErr
	}
	if account.IsCredentialShadow() && account.ParentAccountID != nil && *account.ParentAccountID > 0 {
		parent, pErr := resolveCredentialAccount(ctx, p.accountTest.accountRepo, account)
		if pErr == nil && parent != nil {
			if cooldownErr := checkAccountCooldownForProbe(parent); cooldownErr != nil {
				return fmt.Errorf("parent %w", cooldownErr)
			}
		}
	}
	return nil
}

func (p *BerthAccountTextProbe) Run(ctx context.Context, input TextProbeInput) (*TextProbeResult, error) {
	if p == nil || p.accountTest == nil || p.accountTest.accountRepo == nil {
		return nil, errors.New("account text probe service is not configured")
	}
	if strings.TrimSpace(input.Prompt) == "" {
		return nil, errors.New("probe prompt is required")
	}
	maxTokens := input.MaxTokens
	if maxTokens <= 0 {
		maxTokens = fingerprintDefaultMaxTokens
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, fingerprintPerSampleTimeout)
		defer cancel()
	}

	account, err := p.accountTest.accountRepo.GetByID(ctx, input.AccountID)
	if err != nil || account == nil {
		return nil, fmt.Errorf("account %d not found", input.AccountID)
	}

	// Resolve requested/default model early so even pre-flight rejections (disabled/cage/unsupported)
	// preserve the resolved model metadata on the persisted failure record.
	requestedModel := strings.TrimSpace(input.ModelID)
	if requestedModel == "" {
		requestedModel = defaultFingerprintModelForAccount(account)
	}

	// Allow manual diagnostic probes on active and manually paused ("inactive") accounts,
	// while blocking accounts in error, disabled, or unknown states.
	switch account.Status {
	case StatusActive, "inactive", "":
		// Allowed for diagnostic probes.
	default:
		return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: account status is %q", ErrFingerprintAccountUnavailable, account.Status))
	}
	if account.IsTypeSafe() {
		return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: typesafe accounts use structured non-LLM endpoints", ErrFingerprintUnsupportedTarget))
	}

	// Pre-flight & per-sample cooldown guard: abort before acquiring capacity or consuming
	// upstream quota when the account is rate-limited, overloaded, or temporarily unschedulable.
	if cooldownErr := checkAccountCooldownForProbe(account); cooldownErr != nil {
		return nil, withResolvedProbeModel(requestedModel, cooldownErr)
	}

	// Resolve effective AccountCage owner (Spark shadow inherits parent account's cage).
	cageAccountID := account.ID
	var shadowParent *Account
	if account.IsCredentialShadow() && account.ParentAccountID != nil && *account.ParentAccountID > 0 {
		cageAccountID = *account.ParentAccountID
		resolvedParent, pErr := resolveCredentialAccount(ctx, p.accountTest.accountRepo, account)
		if pErr != nil {
			return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: %v", ErrFingerprintAccountUnavailable, pErr))
		}
		shadowParent = resolvedParent
		if cooldownErr := checkAccountCooldownForProbe(shadowParent); cooldownErr != nil {
			return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("parent %w", cooldownErr))
		}
	}

	// AccountCage fail-closed gate: any active cage whose gate is not open (quarantined, closed,
	// checking) or any failed cage lookup must block diagnostic traffic.
	hasActiveCage := false
	if p.cageService != nil {
		cageRow, cageErr := p.cageService.GetActiveCageByAccountID(ctx, cageAccountID)
		if cageErr != nil {
			if !errors.Is(cageErr, ErrCageNotFound) && !errors.Is(cageErr, sql.ErrNoRows) {
				return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: account cage verification failed: %v", ErrFingerprintAccountUnavailable, cageErr))
			}
		} else if cageRow != nil {
			hasActiveCage = true
			if cageRow.GateState != CageGateStateOpen {
				if cageRow.GateState == CageGateStateQuarantined {
					return nil, withResolvedProbeModel(requestedModel, ErrFingerprintCageQuarantined)
				}
				return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: account cage gate is %s", ErrFingerprintCageQuarantined, cageRow.GateState))
			}
		}
	}

	// Synthetic UI test accounts do not hold real credentials.
	if account.IsSyntheticUITest() {
		return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: synthetic test accounts cannot be fingerprinted", ErrFingerprintUnsupportedTarget))
	}

	if isUnsupportedFingerprintModel(requestedModel) {
		return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: %s is a non-text media model", ErrFingerprintUnsupportedTarget, requestedModel))
	}

	// Resolve bound proxy strictly fail-closed across ALL providers.
	proxyID := account.ProxyID
	proxyObj := account.Proxy
	if shadowParent != nil && (proxyID == nil || *proxyID <= 0) {
		proxyID = shadowParent.ProxyID
		proxyObj = shadowParent.Proxy
	} else if shadowParent != nil && proxyObj == nil && shadowParent.ProxyID != nil && proxyID != nil && *shadowParent.ProxyID == *proxyID {
		proxyObj = shadowParent.Proxy
	}
	proxyURL, proxyErr := resolveRequiredProxyURL(ctx, nil, proxyID, proxyObj)
	if proxyErr != nil {
		return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("proxy unavailable: %w", proxyErr))
	}
	if hasActiveCage && strings.TrimSpace(proxyURL) == "" {
		return nil, withResolvedProbeModel(requestedModel, fmt.Errorf("%w: active account cage requires a bound proxy; direct Central egress is blocked", ErrFingerprintAccountUnavailable))
	}

	// Acquire production account + shadow-parent + proxy capacity before hitting upstream.
	capacityAccount := account
	if proxyID != account.ProxyID || proxyObj != account.Proxy {
		cp := *account
		cp.ProxyID = proxyID
		cp.Proxy = proxyObj
		capacityAccount = &cp
	}
	releaseAdmission, observedConc, admitErr := p.acquireDiagnosticCapacity(ctx, capacityAccount)
	if admitErr != nil {
		return nil, withResolvedProbeModel(requestedModel, admitErr)
	}
	defer releaseAdmission()

	startedAt := time.Now()
	res, err := p.dispatchProvider(ctx, account, requestedModel, input.Prompt, maxTokens, proxyURL, startedAt)
	if err != nil {
		return nil, withResolvedProbeModel(requestedModel, err)
	}
	res.RequestedModel = requestedModel
	res.ObservedConcurrency = observedConc
	if res.DurationMs <= 0 {
		res.DurationMs = time.Since(startedAt).Milliseconds()
	}
	return res, nil
}

func (p *BerthAccountTextProbe) acquireDiagnosticCapacity(ctx context.Context, account *Account) (func(), int, error) {
	var releases []func()
	releaseAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			if releases[i] != nil {
				releases[i]()
			}
		}
	}

	observedConc := 1
	if p.concurrencyService != nil {
		// Atomically reserve shared account capacity (and RPM) for both active and paused accounts so
		// concurrent diagnostic/production traffic can never exceed the account's concurrency limit.
		capLimit := account.Concurrency
		if capLimit <= 0 {
			capLimit = 1
		}
		capRes, err := p.concurrencyService.AcquireAccountCapacity(ctx, account.ID, capLimit, account.GetBaseRPM())
		if err != nil {
			return nil, 0, fmt.Errorf("acquire account capacity: %w", err)
		}
		if capRes == nil || !capRes.Acquired {
			return nil, 0, ErrFingerprintAccountBusy
		}
		releases = append(releases, capRes.ReleaseFunc)

		// Also reserve credential-shadow parent capacity so shadow probes share parent limits atomically.
		if account.IsCredentialShadow() {
			parent, pErr := resolveCredentialAccount(ctx, p.accountTest.accountRepo, account)
			if pErr != nil {
				releaseAll()
				return nil, 0, fmt.Errorf("resolve shadow parent account: %w", pErr)
			}
			if parent != nil && parent.ID != account.ID {
				parentCapLimit := parent.Concurrency
				if parentCapLimit <= 0 {
					parentCapLimit = 1
				}
				parentCap, pCapErr := p.concurrencyService.AcquireAccountCapacity(ctx, parent.ID, parentCapLimit, parent.GetBaseRPM())
				if pCapErr != nil {
					releaseAll()
					return nil, 0, fmt.Errorf("acquire shadow parent capacity: %w", pCapErr)
				}
				if parentCap == nil || !parentCap.Acquired {
					releaseAll()
					return nil, 0, ErrFingerprintAccountBusy
				}
				releases = append(releases, parentCap.ReleaseFunc)
			}
		}

		// Record observed live concurrency right after slot acquisition.
		if counts, err := p.concurrencyService.GetAccountConcurrencyBatch(ctx, []int64{account.ID}); err == nil {
			if cur := counts[account.ID]; cur > 0 {
				observedConc = cur
			}
		}

		// Enforce proxy capacity if account uses a bound proxy.
		if account.ProxyID != nil && *account.ProxyID > 0 && account.Proxy != nil {
			proxyCap, err := p.concurrencyService.AcquireProxyCapacity(
				ctx,
				*account.ProxyID,
				account.Proxy.MaxConcurrency,
				account.Proxy.MaxRPM,
			)
			if err != nil {
				releaseAll()
				return nil, 0, fmt.Errorf("acquire proxy capacity: %w", err)
			}
			if proxyCap == nil || !proxyCap.Acquired {
				releaseAll()
				return nil, 0, ErrFingerprintAccountBusy
			}
			releases = append(releases, proxyCap.ReleaseFunc)
		}
	}

	return releaseAll, observedConc, nil
}

func defaultFingerprintModelForAccount(account *Account) string {
	if account == nil {
		return claude.DefaultTestModel
	}
	if account.IsOllamaCloud() {
		return defaultOllamaCloudTestModel(account)
	}
	if account.RoutesProtocolByInbound() || account.routesByModel() {
		if m := account.providerDefaultTestModel(); m != "" {
			return m
		}
	}
	switch {
	case account.IsOpenAI():
		return openai.DefaultTestModel
	case account.IsGemini():
		return geminiDefaultTestModel(account)
	case account.Platform == PlatformGrok:
		return grokDefaultResponsesModel
	case account.Platform == PlatformAntigravity:
		return defaultAntigravityTestModel
	default:
		return claude.DefaultTestModel
	}
}

func isUnsupportedFingerprintModel(modelID string) bool {
	lower := strings.ToLower(strings.TrimSpace(modelID))
	if lower == "" {
		return false
	}
	if isOpenAIImageModel(lower) || isGrokVideoGenerationModel(lower) {
		return true
	}
	for _, needle := range []string{
		"-image", "dall-e", "grok-imagine", "tts", "whisper", "transcribe",
		"embedding", "moderation", "realtime", "audio-preview", "sora", "veo",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func (p *BerthAccountTextProbe) dispatchProvider(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	// Multi-protocol CN providers: run ONE single native protocol instead of adaptive multi-endpoint cascade.
	if account.RoutesProtocolByInbound() {
		switch account.GetAPIProtocol() {
		case APIProtocolResponses:
			return p.probeCNResponses(ctx, account, account.GetMappedModel(modelID), prompt, proxyURL, startedAt)
		case APIProtocolAnthropic:
			return p.probeCNAnthropic(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
		default:
			// APIProtocolAdaptive or APIProtocolChatCompletions -> single Chat Completions request.
			return p.probeCNChatCompletions(ctx, account, modelID, prompt, proxyURL, startedAt)
		}
	}

	if account.IsOpenAI() {
		return p.probeOpenAI(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	}
	if account.IsGemini() {
		return p.probeGemini(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	}
	if account.Platform == PlatformGrok {
		return p.probeGrok(ctx, account, modelID, prompt, proxyURL, startedAt)
	}
	if account.Platform == PlatformAntigravity {
		if account.Type == AccountTypeAPIKey {
			if strings.HasPrefix(strings.ToLower(modelID), "gemini-") {
				return p.probeGemini(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
			}
			return p.probeClaude(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
		}
		return p.probeAntigravity(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	}
	if account.routesByModel() {
		return p.probeModelRouted(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	}
	return p.probeClaude(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
}

func (p *BerthAccountTextProbe) probeModelRouted(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	mappedModel := account.GetMappedModel(modelID)
	if account.IsOpenCodeGo() && IsOpenCodeUnsupportedModel(mappedModel) {
		return nil, fmt.Errorf("%w: model %q is unsupported on OpenCode standard gateway", ErrFingerprintUnsupportedTarget, mappedModel)
	}
	protocol := account.resolveModelRoutedProtocol(mappedModel)
	if p.accountTest.openaiGatewayService != nil {
		protocol = p.accountTest.openaiGatewayService.resolveUpstreamProtocolFor(ctx, account, "", mappedModel)
	}
	switch protocol {
	case APIProtocolAnthropic:
		return p.probeCNAnthropic(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	case APIProtocolResponses:
		return p.probeCNResponses(ctx, account, mappedModel, prompt, proxyURL, startedAt)
	default:
		return p.probeCNChatCompletions(ctx, account, modelID, prompt, proxyURL, startedAt)
	}
}

func (p *BerthAccountTextProbe) probeClaude(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	if account.IsBedrock() {
		return p.probeBedrock(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	}
	if account.Type == AccountTypeServiceAccount {
		return p.probeClaudeVertex(ctx, account, modelID, prompt, maxTokens, proxyURL, startedAt)
	}
	testModelID := account.GetMappedModel(modelID)

	var authToken, apiURL, promptProfile string
	isOAuth := account.IsOAuth()
	if isOAuth {
		apiURL = testClaudeAPIURL
		promptProfile = "claude_code_oauth"
		if p.accountTest.claudeTokenProvider != nil {
			tok, err := p.accountTest.claudeTokenProvider.GetAccessToken(ctx, account)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrFingerprintUpstreamAuth, err)
			}
			authToken = tok
		} else {
			authToken = account.GetCredential("access_token")
		}
		if strings.TrimSpace(authToken) == "" {
			return nil, fmt.Errorf("%w: no access token available", ErrFingerprintUpstreamAuth)
		}
	} else if account.Type == AccountTypeAPIKey {
		promptProfile = "direct_user"
		authToken = account.GetCredential("api_key")
		if strings.TrimSpace(authToken) == "" {
			return nil, fmt.Errorf("%w: no API key available", ErrFingerprintUpstreamAuth)
		}
		baseURL := account.GetBaseURL()
		if baseURL == "" {
			baseURL = "https://api.anthropic.com"
		}
		normalizedBaseURL, err := p.accountTest.validateUpstreamBaseURL(baseURL)
		if err != nil {
			return nil, fmt.Errorf("invalid base URL: %w", err)
		}
		apiURL = buildAnthropicMessagesURL(normalizedBaseURL)
	} else {
		return nil, fmt.Errorf("%w: unsupported Claude account type %s", ErrFingerprintUnsupportedTarget, account.Type)
	}

	payload, err := buildClaudeFingerprintPayload(testModelID, prompt, maxTokens, isOAuth)
	if err != nil {
		return nil, err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(req.Context(), account.ID))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("anthropic-version", "2023-06-01")
	for key, value := range claude.DefaultHeaders() {
		req.Header.Set(key, value)
	}
	if isOAuth {
		req.Header.Set("anthropic-beta", strings.Join(claude.FullClaudeCodeMimicryBetas(), ","))
		req.Header.Set("Authorization", "Bearer "+authToken)
	} else {
		req.Header.Set("anthropic-beta", claude.APIKeyBetaHeader)
		setAnthropicAPIKeyAuthHeader(req.Header, account, authToken, account.GetBaseURL())
	}
	account.ApplyHeaderOverrides(req.Context(), req.Header)

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, p.accountTest.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}

	parsed, err := consumeClaudeFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "anthropic_messages"
	parsed.PromptProfile = promptProfile
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeClaudeVertex(
	ctx context.Context,
	account *Account,
	testModelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	if mappedModel, matched := account.ResolveMappedModel(testModelID); matched {
		testModelID = mappedModel
	} else {
		testModelID = normalizeVertexAnthropicModelID(claude.NormalizeModelID(testModelID))
	}
	payload, err := buildClaudeFingerprintPayload(testModelID, prompt, maxTokens, false)
	if err != nil {
		return nil, err
	}
	payloadBytes, _ := json.Marshal(payload)
	vertexBody, err := buildVertexAnthropicRequestBody(payloadBytes)
	if err != nil {
		return nil, err
	}
	if p.accountTest.claudeTokenProvider == nil {
		return nil, errors.New("claude token provider not configured")
	}
	accessToken, err := p.accountTest.claudeTokenProvider.GetAccessToken(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFingerprintUpstreamAuth, err)
	}
	fullURL, err := buildVertexAnthropicURL(account.VertexProjectID(), account.VertexLocation(testModelID), testModelID, true)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(vertexBody))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(req.Context(), account.ID))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, p.accountTest.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeClaudeFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "vertex_anthropic"
	parsed.PromptProfile = "direct_user"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeBedrock(
	ctx context.Context,
	account *Account,
	testModelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	region := bedrockRuntimeRegion(account)
	resolvedModelID, ok := ResolveBedrockModelID(account, testModelID)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported Bedrock model %s", ErrFingerprintUnsupportedTarget, testModelID)
	}
	payload := map[string]any{
		"anthropic_version": "bedrock-2023-05-31",
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": prompt},
				},
			},
		},
		"max_tokens": maxTokens,
	}
	bedrockBody, _ := json.Marshal(payload)
	apiURL := BuildBedrockURL(region, resolvedModelID, false)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(bedrockBody))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(req.Context(), account.ID))
	req.Header.Set("Content-Type", "application/json")
	if account.IsBedrockAPIKey() {
		apiKey := account.GetCredential("api_key")
		if strings.TrimSpace(apiKey) == "" {
			return nil, fmt.Errorf("%w: no Bedrock API key available", ErrFingerprintUpstreamAuth)
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)
	} else {
		signer, err := NewBedrockSignerFromAccount(account)
		if err != nil {
			return nil, err
		}
		if err := signer.SignRequest(ctx, req, bedrockBody); err != nil {
			return nil, err
		}
	}

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, nil)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, fingerprintMaxResponseBytes))
	if err != nil {
		return nil, err
	}
	ttfb := time.Since(startedAt).Milliseconds()
	var decoded struct {
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("decode Bedrock response: %w", err)
	}
	var sb strings.Builder
	for _, block := range decoded.Content {
		if block.Type == "" || block.Type == "text" {
			sb.WriteString(block.Text)
		}
	}
	stopReason := strings.TrimSpace(decoded.StopReason)
	if stopReason == "" {
		stopReason = "missing_stop_reason"
	}
	return &TextProbeResult{
		Text:          sb.String(),
		UpstreamModel: resolvedModelID,
		Protocol:      "bedrock_messages",
		PromptProfile: "direct_user",
		FinishReason:  stopReason,
		FirstByteMs:   nil, // Non-streaming invoke does not expose distinct TTFT.
		DurationMs:    ttfb,
		Truncated:     !isClaudeCleanStopReason(decoded.StopReason),
		StatusCode:    resp.StatusCode,
	}, nil
}

func (p *BerthAccountTextProbe) probeCNAnthropic(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	testModelID := account.GetMappedModel(modelID)
	authToken := strings.TrimSpace(account.GetOpenAIProtocolAPIKey())
	if authToken == "" {
		return nil, fmt.Errorf("%w: no API key available", ErrFingerprintUpstreamAuth)
	}
	baseURL, err := p.accountTest.validateUpstreamBaseURL(account.GetAnthropicProtocolBaseURL())
	if err != nil {
		return nil, fmt.Errorf("invalid Anthropic base URL: %w", err)
	}
	apiURL := nativeAnthropicMessagesURL(account, baseURL)

	payload, err := buildClaudeFingerprintPayload(testModelID, prompt, maxTokens, false)
	if err != nil {
		return nil, err
	}
	payloadBytes, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(req.Context(), account.ID))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("anthropic-version", "2023-06-01")
	for key, value := range claude.DefaultHeaders() {
		req.Header.Set(key, value)
	}
	req.Header.Set("anthropic-beta", claude.APIKeyBetaHeader)
	setAnthropicAPIKeyAuthHeader(req.Header, account, authToken, account.GetAnthropicProtocolBaseURL())
	applyOpenCodeUpstreamUserAgent(account, apiURL, req.Header)
	account.ApplyHeaderOverrides(req.Context(), req.Header)

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, p.accountTest.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeClaudeFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "anthropic_messages"
	parsed.PromptProfile = "direct_user"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeOpenAI(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	testModelID := account.GetMappedModel(modelID)
	if isUnsupportedFingerprintModel(testModelID) {
		return nil, fmt.Errorf("%w: %s is a non-text model", ErrFingerprintUnsupportedTarget, testModelID)
	}

	credentialAccount := account
	if account.IsCredentialShadow() {
		resolved, err := resolveCredentialAccount(ctx, p.accountTest.accountRepo, account)
		if err != nil {
			return nil, err
		}
		credentialAccount = resolved
	}

	var authToken, apiURL string
	var isOAuth bool
	var isSIWC bool
	if credentialAccount.IsOpenAISIWC() {
		isSIWC = true
		if p.accountTest.openAITokenProvider != nil {
			tok, err := p.accountTest.openAITokenProvider.GetAccessToken(ctx, credentialAccount)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrFingerprintUpstreamAuth, err)
			}
			authToken = strings.TrimSpace(tok)
		} else {
			authToken = strings.TrimSpace(credentialAccount.GetOpenAIAccessToken())
		}
		if authToken == "" {
			return nil, fmt.Errorf("%w: no OpenAI access token available", ErrFingerprintUpstreamAuth)
		}
		baseURL := strings.TrimSpace(credentialAccount.GetCredential("base_url"))
		if baseURL == "" {
			baseURL = "https://api.openai.com"
		}
		normalizedBaseURL, err := p.accountTest.validateUpstreamBaseURL(baseURL)
		if err != nil {
			return nil, fmt.Errorf("invalid base URL: %w", err)
		}
		apiURL = buildOpenAIResponsesURLForPlatform(credentialAccount.Platform, normalizedBaseURL)
	} else if credentialAccount.IsOAuth() {
		isOAuth = true
		if !credentialAccount.IsOpenAIAgentIdentity() {
			if p.accountTest.openAITokenProvider != nil {
				tok, err := p.accountTest.openAITokenProvider.GetAccessToken(ctx, credentialAccount)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrFingerprintUpstreamAuth, err)
				}
				authToken = tok
			} else {
				authToken = credentialAccount.GetOpenAIAccessToken()
			}
			if strings.TrimSpace(authToken) == "" {
				return nil, fmt.Errorf("%w: no OpenAI access token available", ErrFingerprintUpstreamAuth)
			}
		}
		apiURL = chatgptCodexAPIURL
	} else if credentialAccount.Type == AccountTypeAPIKey {
		authToken = credentialAccount.GetOpenAIProtocolAPIKey()
		if strings.TrimSpace(authToken) == "" {
			return nil, fmt.Errorf("%w: no API key available", ErrFingerprintUpstreamAuth)
		}
		baseURL := credentialAccount.GetOpenAIBaseURL()
		if baseURL == "" {
			baseURL = "https://api.openai.com"
		}
		normalizedBaseURL, err := p.accountTest.validateUpstreamBaseURL(baseURL)
		if err != nil {
			return nil, fmt.Errorf("invalid base URL: %w", err)
		}
		if !openai_compat.ShouldUseResponsesAPI(account.Extra) {
			return p.probeOpenAIChatCompletions(ctx, credentialAccount, testModelID, prompt, normalizedBaseURL, authToken, proxyURL, startedAt)
		}
		apiURL = buildOpenAIResponsesURLForPlatform(credentialAccount.Platform, normalizedBaseURL)
	} else {
		return nil, fmt.Errorf("%w: unsupported OpenAI account type %s", ErrFingerprintUnsupportedTarget, account.Type)
	}

	upstreamModelID := testModelID
	if isOAuth {
		upstreamModelID = normalizeOpenAIModelForUpstream(credentialAccount, testModelID)
	}
	officialAPIKey := isOfficialOpenAIAPIKeyAccount(credentialAccount) || (credentialAccount.IsOpenAIApiKey() && isOfficialOpenAIModelsBaseURL(apiURL))

	// Per Dubias sdk/go/request.go, Responses payloads omit max_output_tokens so reasoning models
	// do not exhaust a shared token budget before emitting the 300-number answer sequence.
	payload := map[string]any{
		"model": upstreamModelID,
		"input": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "input_text", "text": prompt},
				},
			},
		},
		"stream": true,
		"store":  false,
	}
	promptProfile := "direct_user"
	if isOAuth {
		// ChatGPT Codex internal Responses endpoint requires non-empty model-family instructions.
		instructions := strings.TrimSpace(openai.CodexBaseInstructionsForModel(upstreamModelID))
		if instructions == "" {
			instructions = openai.DefaultInstructions
		}
		payload["instructions"] = instructions
		promptProfile = "openai_codex_oauth"
	}
	payloadBytes, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(WithHTTPUpstreamProfile(req.Context(), HTTPUpstreamProfileOpenAI), credentialAccount.ID))
	req.Header.Set("Content-Type", "application/json")
	if isSIWC {
		req.Header.Set("Accept", "text/event-stream")
	} else if !isOAuth {
		if !officialAPIKey {
			applyOpenAICodexProbeHeaders(req.Header)
		}
		req.Header.Set("Accept", "text/event-stream")
	}
	if credentialAccount.IsOpenAIAgentIdentity() {
		authHeaders, authErr := buildAgentIdentityAuthenticationHeaders(
			ctx, p.accountTest.accountRepo, p.accountTest.agentIdentityWS, &p.accountTest.agentIdentityTaskMu, credentialAccount,
		)
		if authErr != nil {
			return nil, fmt.Errorf("%w: failed to build Agent Identity auth", ErrFingerprintUpstreamAuth)
		}
		for key, values := range authHeaders {
			for _, value := range values {
				req.Header.Add(key, value)
			}
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}
	if isOAuth {
		req.Host = "chatgpt.com"
		req.Header.Set("accept", "text/event-stream")
		req.Header.Set("OpenAI-Beta", "responses=experimental")
		canonical := resolveCodexOutboundIdentity("")
		req.Header.Set("Originator", canonical.originator)
		if customUA := strings.TrimSpace(credentialAccount.GetOpenAIUserAgent()); customUA != "" {
			req.Header.Set("User-Agent", customUA)
		} else {
			req.Header.Set("User-Agent", canonical.userAgent)
		}
		setOpenAIChatGPTAccountHeaders(req.Header, credentialAccount)
		enforceCodexIdentityHeadersWithUA(req.Header, credentialAccount.GetOpenAIUserAgent())
	}
	credentialAccount.ApplyHeaderOverrides(req.Context(), req.Header)

	resp, err := p.accountTest.doOpenAIAccountTestUpstream(req, proxyURL, credentialAccount, true)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeOpenAIResponsesFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = upstreamModelID
	parsed.Protocol = "openai_responses"
	parsed.PromptProfile = promptProfile
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeCNResponses(
	ctx context.Context,
	account *Account,
	testModelID, prompt string,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	if isUnsupportedFingerprintModel(testModelID) {
		return nil, fmt.Errorf("%w: %s is a non-text model", ErrFingerprintUnsupportedTarget, testModelID)
	}
	authToken := strings.TrimSpace(account.GetOpenAIProtocolAPIKey())
	if authToken == "" {
		return nil, fmt.Errorf("%w: no API key available", ErrFingerprintUpstreamAuth)
	}
	rawBaseURL := strings.TrimSpace(account.GetOpenAIBaseURL())
	if account.IsAdaptiveAPIProtocol() || account.routesByModel() || rawBaseURL == "" {
		if cnURL := strings.TrimSpace(account.GetCNProtocolBaseURL(APIProtocolResponses)); cnURL != "" {
			rawBaseURL = cnURL
		}
	}
	baseURL, err := p.accountTest.validateUpstreamBaseURL(rawBaseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid Responses base URL: %w", err)
	}
	apiURL := buildOpenAIResponsesURLForPlatform(account.Platform, baseURL)
	// Per Dubias sdk/go/request.go, Responses payloads intentionally omit max_output_tokens.
	payload := map[string]any{
		"model": testModelID,
		"input": []map[string]any{
			{"role": "user", "content": []map[string]any{{"type": "input_text", "text": prompt}}},
		},
		"stream": true,
		"store":  false,
	}
	payloadBytes, _ := json.Marshal(payload)
	var normErr error
	payloadBytes, normErr = normalizeDeepSeekResponsesRequestBody(account, payloadBytes)
	if normErr != nil {
		return nil, normErr
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(WithHTTPUpstreamProfile(req.Context(), HTTPUpstreamProfileOpenAI), account.ID))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+authToken)
	applyOpenAICodexProbeHeaders(req.Header)
	applyOpenCodeUpstreamUserAgent(account, apiURL, req.Header)
	account.ApplyHeaderOverrides(req.Context(), req.Header)

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, p.accountTest.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeOpenAIResponsesFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "openai_responses"
	parsed.PromptProfile = "direct_user"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeCNChatCompletions(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	testModelID := account.GetMappedModel(modelID)
	authToken := strings.TrimSpace(account.GetOpenAIProtocolAPIKey())
	if authToken == "" {
		return nil, fmt.Errorf("%w: no API key available", ErrFingerprintUpstreamAuth)
	}
	normalizedBaseURL, err := p.accountTest.validateUpstreamBaseURL(account.GetOpenAIBaseURL())
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %w", err)
	}
	return p.probeOpenAIChatCompletions(ctx, account, testModelID, prompt, normalizedBaseURL, authToken, proxyURL, startedAt)
}

func (p *BerthAccountTextProbe) probeOpenAIChatCompletions(
	ctx context.Context,
	account *Account,
	testModelID, prompt, normalizedBaseURL, authToken, proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	apiURL := buildOpenAIChatCompletionsURL(normalizedBaseURL)
	// Per Dubias sdk/go/request.go, Chat Completions payloads intentionally omit max_tokens.
	payload := map[string]any{
		"model": testModelID,
		"messages": []map[string]any{
			{"role": "user", "content": prompt},
		},
		"stream": true,
	}
	payloadBytes, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(WithHTTPUpstreamProfile(req.Context(), HTTPUpstreamProfileOpenAI), account.ID))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+authToken)
	applyOpenCodeUpstreamUserAgent(account, apiURL, req.Header)
	account.ApplyHeaderOverrides(req.Context(), req.Header)

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, p.accountTest.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeChatCompletionsFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "chat_completions"
	parsed.PromptProfile = "direct_user"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeGrok(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	testModelID := strings.TrimSpace(modelID)
	if mapped := strings.TrimSpace(account.GetMappedModel(testModelID)); mapped != "" {
		testModelID = mapped
	}
	if isUnsupportedFingerprintModel(testModelID) {
		return nil, fmt.Errorf("%w: %s is a non-text Grok model", ErrFingerprintUnsupportedTarget, testModelID)
	}
	authToken, err := p.accountTest.grokTestAccessToken(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFingerprintUpstreamAuth, err)
	}
	apiURL, err := buildGrokResponsesURL(account, p.accountTest.cfg, p.accountTest.settingService)
	if err != nil {
		return nil, fmt.Errorf("invalid Grok base URL: %w", err)
	}
	// Per Dubias sdk/go/request.go, Responses payloads intentionally omit max_output_tokens.
	payloadBytes, _ := json.Marshal(map[string]any{
		"model": testModelID,
		"input": []map[string]any{
			{"role": "user", "content": prompt},
		},
		"stream": true,
		"store":  false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(req.Context(), account.ID))
	p.accountTest.applyGrokTestRequestHeaders(req, account, authToken, "application/json, text/event-stream")

	resp, err := p.accountTest.httpUpstream.Do(req, proxyURL, account.ID, account.Concurrency)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeOpenAIResponsesFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "grok_responses"
	parsed.PromptProfile = "direct_user"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeGemini(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	testModelID := modelID
	if account.Type == AccountTypeAPIKey || account.Type == AccountTypeServiceAccount {
		if mapping := account.GetModelMapping(); len(mapping) > 0 {
			if mapped, ok := mapping[testModelID]; ok {
				testModelID = mapped
			}
		}
	}
	// Per Dubias sdk/go/request.go, Gemini payloads intentionally omit maxOutputTokens
	// so Gemini 2.5/3/4 thinking models do not exhaust a shared thinking+output budget
	// before emitting the 300-number answer sequence.
	payloadMap := map[string]any{
		"contents": []map[string]any{
			{
				"role":  "user",
				"parts": []map[string]any{{"text": prompt}},
			},
		},
	}
	payloadBytes, _ := json.Marshal(payloadMap)

	var req *http.Request
	var err error
	switch account.Type {
	case AccountTypeAPIKey:
		req, err = p.accountTest.buildGeminiAPIKeyRequest(ctx, account, testModelID, payloadBytes)
	case AccountTypeOAuth:
		req, err = p.accountTest.buildGeminiOAuthRequest(ctx, account, testModelID, payloadBytes)
	case AccountTypeServiceAccount:
		req, err = p.accountTest.buildGeminiServiceAccountRequest(ctx, account, testModelID, payloadBytes)
	default:
		return nil, fmt.Errorf("%w: unsupported Gemini account type %s", ErrFingerprintUnsupportedTarget, account.Type)
	}
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withDiagnosticProbeRequestContext(req.Context(), account.ID))

	resp, err := p.accountTest.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, p.accountTest.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeGeminiFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = testModelID
	parsed.Protocol = "gemini_generate_content"
	parsed.PromptProfile = "direct_user"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func (p *BerthAccountTextProbe) probeAntigravity(
	ctx context.Context,
	account *Account,
	modelID, prompt string,
	maxTokens int,
	proxyURL string,
	startedAt time.Time,
) (*TextProbeResult, error) {
	ag := p.accountTest.antigravityGatewayService
	if ag == nil || ag.tokenProvider == nil {
		return nil, errors.New("antigravity gateway service is not configured")
	}
	accessToken, err := ag.tokenProvider.GetAccessToken(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFingerprintUpstreamAuth, err)
	}
	projectID, err := resolveAntigravityProjectID(account)
	if err != nil {
		return nil, err
	}
	mappedModel := ag.getMappedModel(account, modelID)
	if mappedModel == "" {
		return nil, fmt.Errorf("%w: model %s not in account whitelist", ErrFingerprintUnsupportedTarget, modelID)
	}

	var requestBody []byte
	if shouldUseAntigravityGeminiTestRequest(modelID, mappedModel) {
		// Omit maxOutputTokens (matching Dubias SDK) so Antigravity Gemini thinking models
		// do not exhaust a shared thinking+output budget before emitting 300+ numbers.
		inner := map[string]any{
			"contents": []map[string]any{
				{"role": "user", "parts": []map[string]any{{"text": prompt}}},
			},
			"systemInstruction": map[string]any{
				"parts": []map[string]any{{"text": antigravity.GetDefaultIdentityPatch()}},
			},
		}
		innerBytes, _ := json.Marshal(inner)
		requestBody, err = ag.wrapV1InternalRequest(projectID, mappedModel, innerBytes)
	} else {
		contentJSON, _ := json.Marshal(prompt)
		claudeReq := &antigravity.ClaudeRequest{
			Model: mappedModel,
			Messages: []antigravity.ClaudeMessage{
				{Role: "user", Content: json.RawMessage(contentJSON)},
			},
			MaxTokens: 0,
			Stream:    false,
		}
		requestBody, err = antigravity.TransformClaudeToGemini(claudeReq, projectID, mappedModel)
	}
	if err != nil {
		return nil, err
	}

	baseURL := resolveAntigravityForwardBaseURL(account)
	if baseURL == "" {
		return nil, errors.New("no antigravity forward base URL configured")
	}
	upstreamReq, err := antigravity.NewAPIRequestWithURL(ctx, baseURL, "streamGenerateContent", accessToken, requestBody)
	if err != nil {
		return nil, err
	}
	upstreamReq = upstreamReq.WithContext(withDiagnosticProbeRequestContext(upstreamReq.Context(), account.ID))

	resp, err := p.accountTest.httpUpstream.Do(upstreamReq, proxyURL, account.ID, account.Concurrency)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, classifyUpstreamHTTPError(resp.StatusCode, resp.Body)
	}
	parsed, err := consumeGeminiFingerprintSSE(resp.Body, startedAt)
	if err != nil {
		return nil, err
	}
	parsed.UpstreamModel = mappedModel
	parsed.Protocol = "antigravity_v1internal"
	parsed.PromptProfile = "antigravity_identity"
	parsed.StatusCode = resp.StatusCode
	return parsed, nil
}

func buildClaudeFingerprintPayload(modelID, prompt string, maxTokens int, isOAuth bool) (map[string]any, error) {
	payload := map[string]any{
		"model": modelID,
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": prompt},
				},
			},
		},
		"max_tokens": maxTokens,
		"stream":     true,
	}
	if isOAuth {
		sessionID, err := generateSessionString()
		if err != nil {
			return nil, err
		}
		payload["system"] = []map[string]any{
			{
				"type":          "text",
				"text":          claudeCodeSystemPrompt,
				"cache_control": map[string]string{"type": "ephemeral"},
			},
		}
		payload["metadata"] = map[string]string{"user_id": sessionID}
	}
	return payload, nil
}

func classifyUpstreamHTTPError(statusCode int, body io.Reader) error {
	raw, _ := io.ReadAll(io.LimitReader(body, fingerprintMaxErrorBody))
	snippet := strings.TrimSpace(string(raw))
	if len(snippet) > 300 {
		snippet = snippet[:300] + "..."
	}
	switch statusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w (HTTP %d): %s", ErrFingerprintUpstreamAuth, statusCode, snippet)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w (HTTP 429): %s", ErrFingerprintUpstreamRateLimit, snippet)
	default:
		return fmt.Errorf("upstream HTTP %d: %s", statusCode, snippet)
	}
}

func appendBoundedText(sb *strings.Builder, chunk string) bool {
	if chunk == "" {
		return false
	}
	if sb.Len()+len(chunk) > fingerprintMaxResponseBytes {
		remaining := fingerprintMaxResponseBytes - sb.Len()
		if remaining > 0 {
			sb.WriteString(chunk[:remaining])
		}
		return true
	}
	sb.WriteString(chunk)
	return false
}

type limitErrReader struct {
	r    io.Reader
	max  int64
	read int64
}

func (l *limitErrReader) Read(p []byte) (int, error) {
	if l.read >= l.max {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, errors.New("SSE stream exceeded maximum byte limit")
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	remaining := l.max - l.read
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

type boundedSSEReader struct {
	br      *bufio.Reader
	maxLine int
}

func newBoundedSSEReader(r io.Reader) *boundedSSEReader {
	return &boundedSSEReader{
		br:      bufio.NewReaderSize(&limitErrReader{r: r, max: fingerprintMaxRawStreamBytes}, 32*1024),
		maxLine: fingerprintMaxSSELineBytes,
	}
}

func (r *boundedSSEReader) ReadLine() (string, error) {
	var lineBuf []byte
	for {
		frag, isPrefix, err := r.br.ReadLine()
		if len(frag) > 0 {
			if len(lineBuf)+len(frag) > r.maxLine {
				return "", errors.New("SSE line exceeded maximum byte limit")
			}
			lineBuf = append(lineBuf, frag...)
		}
		if err != nil {
			if err == io.EOF && len(lineBuf) > 0 {
				return string(lineBuf), io.EOF
			}
			return string(lineBuf), err
		}
		if !isPrefix {
			return string(lineBuf), nil
		}
	}
}

func stringifyErrorCode(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case float64:
		return fmt.Sprintf("%.0f", c)
	case int:
		return fmt.Sprintf("%d", c)
	case int64:
		return fmt.Sprintf("%d", c)
	default:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func classifyStreamError(errType, errCode, errMsg string) error {
	codeTokens := strings.Fields(strings.TrimSpace(errCode))
	hasCodeToken := func(targets ...string) bool {
		for _, tok := range codeTokens {
			for _, t := range targets {
				if tok == t {
					return true
				}
			}
		}
		return false
	}
	combined := strings.ToLower(strings.Join([]string{errType, errCode, errMsg}, " "))
	switch {
	case hasCodeToken("429") ||
		strings.Contains(combined, "rate_limit") ||
		strings.Contains(combined, "rate limit") ||
		strings.Contains(combined, "too many requests") ||
		strings.Contains(combined, "resource_exhausted") ||
		strings.Contains(combined, "overloaded") ||
		strings.Contains(combined, "429"):
		return fmt.Errorf("%w: %s", ErrFingerprintUpstreamRateLimit, errMsg)
	case hasCodeToken("401", "403") ||
		strings.Contains(combined, "http 401") ||
		strings.Contains(combined, "http 403") ||
		strings.Contains(combined, "status 401") ||
		strings.Contains(combined, "status 403") ||
		strings.Contains(combined, "access_denied") ||
		strings.Contains(combined, "permission_denied") ||
		strings.Contains(combined, "authentication") ||
		strings.Contains(combined, "unauthorized") ||
		strings.Contains(combined, "permission") ||
		strings.Contains(combined, "forbidden") ||
		strings.Contains(combined, "invalid_api_key") ||
		strings.Contains(combined, "unauthenticated"):
		return fmt.Errorf("%w: %s", ErrFingerprintUpstreamAuth, errMsg)
	default:
		return errors.New(errMsg)
	}
}

func isClaudeCleanStopReason(stopReason string) bool {
	switch strings.ToLower(strings.TrimSpace(stopReason)) {
	case "end_turn", "stop_sequence":
		return true
	default:
		return false
	}
}

// consumeClaudeFingerprintSSE requires explicit message_stop and an affirmative clean stop_reason
// ("end_turn" or "stop_sequence"), bounds raw stream/line sizes, and excludes thinking/tool deltas.
func consumeClaudeFingerprintSSE(body io.Reader, startedAt time.Time) (*TextProbeResult, error) {
	reader := newBoundedSSEReader(body)
	var sb strings.Builder
	var firstByteMs *int64
	stopReason := ""
	seenStop := false
	truncated := false

	for {
		line, err := reader.ReadLine()
		if firstByteMs == nil && len(line) > 0 {
			ms := time.Since(startedAt).Milliseconds()
			firstByteMs = &ms
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && sseDataPrefix.MatchString(trimmed) {
			jsonStr := sseDataPrefix.ReplaceAllString(trimmed, "")
			if jsonStr == "[DONE]" {
				// [DONE] without message_stop does not establish clean Anthropic termination.
				break
			}
			var data map[string]any
			if json.Unmarshal([]byte(jsonStr), &data) == nil {
				switch ev, _ := data["type"].(string); ev {
				case "content_block_delta":
					if delta, ok := data["delta"].(map[string]any); ok {
						// Explicitly require text_delta so thinking_delta / input_json_delta are excluded.
						if deltaType, _ := delta["type"].(string); deltaType == "" || deltaType == "text_delta" {
							if text, ok := delta["text"].(string); ok {
								if appendBoundedText(&sb, text) {
									truncated = true
								}
							}
						}
					}
				case "message_delta":
					if delta, ok := data["delta"].(map[string]any); ok {
						if sr, ok := delta["stop_reason"].(string); ok && strings.TrimSpace(sr) != "" {
							stopReason = strings.TrimSpace(sr)
						}
					}
				case "message_stop":
					seenStop = true
				case "error":
					errMsg := "claude stream error"
					errType, errCode := "", ""
					if errData, ok := data["error"].(map[string]any); ok {
						if m, ok := errData["message"].(string); ok && m != "" {
							errMsg = m
						}
						errType, _ = errData["type"].(string)
						errCode = stringifyErrorCode(errData["code"])
					} else if m, ok := data["message"].(string); ok && m != "" {
						errMsg = m
						errCode = stringifyErrorCode(data["code"])
					}
					return nil, classifyStreamError(errType, errCode, errMsg)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("claude stream read error: %w", err)
		}
		if seenStop {
			break
		}
	}

	if !seenStop {
		truncated = true
		if stopReason == "" {
			stopReason = "premature_eof"
		}
	} else if !isClaudeCleanStopReason(stopReason) {
		truncated = true
		if stopReason == "" {
			stopReason = "missing_stop_reason"
		}
	}
	return &TextProbeResult{
		Text:         sb.String(),
		FinishReason: stopReason,
		FirstByteMs:  firstByteMs,
		DurationMs:   time.Since(startedAt).Milliseconds(),
		Truncated:    truncated,
	}, nil
}

func extractOpenAIResponsesOutputItem(item map[string]any, textBuf, refusalBuf *strings.Builder) bool {
	if item == nil {
		return false
	}
	if itemType, _ := item["type"].(string); strings.EqualFold(strings.TrimSpace(itemType), "reasoning") {
		return false
	}
	content, ok := item["content"].([]any)
	if !ok {
		return false
	}
	truncated := false
	for _, rawPart := range content {
		part, ok := rawPart.(map[string]any)
		if !ok {
			continue
		}
		partType, _ := part["type"].(string)
		switch strings.ToLower(strings.TrimSpace(partType)) {
		case "output_text", "text", "":
			if text, ok := part["text"].(string); ok && text != "" {
				if appendBoundedText(textBuf, text) {
					truncated = true
				}
			}
		case "refusal":
			if ref, ok := part["refusal"].(string); ok && ref != "" {
				appendBoundedText(refusalBuf, ref)
			} else if text, ok := part["text"].(string); ok && text != "" {
				appendBoundedText(refusalBuf, text)
			}
		}
	}
	return truncated
}

// consumeOpenAIResponsesFingerprintSSE requires response.completed/done with explicit status="completed",
// bounds raw stream/line sizes, reads response.output_text.delta chunks with safe fallback to
// response.output_text.done / response.output_item.done / response.completed when deltas are absent,
// and detects refusal payloads cleanly.
func consumeOpenAIResponsesFingerprintSSE(body io.Reader, startedAt time.Time) (*TextProbeResult, error) {
	reader := newBoundedSSEReader(body)
	var sb strings.Builder
	var doneTextBuf strings.Builder
	var itemDoneTextBuf strings.Builder
	var completedTextBuf strings.Builder
	var refusalDeltaBuf strings.Builder
	var refusalDoneBuf strings.Builder
	var itemDoneRefusalBuf strings.Builder
	var completedRefusalBuf strings.Builder
	var firstByteMs *int64
	seenCompleted := false
	truncated := false
	doneTruncated := false
	itemDoneTruncated := false
	completedTruncated := false
	finishReason := ""

	for {
		line, err := reader.ReadLine()
		if firstByteMs == nil && len(line) > 0 {
			ms := time.Since(startedAt).Milliseconds()
			firstByteMs = &ms
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && sseDataPrefix.MatchString(trimmed) {
			jsonStr := sseDataPrefix.ReplaceAllString(trimmed, "")
			if jsonStr == "[DONE]" {
				break
			}
			var data map[string]any
			if json.Unmarshal([]byte(jsonStr), &data) == nil {
				switch ev, _ := data["type"].(string); ev {
				case "response.output_text.delta":
					if delta, ok := data["delta"].(string); ok {
						if appendBoundedText(&sb, delta) {
							truncated = true
						}
					}
				case "response.output_text.done":
					if text, ok := data["text"].(string); ok && text != "" {
						if appendBoundedText(&doneTextBuf, text) {
							doneTruncated = true
						}
					}
				case "response.output_item.done":
					if item, ok := data["item"].(map[string]any); ok {
						if extractOpenAIResponsesOutputItem(item, &itemDoneTextBuf, &itemDoneRefusalBuf) {
							itemDoneTruncated = true
						}
					}
				case "response.refusal.delta":
					if delta, ok := data["delta"].(string); ok && delta != "" {
						appendBoundedText(&refusalDeltaBuf, delta)
					}
				case "response.refusal.done":
					if refusal, ok := data["refusal"].(string); ok && refusal != "" {
						appendBoundedText(&refusalDoneBuf, refusal)
					}
				case "response.incomplete":
					truncated = true
					finishReason = "incomplete"
				case "response.completed", "response.done":
					seenCompleted = true
					st := ""
					if respObj, ok := data["response"].(map[string]any); ok {
						st, _ = respObj["status"].(string)
						if outputItems, ok := respObj["output"].([]any); ok {
							for _, rawItem := range outputItems {
								if item, ok := rawItem.(map[string]any); ok {
									if extractOpenAIResponsesOutputItem(item, &completedTextBuf, &completedRefusalBuf) {
										completedTruncated = true
									}
								}
							}
						}
					}
					st = strings.TrimSpace(st)
					if strings.EqualFold(st, "completed") {
						finishReason = st
					} else {
						truncated = true
						if st == "" {
							finishReason = "missing_status"
						} else {
							finishReason = st
						}
					}
				case "response.failed", "error":
					errMsg := "openai response failed"
					errType, errCode := "", ""
					if respObj, ok := data["response"].(map[string]any); ok {
						if errObj, ok := respObj["error"].(map[string]any); ok {
							if m, ok := errObj["message"].(string); ok && m != "" {
								errMsg = m
							}
							errType, _ = errObj["type"].(string)
							errCode = stringifyErrorCode(errObj["code"])
						}
					}
					if errObj, ok := data["error"].(map[string]any); ok {
						if m, ok := errObj["message"].(string); ok && m != "" {
							errMsg = m
						}
						if t, ok := errObj["type"].(string); ok && t != "" {
							errType = t
						}
						if c := stringifyErrorCode(errObj["code"]); c != "" {
							errCode = c
						}
					} else if errStr, ok := data["error"].(string); ok && strings.TrimSpace(errStr) != "" {
						errMsg = strings.TrimSpace(errStr)
					}
					// Flat Responses error events (e.g. {"type":"error","code":"access_denied","status":403,"message":"..."}).
					if m, ok := data["message"].(string); ok && strings.TrimSpace(m) != "" && errMsg == "openai response failed" {
						errMsg = strings.TrimSpace(m)
					}
					var codeParts []string
					if errCode != "" {
						codeParts = append(codeParts, errCode)
					}
					if c := stringifyErrorCode(data["code"]); c != "" && c != errCode {
						codeParts = append(codeParts, c)
					}
					if s := stringifyErrorCode(data["status"]); s != "" {
						codeParts = append(codeParts, s)
					}
					if t, ok := data["error_type"].(string); ok && t != "" && errType == "" {
						errType = t
					}
					return nil, classifyStreamError(errType, strings.Join(codeParts, " "), errMsg)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("responses stream read error: %w", err)
		}
		if seenCompleted {
			break
		}
	}

	finalText := sb.String()
	if finalText == "" {
		switch {
		case doneTextBuf.Len() > 0:
			finalText = doneTextBuf.String()
			truncated = truncated || doneTruncated
		case itemDoneTextBuf.Len() > 0:
			finalText = itemDoneTextBuf.String()
			truncated = truncated || itemDoneTruncated
		case completedTextBuf.Len() > 0:
			finalText = completedTextBuf.String()
			truncated = truncated || completedTruncated
		}
	}

	finalRefusal := refusalDeltaBuf.String()
	if strings.TrimSpace(finalRefusal) == "" {
		switch {
		case refusalDoneBuf.Len() > 0:
			finalRefusal = refusalDoneBuf.String()
		case itemDoneRefusalBuf.Len() > 0:
			finalRefusal = itemDoneRefusalBuf.String()
		case completedRefusalBuf.Len() > 0:
			finalRefusal = completedRefusalBuf.String()
		}
	}

	if !seenCompleted {
		truncated = true
		if finishReason == "" {
			finishReason = "premature_eof"
		}
	}
	if strings.TrimSpace(finalText) == "" && strings.TrimSpace(finalRefusal) != "" {
		truncated = true
		finishReason = "refusal"
	}
	return &TextProbeResult{
		Text:         finalText,
		Refusal:      strings.TrimSpace(finalRefusal),
		FinishReason: finishReason,
		FirstByteMs:  firstByteMs,
		DurationMs:   time.Since(startedAt).Milliseconds(),
		Truncated:    truncated,
	}, nil
}

// inlineThinkFilter strips case-insensitive <think>...</think> blocks incrementally across
// SSE delta chunks so inline reasoning scratchpads never pollute number extraction or consume
// the bounded response buffer. Unclosed <think> blocks are discarded through EOF.
type inlineThinkFilter struct {
	inThink bool
	pending string
}

// asciiLower lowercases only ASCII A-Z bytes so byte length and offsets stay
// identical to s even when s contains Unicode runes whose Unicode lowercase
// expands UTF-8 byte length (e.g., 'Ⱥ' -> 'ⱥ').
func asciiLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func (f *inlineThinkFilter) Write(chunk string) string {
	if chunk == "" {
		return ""
	}
	data := f.pending + chunk
	f.pending = ""
	var out strings.Builder
	for len(data) > 0 {
		lower := asciiLower(data)
		if !f.inThink {
			idx := strings.Index(lower, "<think>")
			if idx >= 0 {
				out.WriteString(data[:idx])
				data = data[idx+len("<think>"):]
				f.inThink = true
				continue
			}
			hold := partialTagSuffixLen(lower, "<think>")
			if hold > 0 {
				out.WriteString(data[:len(data)-hold])
				f.pending = data[len(data)-hold:]
			} else {
				out.WriteString(data)
			}
			break
		}
		idx := strings.Index(lower, "</think>")
		if idx >= 0 {
			data = data[idx+len("</think>"):]
			f.inThink = false
			continue
		}
		hold := partialTagSuffixLen(lower, "</think>")
		if hold > 0 {
			f.pending = data[len(data)-hold:]
		}
		break
	}
	return out.String()
}

func (f *inlineThinkFilter) Flush() string {
	if f.inThink {
		f.pending = ""
		return ""
	}
	rem := f.pending
	f.pending = ""
	return rem
}

func partialTagSuffixLen(lower, tag string) int {
	maxLen := len(tag) - 1
	if len(lower) < maxLen {
		maxLen = len(lower)
	}
	for n := maxLen; n > 0; n-- {
		if strings.HasSuffix(lower, tag[:n]) {
			return n
		}
	}
	return 0
}

// consumeChatCompletionsFingerprintSSE extracts only delta.content (excluding reasoning_content/tool_calls
// and inline <think>...</think> scratchpads), detects refusals, bounds raw stream/line sizes,
// and requires explicit finish_reason="stop".
func consumeChatCompletionsFingerprintSSE(body io.Reader, startedAt time.Time) (*TextProbeResult, error) {
	reader := newBoundedSSEReader(body)
	var sb strings.Builder
	var refusalBuf strings.Builder
	var thinkFilter inlineThinkFilter
	var firstByteMs *int64
	seenDone := false
	finishReason := ""
	truncated := false

	for {
		line, err := reader.ReadLine()
		if firstByteMs == nil && len(line) > 0 {
			ms := time.Since(startedAt).Milliseconds()
			firstByteMs = &ms
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && sseDataPrefix.MatchString(trimmed) {
			jsonStr := sseDataPrefix.ReplaceAllString(trimmed, "")
			if jsonStr == "[DONE]" {
				seenDone = true
				break
			}
			var data map[string]any
			if json.Unmarshal([]byte(jsonStr), &data) == nil {
				if errObj, ok := data["error"].(map[string]any); ok {
					errMsg := "chat completions stream error"
					errType, errCode := "", ""
					if m, ok := errObj["message"].(string); ok && m != "" {
						errMsg = m
					}
					errType, _ = errObj["type"].(string)
					errCode = stringifyErrorCode(errObj["code"])
					return nil, classifyStreamError(errType, errCode, errMsg)
				}
				if choices, ok := data["choices"].([]any); ok && len(choices) > 0 {
					if ch, ok := choices[0].(map[string]any); ok {
						if delta, ok := ch["delta"].(map[string]any); ok {
							if text, ok := delta["content"].(string); ok && text != "" {
								filtered := thinkFilter.Write(text)
								if appendBoundedText(&sb, filtered) {
									truncated = true
								}
							}
							if ref, ok := delta["refusal"].(string); ok && ref != "" {
								appendBoundedText(&refusalBuf, ref)
							}
						} else if msg, ok := ch["message"].(map[string]any); ok {
							if sb.Len() == 0 {
								if text, ok := msg["content"].(string); ok && text != "" {
									filtered := thinkFilter.Write(text)
									if appendBoundedText(&sb, filtered) {
										truncated = true
									}
								}
							}
							if ref, ok := msg["refusal"].(string); ok && ref != "" {
								appendBoundedText(&refusalBuf, ref)
							}
						}
						if fr, ok := ch["finish_reason"].(string); ok && fr != "" {
							finishReason = fr
						}
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("chat completions stream read error: %w", err)
		}
	}

	if tail := thinkFilter.Flush(); tail != "" {
		if appendBoundedText(&sb, tail) {
			truncated = true
		}
	}

	finalRefusal := strings.TrimSpace(refusalBuf.String())
	if !seenDone && finishReason == "" {
		truncated = true
		finishReason = "premature_eof"
	} else if !strings.EqualFold(finishReason, "stop") {
		truncated = true
		if finishReason == "" {
			finishReason = "missing_finish_reason"
		}
	}
	if strings.TrimSpace(sb.String()) == "" && finalRefusal != "" {
		truncated = true
		finishReason = "refusal"
	}
	return &TextProbeResult{
		Text:         sb.String(),
		Refusal:      finalRefusal,
		FinishReason: finishReason,
		FirstByteMs:  firstByteMs,
		DurationMs:   time.Since(startedAt).Milliseconds(),
		Truncated:    truncated,
	}, nil
}

// consumeGeminiFingerprintSSE accepts both "data: " and "data:" SSE lines, bounds raw stream/line sizes,
// excludes thought parts, and requires explicit finishReason="STOP".
func consumeGeminiFingerprintSSE(body io.Reader, startedAt time.Time) (*TextProbeResult, error) {
	reader := newBoundedSSEReader(body)
	var sb strings.Builder
	var firstByteMs *int64
	finishReason := ""
	truncated := false

	for {
		line, err := reader.ReadLine()
		if firstByteMs == nil && len(line) > 0 {
			ms := time.Since(startedAt).Milliseconds()
			firstByteMs = &ms
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && sseDataPrefix.MatchString(trimmed) {
			jsonStr := sseDataPrefix.ReplaceAllString(trimmed, "")
			if jsonStr == "[DONE]" {
				break
			}
			var data map[string]any
			if json.Unmarshal([]byte(jsonStr), &data) == nil {
				if wrapped, ok := data["response"].(map[string]any); ok && wrapped != nil {
					data = wrapped
				}
				if errObj, ok := data["error"].(map[string]any); ok {
					errMsg := "gemini stream error"
					errStatus := ""
					if m, ok := errObj["message"].(string); ok && m != "" {
						errMsg = m
					}
					errStatus, _ = errObj["status"].(string)
					errCode := stringifyErrorCode(errObj["code"])
					return nil, classifyStreamError(errStatus, errCode, errMsg)
				}
				if candidates, ok := data["candidates"].([]any); ok && len(candidates) > 0 {
					if cand, ok := candidates[0].(map[string]any); ok {
						if content, ok := cand["content"].(map[string]any); ok {
							if parts, ok := content["parts"].([]any); ok {
								for _, part := range parts {
									pm, ok := part.(map[string]any)
									if !ok {
										continue
									}
									// Exclude thought/reasoning parts from Gemini 2.5/3/4 thinking models.
									if thought, _ := pm["thought"].(bool); thought {
										continue
									}
									if text, ok := pm["text"].(string); ok && text != "" {
										if appendBoundedText(&sb, text) {
											truncated = true
										}
									}
								}
							}
						}
						if fr, ok := cand["finishReason"].(string); ok && fr != "" {
							finishReason = fr
						}
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("gemini stream read error: %w", err)
		}
	}

	if finishReason == "" {
		truncated = true
		finishReason = "premature_eof"
	} else if !strings.EqualFold(finishReason, "STOP") {
		truncated = true
	}
	return &TextProbeResult{
		Text:         sb.String(),
		FinishReason: finishReason,
		FirstByteMs:  firstByteMs,
		DurationMs:   time.Since(startedAt).Milliseconds(),
		Truncated:    truncated,
	}, nil
}
