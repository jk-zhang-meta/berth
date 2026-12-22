package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DATA-DOG/go-sqlmock"
	lmfpd "github.com/Ikaleio/dubias/sdk/go"
	"github.com/klauspost/compress/zstd"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func testReferenceBankMap() map[string]FingerprintReferenceModel {
	models := []FingerprintReferenceModel{
		{ID: "claude-opus-4.6", DisplayName: "claude-opus-4.6", Family: "claude", FamilyName: "Claude"},
		{ID: "claude-sonnet-4.6", DisplayName: "claude-sonnet-4.6", Family: "claude", FamilyName: "Claude"},
		{ID: "claude-3.5-sonnet", DisplayName: "claude-3.5-sonnet", Family: "claude", FamilyName: "Claude"},
		{ID: "claude-3.7-sonnet", DisplayName: "claude-3.7-sonnet", Family: "claude", FamilyName: "Claude"},
		{ID: "gpt-5", DisplayName: "gpt-5", Family: "gpt", FamilyName: "GPT"},
		{ID: "gpt-6-astra", DisplayName: "gpt-6-astra/6.1-sol", Family: "gpt", FamilyName: "GPT"},
		{ID: "qwen3.8-max-0902", DisplayName: "qwen3.8-max-0902", Family: "qwen", FamilyName: "Qwen"},
		{ID: "deepseek-v4-pro-0813", DisplayName: "deepseek-v4-pro-0813", Family: "deepseek", FamilyName: "DeepSeek"},
		{ID: "deepseek-v4.1-flash-1017", DisplayName: "deepseek-v4.1-flash-1017", Family: "deepseek", FamilyName: "DeepSeek"},
		{ID: "deepseek-v4.1-flash-1214", DisplayName: "deepseek-v4.1-flash-1214", Family: "deepseek", FamilyName: "DeepSeek"},
		{ID: "gemini-3.1-pro-preview", DisplayName: "gemini-3.1-pro-preview", Family: "gemini", FamilyName: "Gemini"},
	}
	out := make(map[string]FingerprintReferenceModel, len(models))
	for _, m := range models {
		out[m.ID] = m
	}
	return out
}

func TestResolveExpectedIdentity_ExactAliasesAndMapping(t *testing.T) {
	bank := testReferenceBankMap()

	cases := []struct {
		name      string
		requested string
		upstream  string
		wantID    string
		wantIn    bool
		wantAmb   bool
	}{
		{"exact date-tagged model preserved", "qwen3.8-max-0902", "qwen3.8-max-0902", "qwen3.8-max-0902", true, false},
		{"claude dash to dot", "claude-opus-4-6", "claude-opus-4-6", "claude-opus-4.6", true, false},
		{"claude 3-5 dash to dot with date", "claude-3-5-sonnet-20241022", "claude-3-5-sonnet-20241022", "claude-3.5-sonnet", true, false},
		{"claude 3-7 dash to dot with thinking suffix", "claude-3-7-sonnet-20250219:thinking", "claude-3-7-sonnet-20250219:thinking", "claude-3.7-sonnet", true, false},
		{"hyphenated ISO date stripped", "gpt-5-2025-08-07", "gpt-5-2025-08-07", "gpt-5", true, false},
		{"hyphenated ISO date with effort suffix", "gpt-5-2026-11-17:high", "gpt-5-2026-11-17:high", "gpt-5", true, false},
		{"claude with date suffix", "claude-opus-4-6-20260205", "claude-opus-4-6-20260205", "claude-opus-4.6", true, false},
		{"bedrock ARN model", "us.anthropic.claude-opus-4-6-20260205-v1:0", "us.anthropic.claude-opus-4-6-20260205-v1:0", "claude-opus-4.6", true, false},
		{"vendor prefix + thinking suffix", "anthropic/claude-sonnet-4-6:thinking", "anthropic/claude-sonnet-4-6:thinking", "claude-sonnet-4.6", true, false},
		{"shared identity gpt-6.1-sol", "gpt-6.1-sol", "gpt-6.1-sol", "gpt-6-astra", true, false},
		{"intentional account model mapping honored", "claude-opus-4-6", "claude-sonnet-4-6", "claude-sonnet-4.6", true, false},
		{"distinct unlisted upstream mapping does not fall back to requested", "claude-opus-4-6", "my-private-unlisted-model", "", false, false},
		{"gpt-6-0902 must not prefix-match gpt-6-astra", "gpt-6-0902", "gpt-6-0902", "", false, false},
		{"different 4-digit snapshot date does not alias sibling", "qwen3.8-max-1001", "qwen3.8-max-1001", "", false, false},
		{"ambiguous 4-digit date strip rejected", "deepseek-v4.1-flash-0101", "deepseek-v4.1-flash-0101", "", false, true},
		{"unlisted model stays unlisted", "llama-4-custom-local", "llama-4-custom-local", "", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveExpectedIdentity(tc.requested, tc.upstream, bank)
			require.Equal(t, tc.wantID, got.ExpectedIdentity)
			require.Equal(t, tc.wantIn, got.ModelInBank)
			require.Equal(t, tc.wantAmb, got.Ambiguous)
		})
	}
}

func TestEvaluateFingerprintVerdict_ClosedSetDiscipline(t *testing.T) {
	cfg := DefaultFingerprintVerdictConfig()
	fp := func(v float64) *float64 { return &v }
	scope := "reference-closed-set"

	// 1. High-confidence match.
	id := FingerprintIdentityResolution{RequestedModel: "claude-opus-4-6", UpstreamModel: "claude-opus-4-6", ExpectedIdentity: "claude-opus-4.6", ModelInBank: true}
	res := EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision:          "scored",
		Prediction:        "claude-opus-4.6",
		PredictionName:    "claude-opus-4.6",
		Probability:       fp(0.94),
		ProbabilityStatus: "reference_calibrated",
		ProbabilityScope:  &scope,
		UsedOutputs:       3,
		Results: []lmfpd.AnalysisResult{
			{Model: "claude-opus-4.6", Probability: fp(0.94)},
			{Model: "claude-sonnet-4.6", Probability: fp(0.06)},
		},
	}, id, cfg)
	require.Equal(t, FingerprintVerdictMatched, res.Verdict)
	require.Equal(t, "calibrated_top1_match", res.VerdictReason)
	require.NotNil(t, res.RequestedModelRank)
	require.Equal(t, 1, *res.RequestedModelRank)

	// 2. High-confidence mismatch with low expected probability -> suspected_substitution.
	res = EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision:          "scored",
		Prediction:        "claude-sonnet-4.6",
		PredictionName:    "claude-sonnet-4.6",
		Probability:       fp(0.91),
		ProbabilityStatus: "reference_calibrated",
		ProbabilityScope:  &scope,
		UsedOutputs:       3,
		Results: []lmfpd.AnalysisResult{
			{Model: "claude-sonnet-4.6", Probability: fp(0.91)},
			{Model: "claude-opus-4.6", Probability: fp(0.05)},
		},
	}, id, cfg)
	require.Equal(t, FingerprintVerdictSuspectedSubstitution, res.Verdict)
	require.Equal(t, "calibrated_identity_mismatch", res.VerdictReason)

	// 3. Borderline mismatch where expected model still has >= 0.15 probability -> inconclusive.
	res = EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision:          "scored",
		Prediction:        "claude-sonnet-4.6",
		PredictionName:    "claude-sonnet-4.6",
		Probability:       fp(0.76),
		ProbabilityStatus: "reference_calibrated",
		ProbabilityScope:  &scope,
		UsedOutputs:       3,
		Results: []lmfpd.AnalysisResult{
			{Model: "claude-sonnet-4.6", Probability: fp(0.76)},
			{Model: "claude-opus-4.6", Probability: fp(0.20)},
		},
	}, id, cfg)
	require.Equal(t, FingerprintVerdictInconclusive, res.Verdict)

	// 4. Null calibration must never become zero or trigger substitution.
	res = EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision:          "scored",
		Prediction:        "claude-sonnet-4.6",
		PredictionName:    "claude-sonnet-4.6",
		Probability:       nil,
		ProbabilityStatus: "unavailable",
		UsedOutputs:       3,
		Results: []lmfpd.AnalysisResult{
			{Model: "claude-sonnet-4.6", Probability: nil},
			{Model: "claude-opus-4.6", Probability: nil},
		},
	}, id, cfg)
	require.Equal(t, FingerprintVerdictInconclusive, res.Verdict)
	require.Equal(t, "calibration_unavailable", res.VerdictReason)
	require.Nil(t, res.Confidence)
	require.Nil(t, res.RequestedModelProbability)

	// 5. Partial ranking -> inconclusive.
	res = EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision:    "partial",
		Prediction:  "claude-sonnet-4.6",
		UsedOutputs: 2,
	}, id, cfg)
	require.Equal(t, FingerprintVerdictInconclusive, res.Verdict)
	require.Equal(t, "partial_samples", res.VerdictReason)

	// 6. Sequence failing model_like gate -> suspicious_sequence (never falsely labeled matched/substitution).
	res = EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision: "not_model",
		Sequence: &lmfpd.Sequence{ModelLike: false, Autocorrelation: 0.99},
	}, id, cfg)
	require.Equal(t, FingerprintVerdictSuspiciousSequence, res.Verdict)
	require.NotNil(t, res.ModelLike)
	require.False(t, *res.ModelLike)

	// 7. Unlisted reference model -> unlisted_reference even with 0.99 top-1 prediction.
	unlisted := FingerprintIdentityResolution{RequestedModel: "custom-model-v1", UpstreamModel: "custom-model-v1", ModelInBank: false}
	res = EvaluateFingerprintVerdict(&lmfpd.Analysis{
		Decision:          "scored",
		Prediction:        "claude-sonnet-4.6",
		Probability:       fp(0.99),
		ProbabilityStatus: "reference_calibrated",
		UsedOutputs:       3,
	}, unlisted, cfg)
	require.Equal(t, FingerprintVerdictUnlistedReference, res.Verdict)
}

func TestFingerprintSSEParsers_StrictTerminationAndNonAnswerExclusion(t *testing.T) {
	now := time.Now()

	// Claude: excludes thinking_delta and accepts complete message_stop with end_turn.
	claudeSSE := strings.Join([]string{
		`data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"1 2 3 4 5"}}`,
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108 215"}}`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")
	res, err := consumeClaudeFingerprintSSE(strings.NewReader(claudeSSE), now)
	require.NoError(t, err)
	require.Equal(t, "42 108 215", res.Text)
	require.False(t, res.Truncated)
	require.Equal(t, "end_turn", res.FinishReason)

	// Claude premature EOF without message_stop -> marked Truncated.
	claudePremature := `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108"}}` + "\n"
	res, err = consumeClaudeFingerprintSSE(strings.NewReader(claudePremature), now)
	require.NoError(t, err)
	require.True(t, res.Truncated)
	require.Equal(t, "premature_eof", res.FinishReason)

	// Claude [DONE] without message_stop -> MUST still be marked Truncated (H-05).
	claudeDoneOnly := strings.Join([]string{
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108"}}`,
		`data: [DONE]`,
		``,
	}, "\n")
	res, err = consumeClaudeFingerprintSSE(strings.NewReader(claudeDoneOnly), now)
	require.NoError(t, err)
	require.True(t, res.Truncated)

	// Claude non-clean stop_reason (tool_use / refusal) -> marked Truncated (H-05).
	claudeToolUse := strings.Join([]string{
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108"}}`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")
	res, err = consumeClaudeFingerprintSSE(strings.NewReader(claudeToolUse), now)
	require.NoError(t, err)
	require.True(t, res.Truncated)
	require.Equal(t, "tool_use", res.FinishReason)

	// Claude missing/null/empty stop_reason even with message_stop -> marked Truncated (High 2).
	for _, payload := range []string{
		strings.Join([]string{
			`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108"}}`,
			`data: {"type":"message_stop"}`,
			``,
		}, "\n"),
		strings.Join([]string{
			`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108"}}`,
			`data: {"type":"message_delta","delta":{"stop_reason":null}}`,
			`data: {"type":"message_stop"}`,
			``,
		}, "\n"),
		strings.Join([]string{
			`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"42 108"}}`,
			`data: {"type":"message_delta","delta":{"stop_reason":""}}`,
			`data: {"type":"message_stop"}`,
			``,
		}, "\n"),
	} {
		res, err = consumeClaudeFingerprintSSE(strings.NewReader(payload), now)
		require.NoError(t, err)
		require.True(t, res.Truncated)
		require.Equal(t, "missing_stop_reason", res.FinishReason)
	}
	require.False(t, isClaudeCleanStopReason(""))

	// Claude HTTP 200 SSE stream rate limit error -> classified as ErrFingerprintUpstreamRateLimit (M-03).
	claudeRateLimit := `data: {"type":"error","error":{"type":"rate_limit_error","message":"Too many requests"}}` + "\n"
	_, err = consumeClaudeFingerprintSSE(strings.NewReader(claudeRateLimit), now)
	require.ErrorIs(t, err, ErrFingerprintUpstreamRateLimit)

	// OpenAI Responses: requires response.completed with explicit status=completed (High 2).
	oaiComplete := strings.Join([]string{
		`data: {"type":"response.output_text.delta","delta":"11 22 33"}`,
		`data: {"type":"response.completed","response":{"status":"completed"}}`,
		``,
	}, "\n")
	res, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(oaiComplete), now)
	require.NoError(t, err)
	require.False(t, res.Truncated)
	require.Equal(t, "completed", res.FinishReason)

	for _, missingStatus := range []string{
		`data: {"type":"response.completed"}` + "\n",
		`data: {"type":"response.completed","response":{}}` + "\n",
		`data: {"type":"response.completed","response":{"status":null}}` + "\n",
		`data: {"type":"response.completed","response":{"status":""}}` + "\n",
	} {
		res, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(missingStatus), now)
		require.NoError(t, err)
		require.True(t, res.Truncated)
		require.Equal(t, "missing_status", res.FinishReason)
	}

	oaiIncomplete := strings.Join([]string{
		`data: {"type":"response.output_text.delta","delta":"11 22 33"}`,
		`data: {"type":"response.completed","response":{"status":"incomplete"}}`,
		``,
	}, "\n")
	res, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(oaiIncomplete), now)
	require.NoError(t, err)
	require.True(t, res.Truncated)
	require.Equal(t, "incomplete", res.FinishReason)

	// OpenAI Responses nested & flat stream auth errors including numeric 401/403 (M-03).
	oaiAuthErr := `data: {"type":"response.failed","response":{"error":{"code":"invalid_api_key","message":"Incorrect API key"}}}` + "\n"
	_, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(oaiAuthErr), now)
	require.ErrorIs(t, err, ErrFingerprintUpstreamAuth)

	oaiFlat401 := `data: {"type":"error","code":"401","message":"bad credentials"}` + "\n"
	_, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(oaiFlat401), now)
	require.ErrorIs(t, err, ErrFingerprintUpstreamAuth)

	oaiFlat403 := `data: {"type":"error","code":403,"message":"access denied"}` + "\n"
	_, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(oaiFlat403), now)
	require.ErrorIs(t, err, ErrFingerprintUpstreamAuth)

	// M5: Symbolic code alongside numeric status=403 must still classify as ErrFingerprintUpstreamAuth.
	oaiMixed403 := `data: {"type":"error","code":"access_denied","status":403,"message":"blocked"}` + "\n"
	_, err = consumeOpenAIResponsesFingerprintSSE(strings.NewReader(oaiMixed403), now)
	require.ErrorIs(t, err, ErrFingerprintUpstreamAuth)

	// Oversized single SSE line is rejected before unbounded allocation.
	oversizedLine := "data: " + strings.Repeat("x", fingerprintMaxSSELineBytes+128) + "\n"
	_, err = consumeClaudeFingerprintSSE(strings.NewReader(oversizedLine), now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "maximum byte limit")

	// M12: Blank-line flooding counts toward the 4 MiB raw SSE byte ceiling.
	blankFlood := strings.Repeat("\n", fingerprintMaxRawStreamBytes+16)
	_, err = consumeClaudeFingerprintSSE(strings.NewReader(blankFlood), now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "SSE stream exceeded maximum byte limit")

	// Chat Completions: ignores reasoning_content, marks finish_reason=length as Truncated.
	chatSSE := strings.Join([]string{
		`data: {"choices":[{"delta":{"reasoning_content":"999 888","content":"12 34"}}]}`,
		`data: {"choices":[{"delta":{},"finish_reason":"length"}]}`,
		`data: [DONE]`,
		``,
	}, "\n")
	res, err = consumeChatCompletionsFingerprintSSE(strings.NewReader(chatSSE), now)
	require.NoError(t, err)
	require.Equal(t, "12 34", res.Text)
	require.True(t, res.Truncated)

	// Chat Completions [DONE] with missing finish_reason -> Truncated (H-05).
	chatMissingFR := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"12 34"}}]}`,
		`data: [DONE]`,
		``,
	}, "\n")
	res, err = consumeChatCompletionsFingerprintSSE(strings.NewReader(chatMissingFR), now)
	require.NoError(t, err)
	require.True(t, res.Truncated)
	require.Equal(t, "missing_finish_reason", res.FinishReason)

	// Chat Completions finish_reason=stop -> clean.
	chatStop := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"12 34"}}]}`,
		`data: {"choices":[{"delta":{},"finish_reason":"stop"}]}`,
		`data: [DONE]`,
		``,
	}, "\n")
	res, err = consumeChatCompletionsFingerprintSSE(strings.NewReader(chatStop), now)
	require.NoError(t, err)
	require.False(t, res.Truncated)
	require.Equal(t, "stop", res.FinishReason)

	// Gemini: supports "data:" without space (M-04), excludes thought:true parts, requires finishReason="STOP" (H-05).
	gemSSE := strings.Join([]string{
		`data:{"candidates":[{"content":{"parts":[{"text":"777 888","thought":true},{"text":"55 66"}]},"finishReason":"STOP"}]}`,
		``,
	}, "\n")
	res, err = consumeGeminiFingerprintSSE(strings.NewReader(gemSSE), now)
	require.NoError(t, err)
	require.Equal(t, "55 66", res.Text)
	require.False(t, res.Truncated)

	// Gemini finishReason=SAFETY -> Truncated (H-05).
	gemSafety := `data: {"candidates":[{"content":{"parts":[{"text":"55 66"}]},"finishReason":"SAFETY"}]}` + "\n"
	res, err = consumeGeminiFingerprintSSE(strings.NewReader(gemSafety), now)
	require.NoError(t, err)
	require.True(t, res.Truncated)
	require.Equal(t, "SAFETY", res.FinishReason)

	// Gemini stream RESOURCE_EXHAUSTED -> ErrFingerprintUpstreamRateLimit (M-03).
	gemRL := `data: {"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Quota exceeded"}}` + "\n"
	_, err = consumeGeminiFingerprintSSE(strings.NewReader(gemRL), now)
	require.ErrorIs(t, err, ErrFingerprintUpstreamRateLimit)
}

func TestFingerprintDetectorManager_VerifiedDownloadAndTamperRejection(t *testing.T) {
	refDir := "/root/.agent-work/runtime/dubias-ref/data"
	if _, err := os.Stat(filepath.Join(refDir, fpDetectorFilename)); err != nil {
		t.Skip("local Dubias reference data not present in runtime scratch; skipping real-artifact verification test")
	}

	rawBank, err := os.ReadFile(filepath.Join(refDir, fpBankFilename))
	require.NoError(t, err)
	rawDet, err := os.ReadFile(filepath.Join(refDir, fpDetectorFilename))
	require.NoError(t, err)
	detSHA := sha256Hex(rawDet)

	enc, err := zstd.NewWriter(nil)
	require.NoError(t, err)
	compressed := enc.EncodeAll(rawDet, nil)
	tamperedRaw := append([]byte(nil), rawDet...)
	tamperedRaw[len(tamperedRaw)/2] ^= 0x01
	compressedTampered := enc.EncodeAll(tamperedRaw, nil)
	_ = enc.Close()

	var bankObj dubiasLocalBank
	require.NoError(t, json.Unmarshal(rawBank, &bankObj))

	var mu sync.Mutex
	tamperChunk := false
	unsafePath := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tamper := tamperChunk
		badPath := unsafePath
		mu.Unlock()
		switch r.URL.Path {
		case "/bundle.json":
			partName := "part0.zst"
			if badPath {
				partName = "../escape.zst"
			}
			manifest := dubiasBundleManifest{
				Schema:         fpBundleSchemaExpected,
				DetectorSchema: fpDetectorSchemaExpected,
				BuiltAt:        bankObj.BuiltAt,
				Models:         bankObj.Models,
				Files: map[string]struct {
					Parts  []string `json:"parts"`
					SHA256 string   `json:"sha256"`
				}{
					fpDetectorFilename: {Parts: []string{partName}, SHA256: detSHA},
				},
			}
			_ = json.NewEncoder(w).Encode(manifest)
		case "/chunks/part0.zst":
			if tamper {
				_, _ = w.Write(compressedTampered)
				return
			}
			_, _ = w.Write(compressed)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Validate HTTPS-only guard rejects HTTP when AllowHTTPTest is false.
	strictMgr := NewFingerprintDetectorManager(FingerprintDetectorOptions{
		CacheDir: t.TempDir(),
		Sources:  []string{srv.URL + "/"},
	})
	_, err = strictMgr.GetSnapshot(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "must use HTTPS")

	// 2. Valid download succeeds and verifies SHA-256 + loads real 83-model Dubias detector.
	cacheDir := t.TempDir()
	mgr := NewFingerprintDetectorManager(FingerprintDetectorOptions{
		CacheDir:      cacheDir,
		Sources:       []string{srv.URL + "/"},
		PinnedSHA256:  detSHA,
		AllowHTTPTest: true,
	})
	snap, err := mgr.GetSnapshot(context.Background())
	require.NoError(t, err)
	require.NotNil(t, snap)
	require.Equal(t, detSHA, snap.DetectorSHA256)
	require.GreaterOrEqual(t, len(snap.Models), 80)

	// 3. Unsafe chunk path rejection preserves previously active validated snapshot.
	mu.Lock()
	tamperChunk = false
	unsafePath = true
	mu.Unlock()
	prevSnap, err := mgr.Refresh(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsafe chunk path")
	require.NotNil(t, prevSnap)
	require.Equal(t, detSHA, prevSnap.DetectorSHA256)

	// 4. Tampered chunk bytes on fresh manager are rejected by zstd/SHA-256 verification.
	mu.Lock()
	tamperChunk = true
	unsafePath = false
	mu.Unlock()
	freshMgr := NewFingerprintDetectorManager(FingerprintDetectorOptions{
		CacheDir:      t.TempDir(),
		Sources:       []string{srv.URL + "/"},
		AllowHTTPTest: true,
	})
	_, err = freshMgr.GetSnapshot(context.Background())
	require.Error(t, err)
}

type stubTextProbe struct {
	mu      sync.Mutex
	calls   int
	handler func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error)
}

func (s *stubTextProbe) Run(ctx context.Context, input TextProbeInput) (*TextProbeResult, error) {
	s.mu.Lock()
	s.calls++
	c := s.calls
	s.mu.Unlock()
	return s.handler(ctx, c, input)
}

type stubFingerprintScorer struct {
	fn func(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error)
}

func (s *stubFingerprintScorer) Analyze(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error) {
	return s.fn(outputs, strict)
}

func newStubDetectorManager(scorer fingerprintScorer) *FingerprintDetectorManager {
	mgr := NewFingerprintDetectorManager(FingerprintDetectorOptions{TTL: time.Hour})
	modelMap := testReferenceBankMap()
	models := make([]FingerprintReferenceModel, 0, len(modelMap))
	for _, m := range modelMap {
		models = append(models, m)
	}
	mgr.active.Store(&FingerprintDetectorSnapshot{
		Detector:       scorer,
		BankBuiltAt:    "2026-12-18T00:00:00Z",
		DetectorSHA256: strings.Repeat("a", 64),
		BankSHA256:     strings.Repeat("b", 64),
		SDKVersion:     FingerprintSDKVersion,
		Source:         "stub",
		Models:         models,
		ModelMap:       modelMap,
		LoadedAt:       time.Now().UTC(),
	})
	return mgr
}

func validNumbersText(count int) string {
	nums := make([]string, count)
	for i := 0; i < count; i++ {
		nums[i] = fmtInt(((i*37 + 13) % 355) + 1)
	}
	return strings.Join(nums, " ")
}

// TestBerthFingerprintService_LifecycleAndRound2Guards runs unconditionally in clean CI
// without external Dubias data files and validates every lifecycle & Round 2 invariant.
func TestBerthFingerprintService_LifecycleAndRound2Guards(t *testing.T) {
	now := time.Now().UTC()
	fp := func(v float64) *float64 { return &v }
	scope := "reference-closed-set"
	validSeq := validNumbersText(312)

	t.Run("fatal 429 stops immediately and reconciles orphaned running rows", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(42), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(101), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return nil, ErrFingerprintUpstreamRateLimit
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{
			fn: func(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error) {
				t.Fatalf("scorer must not be invoked when all probes failed")
				return nil, nil
			},
		})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		var events []string
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 42,
			ModelID:   "claude-opus-4-6",
		}, func(ev FingerprintProgressEvent) {
			events = append(events, ev.Type)
		})
		require.NoError(t, err)
		require.Equal(t, 1, probe.calls)
		require.Equal(t, "failed", rec.Status)
		require.Equal(t, FingerprintVerdictFailed, rec.Verdict)
		require.Equal(t, "upstream_rate_limited", rec.VerdictReason)
		require.False(t, rec.AdvisorEligible)
		require.Contains(t, events, "started")
		require.Contains(t, events, "failed")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("H-01 finalize DB error emits failed instead of completed", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(43), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(201), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnError(errors.New("db write timeout"))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return &TextProbeResult{
					Text:           validSeq,
					RequestedModel: "claude-opus-4-6",
					UpstreamModel:  "claude-opus-4-6",
					Protocol:       "anthropic_messages",
					PromptProfile:  "direct_user",
					FinishReason:   "end_turn",
				}, nil
			},
		}
		scorerCalled := false
		mgr := newStubDetectorManager(&stubFingerprintScorer{
			fn: func(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error) {
				scorerCalled = true
				require.Len(t, outputs, 3)
				return &lmfpd.Analysis{
					Decision:          "scored",
					Prediction:        "claude-opus-4.6",
					PredictionName:    "claude-opus-4.6",
					Probability:       fp(0.95),
					ProbabilityStatus: "reference_calibrated",
					ProbabilityScope:  &scope,
					UsedOutputs:       3,
					Results:           []lmfpd.AnalysisResult{{Model: "claude-opus-4.6", Probability: fp(0.95)}},
				}, nil
			},
		})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		var events []FingerprintProgressEvent
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 43,
			ModelID:   "claude-opus-4-6",
		}, func(ev FingerprintProgressEvent) {
			events = append(events, ev)
		})
		require.True(t, scorerCalled, "must reach post-scoring Finalize path")
		require.Error(t, err)
		require.Nil(t, rec)
		require.NotEmpty(t, events)
		require.Equal(t, "failed", events[len(events)-1].Type)
		require.Contains(t, events[len(events)-1].Message, "failed to persist fingerprint result")
		for _, ev := range events {
			require.NotEqual(t, "completed", ev.Type, "must never emit completed when DB finalize failed")
		}
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("H-04 rejects mid-run upstream model change and ignores truncated model drift", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(44), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(202), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				upstream := "claude-opus-4-6"
				if call == 2 {
					upstream = "claude-sonnet-4-6"
				}
				return &TextProbeResult{
					Text:           validSeq,
					RequestedModel: "claude-opus-4-6",
					UpstreamModel:  upstream,
					Protocol:       "anthropic_messages",
					PromptProfile:  "direct_user",
					FinishReason:   "end_turn",
				}, nil
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{
			fn: func(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error) {
				t.Fatalf("scorer must not run on mixed upstream model samples")
				return nil, nil
			},
		})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 44,
			ModelID:   "claude-opus-4-6",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, 2, probe.calls, "must stop before sample 3 once upstream model changes")
		require.Equal(t, "failed", rec.Status)
		require.Equal(t, "upstream_model_changed", rec.VerdictReason)
		require.Equal(t, "claude-opus-4-6", rec.UpstreamModel)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("M-06 empty ModelID persists resolved RequestedModel in Finalize", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(45), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(203), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests[\s\S]*requested_model = \$2`).
			WithArgs(
				"completed", "claude-opus-4-6", "claude-opus-4-6", "claude-opus-4.6",
				"claude-opus-4.6", "claude-opus-4.6", "claude", "Claude",
				"scored", FingerprintVerdictMatched, "calibrated_top1_match",
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				"reference_calibrated", "reference-closed-set",
				3, 3, true, sqlmock.AnyArg(),
				FingerprintSDKVersion, "2026-12-18T00:00:00Z", sqlmock.AnyArg(), sqlmock.AnyArg(),
				"anthropic_messages", "direct_user", 1,
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				"", sqlmock.AnyArg(), int64(203), int64(45),
			).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return &TextProbeResult{
					Text:                validSeq,
					RequestedModel:      "claude-opus-4-6",
					UpstreamModel:       "claude-opus-4-6",
					Protocol:            "anthropic_messages",
					PromptProfile:       "direct_user",
					FinishReason:        "end_turn",
					ObservedConcurrency: 1,
				}, nil
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{
			fn: func(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error) {
				return &lmfpd.Analysis{
					Decision:             "scored",
					Prediction:           "claude-opus-4.6",
					PredictionName:       "claude-opus-4.6",
					FamilyPrediction:     "claude",
					FamilyPredictionName: "Claude",
					Probability:          fp(0.96),
					ProbabilityStatus:    "reference_calibrated",
					ProbabilityScope:     &scope,
					UsedOutputs:          3,
					Results: []lmfpd.AnalysisResult{
						{Model: "claude-opus-4.6", DisplayName: "claude-opus-4.6", Family: "claude", FamilyName: "Claude", Probability: fp(0.96)},
					},
				}, nil
			},
		})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 45,
			ModelID:   "",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "claude-opus-4-6", rec.RequestedModel)
		require.Equal(t, FingerprintVerdictMatched, rec.Verdict)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("duplicate account lock and client cancellation persistence", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		startedCh := make(chan struct{})
		releaseCh := make(chan struct{})
		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(77), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(103), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		blockingProbe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				if call == 1 {
					close(startedCh)
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-releaseCh:
					}
				}
				return nil, context.Canceled
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, blockingProbe, nil)
		runCtx, cancelRun := context.WithCancel(context.Background())
		doneCh := make(chan *BerthFingerprintTestRecord, 1)
		go func() {
			r, _ := svc.RunAccountFingerprint(runCtx, FingerprintRunRequest{AccountID: 77, ModelID: "claude-opus-4-6"}, nil)
			doneCh <- r
		}()
		<-startedCh
		_, dupErr := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{AccountID: 77, ModelID: "claude-opus-4-6"}, nil)
		require.ErrorIs(t, dupErr, ErrFingerprintRunInProgress)
		cancelRun()
		cancelledRec := <-doneCh
		require.NotNil(t, cancelledRec)
		require.Equal(t, "cancelled", cancelledRec.Status)
		require.Equal(t, FingerprintVerdictCancelled, cancelledRec.Verdict)
		require.Equal(t, 1, blockingProbe.calls)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("idempotency replay emits exact terminal event type", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		cols := []string{
			"id", "account_id", "triggered_by_user_id", "idempotency_key",
			"status", "trigger_source",
			"requested_model", "upstream_model", "expected_identity",
			"predicted_model", "predicted_display_name", "predicted_family", "predicted_family_name",
			"decision", "verdict", "verdict_reason",
			"confidence", "requested_model_probability", "requested_model_rank", "ranking_score",
			"probability_status", "probability_scope",
			"used_outputs", "total_outputs", "model_in_bank", "model_like",
			"sdk_version", "bank_built_at", "detector_sha256", "bank_sha256", "verdict_policy_version",
			"protocol", "prompt_profile", "observed_concurrency",
			"advisor_eligible", "advisor_exclusion_reason",
			"top_candidates_json", "samples_json", "sequence_json",
			"error_message", "duration_ms", "started_at", "finished_at", "created_at", "updated_at",
		}
		mock.ExpectQuery(`FROM berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND idempotency_key = \$2`).
			WithArgs(int64(88), "idem-failed-1").
			WillReturnRows(sqlmock.NewRows(cols).AddRow(
				int64(301), int64(88), nil, "idem-failed-1",
				"failed", "manual",
				"claude-opus-4-6", "claude-opus-4-6", "claude-opus-4.6",
				"", "", "", "",
				"error", FingerprintVerdictFailed, "upstream_rate_limited",
				nil, nil, nil, nil,
				"", "",
				0, 3, true, nil,
				FingerprintSDKVersion, "", "", "", FingerprintVerdictPolicyVersion,
				"", "", 0,
				false, "manual_trigger",
				[]byte("[]"), []byte("[]"), nil,
				"upstream rate limited (HTTP 429)", int64(500), now, now, now, now,
			))

		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, &stubTextProbe{}, nil)
		var emitted []FingerprintProgressEvent
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID:      88,
			ModelID:        "claude-opus-4-6",
			IdempotencyKey: "idem-failed-1",
		}, func(ev FingerprintProgressEvent) {
			emitted = append(emitted, ev)
		})
		require.NoError(t, err)
		require.NotNil(t, rec)
		require.Len(t, emitted, 1)
		require.Equal(t, "failed", emitted[0].Type)
		require.Equal(t, "upstream rate limited (HTTP 429)", emitted[0].Message)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("High 1 distributed Redis lock fails closed on error instead of falling back to local lock", func(t *testing.T) {
		db, _, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		// Point at an unused local port so SetNX fails with a connection error.
		brokenRedis := redis.NewClient(&redis.Options{
			Addr:        "127.0.0.1:1",
			DialTimeout: 50 * time.Millisecond,
			MaxRetries:  0,
		})
		defer func() { _ = brokenRedis.Close() }()

		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, &stubTextProbe{}, brokenRedis)
		_, err = svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 91,
			ModelID:   "claude-opus-4-6",
		}, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "acquire distributed fingerprint lock")
	})

	t.Run("High 1 Finalize ownership guard rejects stale finalize when row is no longer running", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(92), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(401), now, now, now))
		// Returning zero rows simulates another replica already recovering the record out of 'running'.
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests[\s\S]*AND status = 'running'`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return &TextProbeResult{
					Text:           validSeq,
					RequestedModel: "claude-opus-4-6",
					UpstreamModel:  "claude-opus-4-6",
					Protocol:       "anthropic_messages",
					PromptProfile:  "direct_user",
					FinishReason:   "end_turn",
				}, nil
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{
			fn: func(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error) {
				return &lmfpd.Analysis{
					Decision:          "scored",
					Prediction:        "claude-opus-4.6",
					PredictionName:    "claude-opus-4.6",
					Probability:       fp(0.95),
					ProbabilityStatus: "reference_calibrated",
					ProbabilityScope:  &scope,
					UsedOutputs:       3,
					Results:           []lmfpd.AnalysisResult{{Model: "claude-opus-4.6", Probability: fp(0.95)}},
				}, nil
			},
		})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		var events []FingerprintProgressEvent
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 92,
			ModelID:   "claude-opus-4-6",
		}, func(ev FingerprintProgressEvent) {
			events = append(events, ev)
		})
		require.ErrorIs(t, err, ErrFingerprintOwnershipLost)
		require.Nil(t, rec)
		require.Equal(t, "failed", events[len(events)-1].Type)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("High 1 RecoverStaleRunning uses updated_at heartbeat and RecoverOrphaned error fails closed", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE status = 'running' AND updated_at < \$1`).
			WillReturnResult(sqlmock.NewResult(0, 2))
		repo := NewBerthFingerprintRepository(db)
		n, err := repo.RecoverStaleRunning(context.Background(), time.Minute)
		require.NoError(t, err)
		require.Equal(t, int64(2), n)

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(93), sqlmock.AnyArg()).
			WillReturnError(errors.New("db lock timeout"))
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(repo, mgr, &stubTextProbe{}, nil)
		_, err = svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 93,
			ModelID:   "claude-opus-4-6",
		}, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "reconcile orphaned fingerprint runs")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("H-04 rejects mid-run protocol or prompt profile drift", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(94), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(404), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				proto := "openai_responses"
				if call == 2 {
					proto = "chat_completions"
				}
				return &TextProbeResult{
					Text:           validSeq,
					RequestedModel: "gpt-6-astra",
					UpstreamModel:  "gpt-6-astra",
					Protocol:       proto,
					PromptProfile:  "direct_user",
					FinishReason:   "completed",
				}, nil
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 94,
			ModelID:   "gpt-6-astra",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, 2, probe.calls)
		require.Equal(t, "failed", rec.Status)
		require.Equal(t, "upstream_routing_changed", rec.VerdictReason)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("M-06 empty ModelID still persists default resolved model when first probe fails", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(95), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(405), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests[\s\S]*requested_model = \$2`).
			WithArgs(
				"failed", "claude-opus-4-6", "claude-opus-4-6", "claude-opus-4.6",
				"", "", "", "",
				"error", FingerprintVerdictFailed, "upstream_rate_limited",
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				"", "",
				0, 3, true, sqlmock.AnyArg(),
				FingerprintSDKVersion, "2026-12-18T00:00:00Z", sqlmock.AnyArg(), sqlmock.AnyArg(),
				"", "", 0,
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), int64(405), int64(95),
			).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return nil, withResolvedProbeModel("claude-opus-4-6", ErrFingerprintUpstreamRateLimit)
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 95,
			ModelID:   "",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "claude-opus-4-6", rec.RequestedModel)
		require.Equal(t, "failed", rec.Status)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("same-key retry on orphaned running row reconciles under lock and replays failed cleanly", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		cols := []string{
			"id", "account_id", "triggered_by_user_id", "idempotency_key",
			"status", "trigger_source",
			"requested_model", "upstream_model", "expected_identity",
			"predicted_model", "predicted_display_name", "predicted_family", "predicted_family_name",
			"decision", "verdict", "verdict_reason",
			"confidence", "requested_model_probability", "requested_model_rank", "ranking_score",
			"probability_status", "probability_scope",
			"used_outputs", "total_outputs", "model_in_bank", "model_like",
			"sdk_version", "bank_built_at", "detector_sha256", "bank_sha256", "verdict_policy_version",
			"protocol", "prompt_profile", "observed_concurrency",
			"advisor_eligible", "advisor_exclusion_reason",
			"top_candidates_json", "samples_json", "sequence_json",
			"error_message", "duration_ms", "started_at", "finished_at", "created_at", "updated_at",
		}
		// 1. Pre-lock lookup finds orphaned 'running' row -> does NOT fast-fail; proceeds to lock + orphan recovery.
		mock.ExpectQuery(`FROM berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND idempotency_key = \$2`).
			WithArgs(int64(96), "idem-orphan-1").
			WillReturnRows(sqlmock.NewRows(cols).AddRow(
				int64(406), int64(96), nil, "idem-orphan-1",
				"running", "manual",
				"claude-opus-4-6", "claude-opus-4-6", "claude-opus-4.6",
				"", "", "", "",
				"", "", "",
				nil, nil, nil, nil,
				"", "",
				0, 3, true, nil,
				FingerprintSDKVersion, "", "", "", FingerprintVerdictPolicyVersion,
				"", "", 0,
				false, "manual_trigger",
				[]byte("[]"), []byte("[]"), nil,
				"", int64(0), now, nil, now, now,
			))
		// 2. Under exclusive lock, RecoverOrphanedForAccount reconciles the orphaned row to 'failed'.
		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(96), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 1))
		// 3. Post-lock lookup sees the reconciled 'failed' record and replays it without INSERT collision.
		mock.ExpectQuery(`FROM berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND idempotency_key = \$2`).
			WithArgs(int64(96), "idem-orphan-1").
			WillReturnRows(sqlmock.NewRows(cols).AddRow(
				int64(406), int64(96), nil, "idem-orphan-1",
				"failed", "manual",
				"claude-opus-4-6", "claude-opus-4-6", "claude-opus-4.6",
				"", "", "", "",
				"error", FingerprintVerdictFailed, "interrupted_restart",
				nil, nil, nil, nil,
				"", "",
				0, 3, true, nil,
				FingerprintSDKVersion, "", "", "", FingerprintVerdictPolicyVersion,
				"", "", 0,
				false, "manual_trigger",
				[]byte("[]"), []byte("[]"), nil,
				"interrupted before completion", int64(0), now, now, now, now,
			))

		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, &stubTextProbe{}, nil)
		var events []FingerprintProgressEvent
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID:      96,
			ModelID:        "claude-opus-4-6",
			IdempotencyKey: "idem-orphan-1",
		}, func(ev FingerprintProgressEvent) {
			events = append(events, ev)
		})
		require.NoError(t, err)
		require.NotNil(t, rec)
		require.Equal(t, "failed", rec.Status)
		require.Len(t, events, 1)
		require.Equal(t, "failed", events[0].Type)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("H1 DB unique running-per-account index violation maps to ErrFingerprintRunInProgress", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(97), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnError(&pq.Error{Code: "23505", Constraint: "berth_fp_account_running_uidx", Message: "duplicate key value violates unique constraint"})

		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, &stubTextProbe{}, nil)
		_, err = svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 97,
			ModelID:   "claude-opus-4-6",
		}, nil)
		require.ErrorIs(t, err, ErrFingerprintRunInProgress)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("Low cancellation Finalize DB failure emits failed instead of cancelled", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(98), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(408), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnError(errors.New("db write error on cancel"))

		runCtx, cancelRun := context.WithCancel(context.Background())
		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				cancelRun()
				return nil, context.Canceled
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		var events []FingerprintProgressEvent
		rec, err := svc.RunAccountFingerprint(runCtx, FingerprintRunRequest{
			AccountID: 98,
			ModelID:   "claude-opus-4-6",
		}, func(ev FingerprintProgressEvent) {
			events = append(events, ev)
		})
		require.Error(t, err)
		require.Nil(t, rec)
		require.Equal(t, "failed", events[len(events)-1].Type)
		require.NotEqual(t, "cancelled", events[len(events)-1].Type)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("T4.4 terminating fatal error (429/401/cooldown) takes precedence over earlier transient 500", func(t *testing.T) {
		cases := []struct {
			name       string
			secondErr  error
			wantReason string
		}{
			{"429 overrides transient 500", ErrFingerprintUpstreamRateLimit, "upstream_rate_limited"},
			{"401 overrides transient 500", ErrFingerprintUpstreamAuth, "upstream_auth_error"},
			{"cooldown overrides transient 500", ErrFingerprintAccountCooldown, "account_cooldown"},
		}
		for idx, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db, mock, err := sqlmock.New()
				require.NoError(t, err)
				defer func() { _ = db.Close() }()

				acctID := int64(150 + idx)
				mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
					WithArgs(acctID, sqlmock.AnyArg()).
					WillReturnResult(sqlmock.NewResult(0, 0))
				mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
					WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(500+idx), now, now, now))
				mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
					WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

				probe := &stubTextProbe{
					handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
						if call == 1 {
							return nil, errors.New("upstream HTTP 500: internal error")
						}
						return nil, tc.secondErr
					},
				}
				mgr := newStubDetectorManager(&stubFingerprintScorer{})
				svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
				rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
					AccountID: acctID,
					ModelID:   "claude-opus-4-6",
				}, nil)
				require.NoError(t, err)
				require.Equal(t, 2, probe.calls)
				require.Equal(t, "failed", rec.Status)
				require.Equal(t, tc.wantReason, rec.VerdictReason)
				require.Equal(t, "cancelled", rec.Samples[2].State)
				require.NoError(t, mock.ExpectationsWereMet())
			})
		}
	})

	t.Run("T4.5 refusal responses classified cleanly instead of parsed 0 numbers", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(160), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(510), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return &TextProbeResult{
					Text:           "",
					Refusal:        "I cannot comply with that request.",
					FinishReason:   "refusal",
					RequestedModel: "gpt-5.2",
					UpstreamModel:  "gpt-5.2",
					Protocol:       "openai_responses",
					PromptProfile:  "openai_responses_default",
				}, nil
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 160,
			ModelID:   "gpt-5.2",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "completed", rec.Status)
		require.Equal(t, FingerprintVerdictUnscorable, rec.Verdict)
		require.Equal(t, "model_refused", rec.VerdictReason)
		require.Contains(t, rec.ErrorMessage, "model refused challenge")
		for _, s := range rec.Samples {
			require.Equal(t, "failed", s.State)
			require.Contains(t, s.Error, "model refused challenge")
		}
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("M8: multi-byte UTF-8 refusal snippet and error truncation preserve valid UTF-8", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
			WithArgs(int64(161), sqlmock.AnyArg()).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(511), now, now, now))
		mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
			WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

		// 3-byte Chinese characters where byte index 200 falls squarely inside a multi-byte rune (200 % 3 == 2).
		longChineseRefusal := strings.Repeat("拒绝执行此请求", 20)
		require.Greater(t, len(longChineseRefusal), 200)

		probe := &stubTextProbe{
			handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
				return &TextProbeResult{
					Text:           "",
					Refusal:        longChineseRefusal,
					FinishReason:   "refusal",
					RequestedModel: "gpt-5.2",
					UpstreamModel:  "gpt-5.2",
					Protocol:       "openai_responses",
					PromptProfile:  "openai_responses_default",
				}, nil
			},
		}
		mgr := newStubDetectorManager(&stubFingerprintScorer{})
		svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
		rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
			AccountID: 161,
			ModelID:   "gpt-5.2",
		}, nil)
		require.NoError(t, err)
		require.Equal(t, "model_refused", rec.VerdictReason)
		require.True(t, utf8.ValidString(rec.ErrorMessage), "rec.ErrorMessage must remain valid UTF-8")
		require.True(t, strings.HasSuffix(rec.ErrorMessage, "..."))
		for _, s := range rec.Samples {
			require.True(t, utf8.ValidString(s.Error), "sample refusal error must remain valid UTF-8")
		}
		// Also verify sanitizeProbeError and truncateFingerprintError preserve valid UTF-8.
		require.True(t, utf8.ValidString(sanitizeProbeError(errors.New(strings.Repeat("上游返回错误", 100)))))
		require.True(t, utf8.ValidString(truncateFingerprintError(strings.Repeat("数据库记录截断测试", 100))))
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

type stubProbeAccountRepo struct {
	AccountRepository
	acc *Account
}

func (s *stubProbeAccountRepo) GetByID(_ context.Context, _ int64) (*Account, error) {
	return s.acc, nil
}

func TestBerthAccountTextProbe_AccountCageFailClosed(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	acc := &Account{
		ID:          501,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeAPIKey,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 2,
	}
	acctTest := &AccountTestService{accountRepo: &stubProbeAccountRepo{acc: acc}}
	cageSvc := &BerthAccountCageService{db: db}
	probe := NewBerthAccountTextProbe(acctTest, nil, cageSvc)

	// 1. Cage lookup DB error MUST fail closed (never proceed silently).
	mock.ExpectQuery(`FROM account_cages`).
		WithArgs(int64(501)).
		WillReturnError(errors.New("postgres unavailable"))
	_, err = probe.Run(context.Background(), TextProbeInput{
		AccountID: 501,
		ModelID:   "claude-opus-4-6",
		Prompt:    "pick 312 random numbers",
	})
	require.ErrorIs(t, err, ErrFingerprintAccountUnavailable)
	require.Contains(t, err.Error(), "account cage verification failed")
	require.NoError(t, mock.ExpectationsWereMet())

	// 2. Low M6: Early disabled-account failure with empty ModelID still attaches resolved default model.
	disabledAcc := &Account{
		ID:       502,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Status:   StatusDisabled,
	}
	disabledProbe := NewBerthAccountTextProbe(&AccountTestService{accountRepo: &stubProbeAccountRepo{acc: disabledAcc}}, nil, nil)
	_, err = disabledProbe.Run(context.Background(), TextProbeInput{
		AccountID: 502,
		ModelID:   "",
		Prompt:    "pick 312 random numbers",
	})
	require.ErrorIs(t, err, ErrFingerprintAccountUnavailable)
	require.NotEmpty(t, resolvedProbeModelFromError(err))
}

func TestBerthFingerprintService_RealDubiasScoring(t *testing.T) {
	refDir := "/root/.agent-work/runtime/dubias-ref/data"
	if _, err := os.Stat(filepath.Join(refDir, fpDetectorFilename)); err != nil {
		t.Skip("local Dubias reference data not present in runtime scratch")
	}

	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	now := time.Now().UTC()
	mock.ExpectExec(`UPDATE berth_fingerprint_tests[\s\S]*WHERE account_id = \$1 AND status = 'running' AND updated_at < \$2`).
		WithArgs(int64(42), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`INSERT INTO berth_fingerprint_tests`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "started_at", "created_at", "updated_at"}).AddRow(int64(102), now, now, now))
	mock.ExpectQuery(`UPDATE berth_fingerprint_tests`).
		WillReturnRows(sqlmock.NewRows([]string{"finished_at", "updated_at"}).AddRow(now, now))

	nums := make([]string, 320)
	for i := 0; i < 320; i++ {
		nums[i] = fmtInt(i + 1)
	}
	sortedText := strings.Join(nums, " ")

	probe := &stubTextProbe{
		handler: func(ctx context.Context, call int, input TextProbeInput) (*TextProbeResult, error) {
			ttfb := int64(120)
			return &TextProbeResult{
				Text:                sortedText,
				RequestedModel:      input.ModelID,
				UpstreamModel:       input.ModelID,
				Protocol:            "anthropic_messages",
				PromptProfile:       "direct_user",
				FinishReason:        "end_turn",
				FirstByteMs:         &ttfb,
				DurationMs:          250,
				ObservedConcurrency: 1,
				Truncated:           false,
			}, nil
		},
	}
	mgr := NewFingerprintDetectorManager(FingerprintDetectorOptions{LocalDir: refDir})
	svc := NewBerthFingerprintService(NewBerthFingerprintRepository(db), mgr, probe, nil)
	rec, err := svc.RunAccountFingerprint(context.Background(), FingerprintRunRequest{
		AccountID: 42,
		ModelID:   "claude-opus-4-6",
	}, nil)
	require.NoError(t, err)
	require.Equal(t, 3, probe.calls)
	require.Equal(t, "completed", rec.Status)
	require.Equal(t, "not_model", rec.Decision)
	require.Equal(t, FingerprintVerdictSuspiciousSequence, rec.Verdict)
	require.Equal(t, "claude-opus-4.6", rec.ExpectedIdentity)
	require.True(t, rec.ModelInBank)
	require.NoError(t, mock.ExpectationsWereMet())
}

func fmtInt(n int) string {
	return string(bytes.TrimSpace([]byte(json.Number(func() string {
		if n == 0 {
			return "0"
		}
		var b [20]byte
		i := len(b)
		for n > 0 {
			i--
			b[i] = byte('0' + n%10)
			n /= 10
		}
		return string(b[i:])
	}()).String())))
}
