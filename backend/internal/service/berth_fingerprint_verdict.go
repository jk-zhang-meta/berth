package service

import (
	"regexp"
	"strings"

	lmfpd "github.com/Ikaleio/dubias/sdk/go"
)

const (
	FingerprintVerdictPolicyVersion = "v1"
	FingerprintSDKVersion           = "v0.3.0"

	// Provisional closed-set classification thresholds aligned with Dubias UI's 0.75 normal confidence threshold.
	FingerprintMatchMinConfidence        = 0.50
	FingerprintNormalConfidenceThreshold = 0.75
	FingerprintExpectedMaxProbMismatch   = 0.15

	FingerprintVerdictMatched               = "matched"
	FingerprintVerdictSuspectedSubstitution = "suspected_substitution"
	FingerprintVerdictSuspiciousSequence    = "suspicious_sequence"
	FingerprintVerdictInconclusive          = "inconclusive"
	FingerprintVerdictUnlistedReference     = "unlisted_reference"
	FingerprintVerdictUnscorable            = "unscorable"
	FingerprintVerdictFailed                = "failed"
	FingerprintVerdictCancelled             = "cancelled"
)

var (
	// Claude models commonly use dash-separated major-minor versions upstream
	// (claude-opus-4-6, claude-3-5-sonnet, claude-3-7-sonnet) while Dubias
	// reference bank uses dotted minor versions (claude-opus-4.6, claude-3.5-sonnet).
	fpClaudeDashVersionRe = regexp.MustCompile(`^(claude-(?:[a-z]+-)?\d+)-(\d{1,2})((?:[-:].*)?)$`)
	// Trailing 8-digit release date (e.g. -20260205, @20260205) or hyphenated ISO date (-2025-08-07).
	fpTrailingDate8Re = regexp.MustCompile(`[-@](?:20\d{6}|20\d{2}-\d{2}-\d{2})$`)
	// Trailing 4-digit MMDD tag (e.g. -0813, -0902) stripped only when unambiguous.
	fpTrailingDate4Re = regexp.MustCompile(`-(\d{4})$`)
	fpDateSuffixRe    = regexp.MustCompile(`^(?:\d{4}|20\d{6}|20\d{2}-\d{2}-\d{2})$`)
	// Bedrock / Vertex vendor prefixes.
	fpBedrockRegionPrefixRe = regexp.MustCompile(`^(?:us|eu|ap|global|au|ca|jp)\.(?:anthropic|amazon|meta|deepseek)\.`)
	fpBedrockSuffixRe       = regexp.MustCompile(`-v\d+(?::\d+)?$`)
)

// FingerprintReferenceModel mirrors one identity in the loaded Dubias reference bank.
type FingerprintReferenceModel struct {
	ID            string  `json:"id"`
	DisplayName   string  `json:"display_name"`
	Family        string  `json:"family"`
	FamilyName    string  `json:"family_name"`
	ResponseCount float64 `json:"response_count,omitempty"`
}

// FingerprintVerdictConfig allows configuring provisional decision boundaries in tests or policy updates.
type FingerprintVerdictConfig struct {
	MatchMinConfidence        float64
	SubstitutionMinConfidence float64
	ExpectedMaxProbMismatch   float64
}

func DefaultFingerprintVerdictConfig() FingerprintVerdictConfig {
	return FingerprintVerdictConfig{
		MatchMinConfidence:        FingerprintMatchMinConfidence,
		SubstitutionMinConfidence: FingerprintNormalConfidenceThreshold,
		ExpectedMaxProbMismatch:   FingerprintExpectedMaxProbMismatch,
	}
}

// FingerprintIdentityResolution preserves the 3 distinct model identities:
// requested_model -> upstream_model -> expected_identity in the loaded Dubias reference bank.
type FingerprintIdentityResolution struct {
	RequestedModel   string
	UpstreamModel    string
	ExpectedIdentity string
	ModelInBank      bool
	Ambiguous        bool
}

// FingerprintVerdictResult captures the normalized verdict and closed-set evidence extracted from lmfpd.Analysis.
type FingerprintVerdictResult struct {
	ExpectedIdentity          string
	ModelInBank               bool
	Verdict                   string
	VerdictReason             string
	PredictedModel            string
	PredictedDisplayName      string
	PredictedFamily           string
	PredictedFamilyName       string
	Decision                  string
	Confidence                *float64
	RequestedModelProbability *float64
	RequestedModelRank        *int
	RankingScore              *float64
	ProbabilityStatus         string
	ProbabilityScope          string
	UsedOutputs               int
	ModelLike                 *bool
}

// Dubias documents that gpt-6-astra and gpt-6.1-sol share one fingerprint identity in the reference bank
// (display_name: "gpt-6-astra/6.1-sol"). Kept explicitly versioned so future bank updates can adjust it.
func sharedIdentityEquivalents(bankModels map[string]FingerprintReferenceModel) map[string]string {
	eq := make(map[string]string)
	if m, ok := bankModels["gpt-6-astra"]; ok {
		lower := strings.ToLower(m.DisplayName)
		if strings.Contains(lower, "6.1-sol") || m.ID == "gpt-6-astra" {
			eq["gpt-6.1-sol"] = "gpt-6-astra"
		}
	}
	return eq
}

// ResolveExpectedIdentity maps a requested/upstream model ID to its canonical Dubias reference bank ID.
// Evaluates upstream_model first (honoring intentional account model mappings), then requested_model.
// Exact bank matches always take priority so date-tagged bank IDs (e.g. qwen3.8-max-0902, deepseek-v4-pro-0813)
// are never accidentally stripped.
func ResolveExpectedIdentity(requestedModel, upstreamModel string, bankModels map[string]FingerprintReferenceModel) FingerprintIdentityResolution {
	res := FingerprintIdentityResolution{
		RequestedModel: strings.TrimSpace(requestedModel),
		UpstreamModel:  strings.TrimSpace(upstreamModel),
	}
	if len(bankModels) == 0 {
		return res
	}
	eq := sharedIdentityEquivalents(bankModels)

	tryResolve := func(raw string) (string, bool, bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", false, false
		}
		candidates := normalizeModelCandidates(raw)
		for _, cand := range candidates {
			if _, ok := bankModels[cand]; ok {
				return cand, true, false
			}
			if mapped, ok := eq[cand]; ok {
				if _, exists := bankModels[mapped]; exists {
					return mapped, true, false
				}
			}
		}

		// Conservative date-strip fallback ONLY if it yields a unique unambiguous bank entry.
		base := stripVendorPrefix(strings.ToLower(raw))
		base = fpBedrockSuffixRe.ReplaceAllString(base, "")
		if stripped := fpTrailingDate8Re.ReplaceAllString(base, ""); stripped != base {
			if match, ok := lookupUniqueNormalized(stripped, bankModels, eq); ok {
				return match, true, false
			}
		}
		if stripped := fpTrailingDate4Re.ReplaceAllString(base, ""); stripped != base {
			if match, ok := lookupUniqueNormalized(stripped, bankModels, eq); ok {
				return match, true, false
			}
			if datedSiblings := findDatedSiblingBankIDs(stripped, bankModels); len(datedSiblings) > 1 {
				return "", false, true
			}
		}
		return "", false, false
	}

	// Prefer upstream_model (what Berth actually requested after mapping) so an intentional
	// account-level model mapping is never falsely reported as an upstream substitution.
	// If upstream_model is explicitly distinct from requested_model and NOT in the bank,
	// keep it unlisted instead of falling back to requested_model's identity (prevents false substitution).
	if res.UpstreamModel != "" {
		if id, ok, ambiguous := tryResolve(res.UpstreamModel); ok {
			res.ExpectedIdentity = id
			res.ModelInBank = true
			return res
		} else if ambiguous {
			res.Ambiguous = true
			return res
		}
		if res.RequestedModel != "" && !strings.EqualFold(res.RequestedModel, res.UpstreamModel) {
			return res
		}
	}
	if res.RequestedModel != "" && !strings.EqualFold(res.RequestedModel, res.UpstreamModel) {
		if id, ok, ambiguous := tryResolve(res.RequestedModel); ok {
			res.ExpectedIdentity = id
			res.ModelInBank = true
			return res
		} else if ambiguous {
			res.Ambiguous = true
			return res
		}
	}
	return res
}

func stripVendorPrefix(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = fpBedrockRegionPrefixRe.ReplaceAllString(s, "")
	for _, prefix := range []string{
		"models/",
		"anthropic/",
		"openai/",
		"google/",
		"x-ai/",
		"xai/",
		"deepseek/",
		"z-ai/",
		"zhipu/",
		"qwen/",
		"alibaba/",
		"moonshotai/",
		"kimi/",
		"minimax/",
		"xiaomi/",
		"stepfun/",
		"tencent/",
		"bytedance/",
		"meta/",
	} {
		s = strings.TrimPrefix(s, prefix)
	}
	return strings.TrimSpace(s)
}

func normalizeModelCandidates(raw string) []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	add := func(v string) {
		v = strings.TrimSpace(strings.ToLower(v))
		if v == "" {
			return
		}
		if _, exists := seen[v]; exists {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}

	lower := strings.ToLower(strings.TrimSpace(raw))
	add(lower)

	stripped := stripVendorPrefix(lower)
	add(stripped)

	// Bedrock suffix cleanup (e.g. anthropic.claude-opus-4-6-20260205-v1:0)
	noBedrock := fpBedrockSuffixRe.ReplaceAllString(stripped, "")
	add(noBedrock)

	// Exact Claude dash -> dot conversion (e.g. claude-opus-4-6 -> claude-opus-4.6, claude-3-5-sonnet -> claude-3.5-sonnet)
	addClaudeDotted := func(v string) {
		if m := fpClaudeDashVersionRe.FindStringSubmatch(v); len(m) == 4 {
			dotted := m[1] + "." + m[2] + m[3]
			add(dotted)
			add(fpTrailingDate8Re.ReplaceAllString(dotted, ""))
		}
	}
	for _, base := range []string{stripped, noBedrock} {
		addClaudeDotted(base)
		noDate8 := fpTrailingDate8Re.ReplaceAllString(base, "")
		add(noDate8)
		addClaudeDotted(noDate8)
		// Handle :thinking / -thinking / :high / :medium / :low suffixes (both before and after date tags).
		for _, candidate := range []string{base, noDate8} {
			for _, suffix := range []string{":thinking", "-thinking", ":high", ":medium", ":low"} {
				if strings.HasSuffix(candidate, suffix) {
					trimmed := strings.TrimSuffix(candidate, suffix)
					add(trimmed)
					addClaudeDotted(trimmed)
					trimmedNoDate8 := fpTrailingDate8Re.ReplaceAllString(trimmed, "")
					add(trimmedNoDate8)
					addClaudeDotted(trimmedNoDate8)
				}
			}
		}
	}

	return out
}

func lookupUniqueNormalized(base string, bankModels map[string]FingerprintReferenceModel, eq map[string]string) (string, bool) {
	if _, ok := bankModels[base]; ok {
		return base, true
	}
	if mapped, ok := eq[base]; ok {
		if _, exists := bankModels[mapped]; exists {
			return mapped, true
		}
	}
	if m := fpClaudeDashVersionRe.FindStringSubmatch(base); len(m) == 4 {
		dotted := m[1] + "." + m[2] + m[3]
		if _, ok := bankModels[dotted]; ok {
			return dotted, true
		}
	}
	return "", false
}

func findDatedSiblingBankIDs(base string, bankModels map[string]FingerprintReferenceModel) []string {
	var matches []string
	prefix := base + "-"
	for id := range bankModels {
		if strings.HasPrefix(id, prefix) {
			suffix := strings.TrimPrefix(id, prefix)
			if fpDateSuffixRe.MatchString(suffix) {
				matches = append(matches, id)
			}
		}
	}
	return matches
}

// EvaluateFingerprintVerdict converts a Dubias *lmfpd.Analysis plus resolved expected identity into
// Berth's statistically disciplined verdict. Missing probabilities remain nil and never coerce to 0.
func EvaluateFingerprintVerdict(
	analysis *lmfpd.Analysis,
	identity FingerprintIdentityResolution,
	cfg FingerprintVerdictConfig,
) FingerprintVerdictResult {
	if cfg.MatchMinConfidence <= 0 {
		cfg.MatchMinConfidence = FingerprintMatchMinConfidence
	}
	if cfg.SubstitutionMinConfidence <= 0 {
		cfg.SubstitutionMinConfidence = FingerprintNormalConfidenceThreshold
	}
	if cfg.ExpectedMaxProbMismatch <= 0 {
		cfg.ExpectedMaxProbMismatch = FingerprintExpectedMaxProbMismatch
	}

	res := FingerprintVerdictResult{
		ExpectedIdentity: identity.ExpectedIdentity,
		ModelInBank:      identity.ModelInBank,
	}

	if analysis == nil {
		res.Decision = "error"
		res.Verdict = FingerprintVerdictFailed
		res.VerdictReason = "missing_analysis"
		return res
	}

	res.Decision = analysis.Decision
	res.PredictedModel = analysis.Prediction
	res.PredictedDisplayName = analysis.PredictionName
	res.PredictedFamily = analysis.FamilyPrediction
	res.PredictedFamilyName = analysis.FamilyPredictionName
	res.UsedOutputs = analysis.UsedOutputs
	res.ProbabilityStatus = analysis.ProbabilityStatus
	if analysis.ProbabilityScope != nil {
		res.ProbabilityScope = *analysis.ProbabilityScope
	}
	if analysis.RankingScore != nil {
		v := *analysis.RankingScore
		res.RankingScore = &v
	}
	if analysis.Probability != nil {
		v := *analysis.Probability
		res.Confidence = &v
	}
	if analysis.Sequence != nil {
		v := analysis.Sequence.ModelLike
		res.ModelLike = &v
	}

	// Locate the expected identity inside analysis.Results if present in bank.
	if identity.ModelInBank && identity.ExpectedIdentity != "" {
		for i, cand := range analysis.Results {
			if cand.Model == identity.ExpectedIdentity {
				rank := i + 1
				res.RequestedModelRank = &rank
				if cand.Probability != nil {
					p := *cand.Probability
					res.RequestedModelProbability = &p
				}
				break
			}
		}
	}

	switch analysis.Decision {
	case "unscorable":
		res.Verdict = FingerprintVerdictUnscorable
		res.VerdictReason = "insufficient_valid_samples"
		return res
	case "not_model":
		res.Verdict = FingerprintVerdictSuspiciousSequence
		res.VerdictReason = "sequence_not_model_like"
		return res
	}

	if identity.Ambiguous {
		res.Verdict = FingerprintVerdictUnlistedReference
		res.VerdictReason = "ambiguous_reference_alias"
		return res
	}
	if !identity.ModelInBank {
		res.Verdict = FingerprintVerdictUnlistedReference
		res.VerdictReason = "expected_model_not_in_bank"
		return res
	}

	if analysis.Decision == "partial" {
		res.Verdict = FingerprintVerdictInconclusive
		res.VerdictReason = "partial_samples"
		return res
	}

	// Full closed-set verdict requires calibrated probabilities bound to this detector.
	if analysis.Decision != "scored" ||
		analysis.ProbabilityStatus != "reference_calibrated" ||
		res.Confidence == nil {
		res.Verdict = FingerprintVerdictInconclusive
		res.VerdictReason = "calibration_unavailable"
		return res
	}

	topConf := *res.Confidence
	if res.PredictedModel == identity.ExpectedIdentity {
		if topConf >= cfg.SubstitutionMinConfidence {
			res.Verdict = FingerprintVerdictMatched
			res.VerdictReason = "calibrated_top1_match"
			return res
		}
		if topConf >= cfg.MatchMinConfidence {
			res.Verdict = FingerprintVerdictMatched
			res.VerdictReason = "matched_low_confidence"
			return res
		}
		res.Verdict = FingerprintVerdictInconclusive
		res.VerdictReason = "top1_match_below_threshold"
		return res
	}

	// Predicted identity differs from expected identity.
	// Require BOTH high top-1 confidence AND low expected-model probability (never treating nil as 0).
	if topConf >= cfg.SubstitutionMinConfidence &&
		res.RequestedModelProbability != nil &&
		*res.RequestedModelProbability < cfg.ExpectedMaxProbMismatch {
		res.Verdict = FingerprintVerdictSuspectedSubstitution
		res.VerdictReason = "calibrated_identity_mismatch"
		return res
	}

	res.Verdict = FingerprintVerdictInconclusive
	res.VerdictReason = "ambiguous_mismatch"
	return res
}
