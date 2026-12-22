package service

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lmfpd "github.com/Ikaleio/dubias/sdk/go"
	"github.com/redis/go-redis/v9"
)

const (
	fingerprintChallengeCount    = 3
	fingerprintPerSampleTimeout  = 90 * time.Second
	fingerprintRunLockTTL        = 6 * time.Minute
	fingerprintReconcileInterval = 2 * time.Minute
	fingerprintTopCandidatesCap  = 12
	fingerprintCleanupTimeout    = 5 * time.Second
)

var (
	ErrFingerprintRunInProgress = errors.New("a model fingerprint detection is already running for this account")
)

// FingerprintRunRequest configures a per-account Dubias fingerprint run.
type FingerprintRunRequest struct {
	AccountID         int64
	ModelID           string
	TriggeredByUserID *int64
	TriggerSource     string // manual|scheduled|system
	IdempotencyKey    string
}

// FingerprintProgressEvent is streamed over SSE to give live per-sample feedback.
type FingerprintProgressEvent struct {
	Type    string                      `json:"type"` // started|sample_started|sample_completed|analyzing|completed|failed|cancelled
	TestID  int64                       `json:"test_id,omitempty"`
	Model   string                      `json:"model,omitempty"`
	Sample  *FingerprintSampleRecord    `json:"sample,omitempty"`
	Record  *BerthFingerprintTestRecord `json:"record,omitempty"`
	Message string                      `json:"message,omitempty"`
}

// BerthFingerprintService orchestrates per-account Dubias model fingerprint detection,
// per-account single-flight locking, persistence, and history retrieval.
type BerthFingerprintService struct {
	repo        *BerthFingerprintRepository
	detectorMgr *FingerprintDetectorManager
	probe       AccountTextProbeExecutor
	redis       *redis.Client
	verdictCfg  FingerprintVerdictConfig

	localLocksMu sync.Mutex
	localLocks   map[int64]struct{}
}

func NewBerthFingerprintService(
	repo *BerthFingerprintRepository,
	detectorMgr *FingerprintDetectorManager,
	probe AccountTextProbeExecutor,
	redisClient *redis.Client,
) *BerthFingerprintService {
	return &BerthFingerprintService{
		repo:        repo,
		detectorMgr: detectorMgr,
		probe:       probe,
		redis:       redisClient,
		verdictCfg:  DefaultFingerprintVerdictConfig(),
		localLocks:  make(map[int64]struct{}),
	}
}

func (s *BerthFingerprintService) RecoverStaleRuns(ctx context.Context) (int64, error) {
	if s == nil || s.repo == nil {
		return 0, nil
	}
	return s.repo.RecoverStaleRunning(ctx, fingerprintRunLockTTL)
}

// StartStaleReconciler runs periodic stale-running reconciliation until ctx is cancelled.
func (s *BerthFingerprintService) StartStaleReconciler(ctx context.Context) {
	if s == nil || s.repo == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(fingerprintReconcileInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				recCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, _ = s.repo.RecoverStaleRunning(recCtx, fingerprintRunLockTTL)
				cancel()
			}
		}
	}()
}

func (s *BerthFingerprintService) BankStatus(ctx context.Context, ensureLoaded bool) FingerprintBankStatus {
	if s == nil || s.detectorMgr == nil {
		return FingerprintBankStatus{SDKVersion: FingerprintSDKVersion, LastError: "fingerprint detector manager unavailable"}
	}
	if ensureLoaded {
		_, _ = s.detectorMgr.GetSnapshot(ctx)
	}
	return s.detectorMgr.Status()
}

func (s *BerthFingerprintService) RefreshBank(ctx context.Context) (FingerprintBankStatus, error) {
	if s == nil || s.detectorMgr == nil {
		return FingerprintBankStatus{}, errors.New("fingerprint detector manager unavailable")
	}
	_, err := s.detectorMgr.Refresh(ctx)
	return s.detectorMgr.Status(), err
}

func (s *BerthFingerprintService) ListByAccount(ctx context.Context, accountID int64, requestedModel string, excludeCancelled bool, limit, offset int) ([]BerthFingerprintTestRecord, int64, error) {
	if s == nil || s.repo == nil {
		return []BerthFingerprintTestRecord{}, 0, nil
	}
	return s.repo.ListByAccount(ctx, accountID, requestedModel, excludeCancelled, limit, offset)
}

func (s *BerthFingerprintService) DeleteByAccountAndID(ctx context.Context, accountID, testID int64) (bool, error) {
	if s == nil || s.repo == nil {
		return false, errors.New("fingerprint repository unavailable")
	}
	return s.repo.DeleteByAccountAndID(ctx, accountID, testID)
}

func (s *BerthFingerprintService) LatestSummariesForAccounts(ctx context.Context, accountIDs []int64) map[int64]*AccountFingerprintSummary {
	if s == nil || s.repo == nil {
		return nil
	}
	return s.repo.LatestSummariesForAccounts(ctx, accountIDs)
}

func emitIdempotencyReplay(existing *BerthFingerprintTestRecord, notify func(FingerprintProgressEvent)) {
	evType := "completed"
	switch existing.Status {
	case "failed":
		evType = "failed"
	case "cancelled":
		evType = "cancelled"
	}
	notify(FingerprintProgressEvent{
		Type:    evType,
		TestID:  existing.ID,
		Model:   existing.RequestedModel,
		Record:  existing,
		Message: existing.ErrorMessage,
	})
}

// RunAccountFingerprint executes 3 sequential Dubias challenges on one account, emits live progress events,
// persists the bounded result, and returns the finalized record.
func (s *BerthFingerprintService) RunAccountFingerprint(
	ctx context.Context,
	req FingerprintRunRequest,
	emit func(FingerprintProgressEvent),
) (*BerthFingerprintTestRecord, error) {
	if s == nil || s.repo == nil || s.detectorMgr == nil || s.probe == nil {
		return nil, errors.New("fingerprint service is not fully initialized")
	}
	notify := func(ev FingerprintProgressEvent) {
		if emit != nil {
			emit(ev)
		}
	}

	idemKey := strings.TrimSpace(req.IdempotencyKey)
	// Fast-path replay for already-finalized idempotency records before acquiring the run lock.
	// If an existing record is still 'running', proceed through lock acquisition + orphan recovery
	// so crashed runs with the same idempotency key self-heal cleanly.
	if idemKey != "" {
		if existing, err := s.repo.FindByIdempotencyKey(ctx, req.AccountID, idemKey); err == nil && existing != nil && existing.Status != "running" {
			emitIdempotencyReplay(existing, notify)
			return existing, nil
		}
	}

	// Pre-SSE cooldown check: reject cooldown accounts before creating a DB run record
	// or committing an SSE 200 stream so handlers can return HTTP 429 cleanly.
	if checker, ok := s.probe.(AccountTextProbePreflightChecker); ok {
		if err := checker.PreflightCheck(ctx, req.AccountID); err != nil {
			return nil, err
		}
	}

	// Load one immutable validated detector snapshot BEFORE acquiring the per-account run lock
	// so cold reference-bank downloads do not consume lock TTL.
	snap, err := s.detectorMgr.GetSnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("load Dubias reference bank: %w", err)
	}

	challenges, err := lmfpd.GenerateChallenges(fingerprintChallengeCount)
	if err != nil {
		return nil, fmt.Errorf("generate Dubias challenges: %w", err)
	}

	// Child context allows the lease-renewal watchdog to abort the run immediately if distributed lock
	// ownership is lost while keeping parent client cancellation distinct from lease loss.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	var leaseLost atomic.Bool
	var activeTestID atomic.Int64

	// Acquire authoritative per-account diagnostic lock (fail-closed when Redis is configured).
	releaseLock, err := s.acquireAccountRunLock(runCtx, req.AccountID, &activeTestID, func() {
		leaseLost.Store(true)
		cancelRun()
	})
	if err != nil {
		return nil, err
	}
	defer releaseLock()

	// Reconcile only expired 'running' rows (heartbeat older than fingerprintRunLockTTL) so a crashed
	// run self-heals while a live run on another replica is never reclaimed and stays protected by the
	// DB partial unique index berth_fp_account_running_uidx.
	if _, err := s.repo.RecoverOrphanedForAccount(runCtx, req.AccountID, fingerprintRunLockTTL); err != nil {
		return nil, fmt.Errorf("reconcile orphaned fingerprint runs: %w", err)
	}

	// Re-check idempotency key under the exclusive lock after orphan recovery to eliminate duplicate-key
	// races and cleanly replay newly reconciled crashed runs.
	if idemKey != "" {
		existing, err := s.repo.FindByIdempotencyKey(runCtx, req.AccountID, idemKey)
		if err != nil {
			return nil, fmt.Errorf("lookup idempotency record: %w", err)
		}
		if existing != nil {
			if existing.Status == "running" {
				return nil, ErrFingerprintRunInProgress
			}
			emitIdempotencyReplay(existing, notify)
			return existing, nil
		}
	}

	requestedModel := strings.TrimSpace(req.ModelID)
	initialIdentity := ResolveExpectedIdentity(requestedModel, requestedModel, snap.ModelMap)
	triggerSource := strings.TrimSpace(req.TriggerSource)
	if triggerSource == "" {
		triggerSource = "manual"
	}
	advisorEligible := triggerSource != "manual"
	exclusionReason := ""
	if !advisorEligible {
		exclusionReason = "manual_trigger"
	}

	record := &BerthFingerprintTestRecord{
		AccountID:              req.AccountID,
		TriggeredByUserID:      req.TriggeredByUserID,
		IdempotencyKey:         idemKey,
		Status:                 "running",
		TriggerSource:          triggerSource,
		RequestedModel:         requestedModel,
		UpstreamModel:          requestedModel,
		ExpectedIdentity:       initialIdentity.ExpectedIdentity,
		TotalOutputs:           len(challenges),
		ModelInBank:            initialIdentity.ModelInBank,
		SDKVersion:             snap.SDKVersion,
		BankBuiltAt:            snap.BankBuiltAt,
		DetectorSHA256:         snap.DetectorSHA256,
		BankSHA256:             snap.BankSHA256,
		VerdictPolicyVersion:   FingerprintVerdictPolicyVersion,
		AdvisorEligible:        advisorEligible,
		AdvisorExclusionReason: exclusionReason,
		TopCandidates:          []FingerprintCandidateDTO{},
		Samples:                make([]FingerprintSampleRecord, len(challenges)),
	}
	for i, ch := range challenges {
		record.Samples[i] = FingerprintSampleRecord{
			Index:          i,
			ChallengeID:    ch.ID,
			State:          "queued",
			ExpectedCount:  ch.ExpectedCount,
			MinimumNumbers: dubiasMinimumNumbers(ch.ExpectedCount),
		}
	}

	if _, err := s.repo.CreateRunning(runCtx, record); err != nil {
		return nil, fmt.Errorf("create fingerprint run record: %w", err)
	}
	activeTestID.Store(record.ID)

	startedAt := time.Now()
	notify(FingerprintProgressEvent{
		Type:   "started",
		TestID: record.ID,
		Model:  record.RequestedModel,
	})

	outputs := make([]lmfpd.Output, 0, len(challenges))
	var firstProbeErr error
	var fatalStopErr error
	var firstRefusalMsg string
	var maxObservedConc int
	cancelled := false
	lockedUpstreamModel := ""
	lockedProtocol := ""
	lockedPromptProfile := ""
	driftReason := ""

	for i, ch := range challenges {
		if leaseLost.Load() {
			break
		}
		if ctx.Err() != nil {
			cancelled = true
			for j := i; j < len(record.Samples); j++ {
				record.Samples[j].State = "cancelled"
			}
			break
		}

		sample := &record.Samples[i]
		sample.State = "running"
		sampleCopy := *sample
		notify(FingerprintProgressEvent{
			Type:   "sample_started",
			TestID: record.ID,
			Model:  record.RequestedModel,
			Sample: &sampleCopy,
		})

		sampleCtx, sampleCancel := context.WithTimeout(runCtx, fingerprintPerSampleTimeout)
		probeStart := time.Now()
		probeRes, probeErr := s.probe.Run(sampleCtx, TextProbeInput{
			AccountID: req.AccountID,
			ModelID:   requestedModel,
			Prompt:    ch.Prompt,
			MaxTokens: fingerprintDefaultMaxTokens,
		})
		sampleCancel()
		sample.DurationMs = time.Since(probeStart).Milliseconds()

		if leaseLost.Load() {
			sample.State = "failed"
			sample.Error = "diagnostic lock ownership lost"
			break
		}
		if ctx.Err() != nil {
			cancelled = true
			sample.State = "cancelled"
			for j := i + 1; j < len(record.Samples); j++ {
				record.Samples[j].State = "cancelled"
			}
			break
		}

		if probeErr != nil {
			if resolved := resolvedProbeModelFromError(probeErr); resolved != "" && record.RequestedModel == "" {
				record.RequestedModel = resolved
				requestedModel = resolved
				if record.UpstreamModel == "" {
					record.UpstreamModel = resolved
				}
			}
			sample.State = "failed"
			sample.Error = sanitizeProbeError(probeErr)
			doneCopy := *sample
			notify(FingerprintProgressEvent{
				Type:   "sample_completed",
				TestID: record.ID,
				Model:  record.RequestedModel,
				Sample: &doneCopy,
			})
			if firstProbeErr == nil {
				firstProbeErr = probeErr
			}
			// Stop subsequent challenges immediately on auth, rate limit, cooldown, quarantine, busy, or unsupported target.
			// Record the terminating fatal error with strict precedence over earlier transient sample errors.
			if isFatalFingerprintStopError(probeErr) {
				fatalStopErr = probeErr
				for j := i + 1; j < len(record.Samples); j++ {
					record.Samples[j].State = "cancelled"
					record.Samples[j].Error = "skipped after fatal upstream error"
				}
				break
			}
			continue
		}

		if probeRes.RequestedModel != "" && record.RequestedModel == "" {
			record.RequestedModel = probeRes.RequestedModel
			requestedModel = probeRes.RequestedModel
		}
		if probeRes.ObservedConcurrency > maxObservedConc {
			maxObservedConc = probeRes.ObservedConcurrency
		}
		sample.FirstByteMs = probeRes.FirstByteMs
		sample.FinishReason = probeRes.FinishReason
		sample.Truncated = probeRes.Truncated

		parsedNums := lmfpd.ParseNumbers(probeRes.Text)
		sample.ParsedNumbers = len(parsedNums)
		if strings.EqualFold(probeRes.FinishReason, "refusal") || (strings.TrimSpace(probeRes.Refusal) != "" && len(parsedNums) < sample.MinimumNumbers) {
			sample.State = "failed"
			sample.Accepted = false
			refusalSnippet := strings.TrimSpace(probeRes.Refusal)
			if len(refusalSnippet) > 200 {
				refusalSnippet = TruncateUTF8Bytes(refusalSnippet, 200) + "..."
			}
			if refusalSnippet != "" {
				sample.Error = fmt.Sprintf("model refused challenge: %s", refusalSnippet)
			} else {
				sample.Error = "model refused challenge (finish_reason=refusal)"
			}
			if firstRefusalMsg == "" {
				firstRefusalMsg = sample.Error
			}
		} else if probeRes.Truncated {
			// Truncated provider responses are excluded from scoring AND never overwrite locked routing metadata.
			sample.State = "truncated"
			sample.Accepted = false
			sample.Error = fmt.Sprintf("response truncated (finish_reason=%s)", probeRes.FinishReason)
		} else if len(parsedNums) < sample.MinimumNumbers {
			sample.State = "truncated"
			sample.Accepted = false
			sample.Error = fmt.Sprintf("parsed %d numbers, below minimum %d", len(parsedNums), sample.MinimumNumbers)
		} else if reason, driftErr := checkAcceptedSampleDrift(lockedUpstreamModel, lockedProtocol, lockedPromptProfile, probeRes); driftErr != nil {
			// Account model mapping, protocol, or prompt profile changed mid-run; refuse mixing samples.
			sample.State = "failed"
			sample.Accepted = false
			sample.Error = driftErr.Error()
			driftReason = reason
			fatalStopErr = driftErr
			doneCopy := *sample
			notify(FingerprintProgressEvent{
				Type:   "sample_completed",
				TestID: record.ID,
				Model:  record.RequestedModel,
				Sample: &doneCopy,
			})
			for j := i + 1; j < len(record.Samples); j++ {
				record.Samples[j].State = "cancelled"
				record.Samples[j].Error = "skipped after mid-run upstream routing change"
			}
			break
		} else {
			if lockedUpstreamModel == "" && probeRes.UpstreamModel != "" {
				lockedUpstreamModel = probeRes.UpstreamModel
			}
			if lockedProtocol == "" && probeRes.Protocol != "" {
				lockedProtocol = probeRes.Protocol
			}
			if lockedPromptProfile == "" && probeRes.PromptProfile != "" {
				lockedPromptProfile = probeRes.PromptProfile
			}
			sample.State = "complete"
			sample.Accepted = true
			outputs = append(outputs, lmfpd.Output{
				Text:          probeRes.Text,
				ExpectedCount: ch.ExpectedCount,
			})
		}

		doneCopy := *sample
		notify(FingerprintProgressEvent{
			Type:   "sample_completed",
			TestID: record.ID,
			Model:  record.RequestedModel,
			Sample: &doneCopy,
		})
	}

	if lockedUpstreamModel != "" {
		record.UpstreamModel = lockedUpstreamModel
	}
	if lockedProtocol != "" {
		record.Protocol = lockedProtocol
	}
	if lockedPromptProfile != "" {
		record.PromptProfile = lockedPromptProfile
	}
	record.ObservedConcurrency = maxObservedConc
	record.DurationMs = time.Since(startedAt).Milliseconds()

	if leaseLost.Load() {
		errMsg := "diagnostic run aborted: distributed lock ownership lost"
		notify(FingerprintProgressEvent{
			Type:    "failed",
			TestID:  record.ID,
			Model:   record.RequestedModel,
			Message: errMsg,
		})
		return nil, ErrFingerprintOwnershipLost
	}

	if cancelled {
		record.Status = "cancelled"
		record.Verdict = FingerprintVerdictCancelled
		record.VerdictReason = "client_cancelled"
		record.ErrorMessage = "cancelled by client"
		if finErr := s.finalizeWithCleanupContext(record); finErr != nil {
			errMsg := sanitizeProbeError(fmt.Errorf("failed to persist fingerprint cancellation: %w", finErr))
			notify(FingerprintProgressEvent{
				Type:    "failed",
				TestID:  record.ID,
				Model:   record.RequestedModel,
				Message: errMsg,
			})
			return nil, errors.Join(ctx.Err(), finErr)
		}
		notify(FingerprintProgressEvent{
			Type:    "cancelled",
			TestID:  record.ID,
			Model:   record.RequestedModel,
			Record:  record,
			Message: "Detection cancelled",
		})
		return record, ctx.Err()
	}

	// Re-resolve expected identity now that we know the exact locked upstream mapped model.
	resolvedIdentity := ResolveExpectedIdentity(record.RequestedModel, record.UpstreamModel, snap.ModelMap)
	record.ExpectedIdentity = resolvedIdentity.ExpectedIdentity
	record.ModelInBank = resolvedIdentity.ModelInBank

	finalizeOrFail := func(evType string) (*BerthFingerprintTestRecord, error) {
		if leaseLost.Load() {
			errMsg := "diagnostic run aborted before persistence: distributed lock ownership lost"
			notify(FingerprintProgressEvent{
				Type:    "failed",
				TestID:  record.ID,
				Model:   record.RequestedModel,
				Message: errMsg,
			})
			return nil, ErrFingerprintOwnershipLost
		}
		if finErr := s.finalizeWithCleanupContext(record); finErr != nil {
			errMsg := sanitizeProbeError(fmt.Errorf("failed to persist fingerprint result: %w", finErr))
			notify(FingerprintProgressEvent{
				Type:    "failed",
				TestID:  record.ID,
				Model:   record.RequestedModel,
				Message: errMsg,
			})
			return nil, finErr
		}
		notify(FingerprintProgressEvent{
			Type:    evType,
			TestID:  record.ID,
			Model:   record.RequestedModel,
			Record:  record,
			Message: record.ErrorMessage,
		})
		return record, nil
	}

	if driftReason != "" {
		record.Status = "failed"
		record.Decision = "error"
		record.Verdict = FingerprintVerdictFailed
		record.VerdictReason = driftReason
		record.ErrorMessage = sanitizeProbeError(fatalStopErr)
		return finalizeOrFail("failed")
	}

	if len(outputs) == 0 {
		effectiveErr := fatalStopErr
		if effectiveErr == nil {
			effectiveErr = firstProbeErr
		}
		if effectiveErr != nil {
			record.Status = "failed"
			record.Decision = "error"
			record.Verdict = FingerprintVerdictFailed
			record.VerdictReason = classifyFailureReason(effectiveErr)
			record.ErrorMessage = sanitizeProbeError(effectiveErr)
			return finalizeOrFail("failed")
		}
		if firstRefusalMsg != "" {
			record.Status = "completed"
			record.Decision = "unscorable"
			record.Verdict = FingerprintVerdictUnscorable
			record.VerdictReason = "model_refused"
			record.ErrorMessage = firstRefusalMsg
			return finalizeOrFail("completed")
		}
		record.Status = "completed"
		record.Decision = "unscorable"
		record.Verdict = FingerprintVerdictUnscorable
		record.VerdictReason = "insufficient_valid_samples"
		record.ErrorMessage = "no complete samples met the minimum number requirement"
		return finalizeOrFail("completed")
	}

	notify(FingerprintProgressEvent{
		Type:   "analyzing",
		TestID: record.ID,
		Model:  record.RequestedModel,
	})

	analysis, scoreErr := snap.Detector.Analyze(outputs, false)
	if scoreErr != nil {
		record.Status = "failed"
		record.Decision = "error"
		record.Verdict = FingerprintVerdictFailed
		record.VerdictReason = "scoring_failed"
		record.ErrorMessage = sanitizeProbeError(scoreErr)
		return finalizeOrFail("failed")
	}

	// Merge out-of-range diagnostic counts back onto accepted sample records.
	diagIdx := 0
	for i := range record.Samples {
		if record.Samples[i].Accepted && diagIdx < len(analysis.Diagnostics) {
			record.Samples[i].RawOutOfRangeCount = analysis.Diagnostics[diagIdx].RawOutOfRangeCount
			diagIdx++
		}
	}

	verdict := EvaluateFingerprintVerdict(analysis, resolvedIdentity, s.verdictCfg)
	record.Status = "completed"
	record.Decision = verdict.Decision
	record.Verdict = verdict.Verdict
	record.VerdictReason = verdict.VerdictReason
	record.PredictedModel = verdict.PredictedModel
	record.PredictedDisplayName = verdict.PredictedDisplayName
	record.PredictedFamily = verdict.PredictedFamily
	record.PredictedFamilyName = verdict.PredictedFamilyName
	record.Confidence = verdict.Confidence
	record.RequestedModelProbability = verdict.RequestedModelProbability
	record.RequestedModelRank = verdict.RequestedModelRank
	record.RankingScore = verdict.RankingScore
	record.ProbabilityStatus = verdict.ProbabilityStatus
	record.ProbabilityScope = verdict.ProbabilityScope
	record.UsedOutputs = verdict.UsedOutputs
	record.ModelLike = verdict.ModelLike
	if analysis.Sequence != nil {
		record.Sequence = &FingerprintSequenceDTO{
			Autocorrelation: analysis.Sequence.Autocorrelation,
			SmallStepShare:  analysis.Sequence.SmallStepShare,
			ModelLike:       analysis.Sequence.ModelLike,
		}
	}

	topN := min(fingerprintTopCandidatesCap, len(analysis.Results))
	record.TopCandidates = make([]FingerprintCandidateDTO, topN)
	for i := 0; i < topN; i++ {
		r := analysis.Results[i]
		record.TopCandidates[i] = FingerprintCandidateDTO{
			Model:       r.Model,
			DisplayName: r.DisplayName,
			Family:      r.Family,
			FamilyName:  r.FamilyName,
			Score:       r.Score,
			Probability: r.Probability,
		}
	}

	record.DurationMs = time.Since(startedAt).Milliseconds()
	return finalizeOrFail("completed")
}

func checkAcceptedSampleDrift(lockedModel, lockedProtocol, lockedProfile string, res *TextProbeResult) (string, error) {
	if res == nil {
		return "", nil
	}
	if lockedModel != "" && res.UpstreamModel != "" && !strings.EqualFold(lockedModel, res.UpstreamModel) {
		return "upstream_model_changed", fmt.Errorf("upstream model changed mid-run (%s -> %s)", lockedModel, res.UpstreamModel)
	}
	if lockedProtocol != "" && res.Protocol != "" && !strings.EqualFold(lockedProtocol, res.Protocol) {
		return "upstream_routing_changed", fmt.Errorf("upstream protocol changed mid-run (%s -> %s)", lockedProtocol, res.Protocol)
	}
	if lockedProfile != "" && res.PromptProfile != "" && !strings.EqualFold(lockedProfile, res.PromptProfile) {
		return "upstream_routing_changed", fmt.Errorf("upstream prompt profile changed mid-run (%s -> %s)", lockedProfile, res.PromptProfile)
	}
	return "", nil
}

func (s *BerthFingerprintService) finalizeWithCleanupContext(record *BerthFingerprintTestRecord) error {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), fingerprintCleanupTimeout)
	defer cancel()
	return s.repo.Finalize(cleanupCtx, record)
}

func (s *BerthFingerprintService) acquireAccountRunLock(
	ctx context.Context,
	accountID int64,
	activeTestID *atomic.Int64,
	onLeaseLost func(),
) (func(), error) {
	s.localLocksMu.Lock()
	if _, busy := s.localLocks[accountID]; busy {
		s.localLocksMu.Unlock()
		return nil, ErrFingerprintRunInProgress
	}
	s.localLocks[accountID] = struct{}{}
	s.localLocksMu.Unlock()

	releaseLocal := func() {
		s.localLocksMu.Lock()
		delete(s.localLocks, accountID)
		s.localLocksMu.Unlock()
	}

	stopHeartbeat := make(chan struct{})
	startDBHeartbeat := func() {
		go func() {
			ticker := time.NewTicker(fingerprintRunLockTTL / 3)
			defer ticker.Stop()
			for {
				select {
				case <-stopHeartbeat:
					return
				case <-ticker.C:
					if tid := activeTestID.Load(); tid > 0 {
						hbCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						alive, err := s.repo.TouchRunning(hbCtx, accountID, tid)
						cancel()
						if err == nil && !alive && onLeaseLost != nil {
							onLeaseLost()
							return
						}
					}
				}
			}
		}()
	}

	if s.redis == nil {
		startDBHeartbeat()
		var releaseOnce sync.Once
		return func() {
			releaseOnce.Do(func() {
				close(stopHeartbeat)
				releaseLocal()
			})
		}, nil
	}

	lockKey := fmt.Sprintf("berth:fingerprint:lock:%d", accountID)
	lockVal := fmt.Sprintf("%d", time.Now().UnixNano())
	ok, err := s.redis.SetNX(ctx, lockKey, lockVal, fingerprintRunLockTTL).Result()
	if err != nil {
		// Fail-closed when distributed Redis lock is configured: never silently run under a local-only lock
		// while another replica may own the account or reclaim our record.
		releaseLocal()
		return nil, fmt.Errorf("acquire distributed fingerprint lock: %w", err)
	}
	if !ok {
		releaseLocal()
		return nil, ErrFingerprintRunInProgress
	}

	// Periodically renew the Redis lease AND refresh the DB liveness heartbeat.
	// If lease ownership is lost (Eval returns 0) or renewal fails consecutively, abort the run.
	go func() {
		ticker := time.NewTicker(fingerprintRunLockTTL / 3)
		defer ticker.Stop()
		const renewLua = `if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("PEXPIRE", KEYS[1], ARGV[2]) else return 0 end`
		ttlMs := fingerprintRunLockTTL.Milliseconds()
		consecutiveErrors := 0
		for {
			select {
			case <-stopHeartbeat:
				return
			case <-ticker.C:
				renewCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				res, renewErr := s.redis.Eval(renewCtx, renewLua, []string{lockKey}, lockVal, ttlMs).Int64()
				cancel()
				if renewErr != nil {
					consecutiveErrors++
					if consecutiveErrors >= 2 && onLeaseLost != nil {
						onLeaseLost()
						return
					}
					continue
				}
				if res == 0 {
					if onLeaseLost != nil {
						onLeaseLost()
					}
					return
				}
				consecutiveErrors = 0
				if tid := activeTestID.Load(); tid > 0 {
					hbCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					alive, hbErr := s.repo.TouchRunning(hbCtx, accountID, tid)
					cancel()
					if hbErr == nil && !alive && onLeaseLost != nil {
						onLeaseLost()
						return
					}
				}
			}
		}
	}()

	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() {
			close(stopHeartbeat)
			releaseLocal()
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			const unlockLua = `if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end`
			_ = s.redis.Eval(cleanupCtx, unlockLua, []string{lockKey}, lockVal).Err()
		})
	}, nil
}

func dubiasMinimumNumbers(expectedCount int) int {
	m := int(math.Ceil(float64(expectedCount) * 0.55))
	if m < 80 {
		return 80
	}
	return m
}

func isFatalFingerprintStopError(err error) bool {
	return errors.Is(err, ErrFingerprintAccountBusy) ||
		errors.Is(err, ErrFingerprintAccountCooldown) ||
		errors.Is(err, ErrFingerprintAccountUnavailable) ||
		errors.Is(err, ErrFingerprintCageQuarantined) ||
		errors.Is(err, ErrFingerprintUnsupportedTarget) ||
		errors.Is(err, ErrFingerprintUpstreamAuth) ||
		errors.Is(err, ErrFingerprintUpstreamRateLimit)
}

func classifyFailureReason(err error) string {
	switch {
	case errors.Is(err, ErrFingerprintAccountBusy):
		return "account_busy"
	case errors.Is(err, ErrFingerprintAccountCooldown):
		return "account_cooldown"
	case errors.Is(err, ErrFingerprintCageQuarantined):
		return "cage_quarantined"
	case errors.Is(err, ErrFingerprintAccountUnavailable):
		return "account_unavailable"
	case errors.Is(err, ErrFingerprintUnsupportedTarget):
		return "unsupported_target"
	case errors.Is(err, ErrFingerprintUpstreamAuth):
		return "upstream_auth_error"
	case errors.Is(err, ErrFingerprintUpstreamRateLimit):
		return "upstream_rate_limited"
	default:
		return "upstream_error"
	}
}

func sanitizeProbeError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 512 {
		return TruncateUTF8Bytes(msg, 512) + "..."
	}
	return msg
}
