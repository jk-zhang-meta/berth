package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
)

var (
	ErrFingerprintDeleteRunning = errors.New("cannot delete a fingerprint test that is currently running")
	ErrFingerprintOwnershipLost = errors.New("fingerprint test run is no longer active (ownership lost or already finalized)")
)

// FingerprintCandidateDTO is one ranked candidate persisted in top_candidates_json.
type FingerprintCandidateDTO struct {
	Model       string   `json:"model"`
	DisplayName string   `json:"display_name"`
	Family      string   `json:"family"`
	FamilyName  string   `json:"family_name"`
	Score       float64  `json:"score"`
	Probability *float64 `json:"probability"`
}

// FingerprintSampleRecord is bounded per-challenge telemetry persisted in samples_json (never raw text).
type FingerprintSampleRecord struct {
	Index              int    `json:"index"`
	ChallengeID        string `json:"challenge_id,omitempty"`
	State              string `json:"state"` // queued|running|complete|truncated|failed|cancelled
	ParsedNumbers      int    `json:"parsed_numbers"`
	ExpectedCount      int    `json:"expected_count"`
	MinimumNumbers     int    `json:"minimum_numbers"`
	Accepted           bool   `json:"accepted"`
	RawOutOfRangeCount int    `json:"raw_out_of_range_count"`
	FirstByteMs        *int64 `json:"first_byte_ms,omitempty"`
	DurationMs         int64  `json:"duration_ms"`
	FinishReason       string `json:"finish_reason,omitempty"`
	Truncated          bool   `json:"truncated,omitempty"`
	Error              string `json:"error,omitempty"`
}

// FingerprintSequenceDTO summarizes sequence-shape diagnostics from Dubias.
type FingerprintSequenceDTO struct {
	Autocorrelation float64 `json:"autocorrelation"`
	SmallStepShare  float64 `json:"small_step_share"`
	ModelLike       bool    `json:"model_like"`
}

// AccountFingerprintSummary is the compact per-account latest state attached to account list items.
type AccountFingerprintSummary struct {
	ID                   int64      `json:"id"`
	Status               string     `json:"status"`
	RequestedModel       string     `json:"requested_model"`
	UpstreamModel        string     `json:"upstream_model,omitempty"`
	ExpectedIdentity     string     `json:"expected_identity,omitempty"`
	PredictedModel       string     `json:"predicted_model,omitempty"`
	PredictedDisplayName string     `json:"predicted_display_name,omitempty"`
	PredictedFamily      string     `json:"predicted_family,omitempty"`
	Verdict              string     `json:"verdict"`
	VerdictReason        string     `json:"verdict_reason,omitempty"`
	Confidence           *float64   `json:"confidence,omitempty"`
	ModelInBank          bool       `json:"model_in_bank"`
	UsedOutputs          int        `json:"used_outputs"`
	TotalOutputs         int        `json:"total_outputs"`
	DurationMs           int64      `json:"duration_ms"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	FinishedAt           *time.Time `json:"finished_at,omitempty"`
}

// BerthFingerprintTestRecord is the full persisted record for one per-account fingerprint run.
type BerthFingerprintTestRecord struct {
	ID                        int64                     `json:"id"`
	AccountID                 int64                     `json:"account_id"`
	TriggeredByUserID         *int64                    `json:"triggered_by_user_id,omitempty"`
	IdempotencyKey            string                    `json:"idempotency_key,omitempty"`
	Status                    string                    `json:"status"`
	TriggerSource             string                    `json:"trigger_source"`
	RequestedModel            string                    `json:"requested_model"`
	UpstreamModel             string                    `json:"upstream_model"`
	ExpectedIdentity          string                    `json:"expected_identity"`
	PredictedModel            string                    `json:"predicted_model"`
	PredictedDisplayName      string                    `json:"predicted_display_name"`
	PredictedFamily           string                    `json:"predicted_family"`
	PredictedFamilyName       string                    `json:"predicted_family_name"`
	Decision                  string                    `json:"decision"`
	Verdict                   string                    `json:"verdict"`
	VerdictReason             string                    `json:"verdict_reason"`
	Confidence                *float64                  `json:"confidence"`
	RequestedModelProbability *float64                  `json:"requested_model_probability"`
	RequestedModelRank        *int                      `json:"requested_model_rank"`
	RankingScore              *float64                  `json:"ranking_score"`
	ProbabilityStatus         string                    `json:"probability_status"`
	ProbabilityScope          string                    `json:"probability_scope"`
	UsedOutputs               int                       `json:"used_outputs"`
	TotalOutputs              int                       `json:"total_outputs"`
	ModelInBank               bool                      `json:"model_in_bank"`
	ModelLike                 *bool                     `json:"model_like"`
	SDKVersion                string                    `json:"sdk_version"`
	BankBuiltAt               string                    `json:"bank_built_at"`
	DetectorSHA256            string                    `json:"detector_sha256"`
	BankSHA256                string                    `json:"bank_sha256"`
	VerdictPolicyVersion      string                    `json:"verdict_policy_version"`
	Protocol                  string                    `json:"protocol"`
	PromptProfile             string                    `json:"prompt_profile"`
	ObservedConcurrency       int                       `json:"observed_concurrency"`
	AdvisorEligible           bool                      `json:"advisor_eligible"`
	AdvisorExclusionReason    string                    `json:"advisor_exclusion_reason"`
	TopCandidates             []FingerprintCandidateDTO `json:"top_candidates"`
	Samples                   []FingerprintSampleRecord `json:"samples"`
	Sequence                  *FingerprintSequenceDTO   `json:"sequence"`
	ErrorMessage              string                    `json:"error_message,omitempty"`
	DurationMs                int64                     `json:"duration_ms"`
	StartedAt                 time.Time                 `json:"started_at"`
	FinishedAt                *time.Time                `json:"finished_at,omitempty"`
	CreatedAt                 time.Time                 `json:"created_at"`
	UpdatedAt                 time.Time                 `json:"updated_at"`
}

func (r *BerthFingerprintTestRecord) Summary() *AccountFingerprintSummary {
	if r == nil {
		return nil
	}
	return &AccountFingerprintSummary{
		ID:                   r.ID,
		Status:               r.Status,
		RequestedModel:       r.RequestedModel,
		UpstreamModel:        r.UpstreamModel,
		ExpectedIdentity:     r.ExpectedIdentity,
		PredictedModel:       r.PredictedModel,
		PredictedDisplayName: r.PredictedDisplayName,
		PredictedFamily:      r.PredictedFamily,
		Verdict:              r.Verdict,
		VerdictReason:        r.VerdictReason,
		Confidence:           r.Confidence,
		ModelInBank:          r.ModelInBank,
		UsedOutputs:          r.UsedOutputs,
		TotalOutputs:         r.TotalOutputs,
		DurationMs:           r.DurationMs,
		CreatedAt:            r.CreatedAt,
		UpdatedAt:            r.UpdatedAt,
		FinishedAt:           r.FinishedAt,
	}
}

// BerthFingerprintRepository encapsulates PostgreSQL persistence for berth_fingerprint_tests.
type BerthFingerprintRepository struct {
	db *sql.DB
}

func NewBerthFingerprintRepository(db *sql.DB) *BerthFingerprintRepository {
	return &BerthFingerprintRepository{db: db}
}

func (r *BerthFingerprintRepository) CreateRunning(ctx context.Context, rec *BerthFingerprintTestRecord) (int64, error) {
	if r == nil || r.db == nil {
		return 0, errors.New("fingerprint repository database is unavailable")
	}
	var idem any
	if strings.TrimSpace(rec.IdempotencyKey) != "" {
		idem = strings.TrimSpace(rec.IdempotencyKey)
	}
	var actor any
	if rec.TriggeredByUserID != nil && *rec.TriggeredByUserID > 0 {
		actor = *rec.TriggeredByUserID
	}
	triggerSource := strings.TrimSpace(rec.TriggerSource)
	if triggerSource == "" {
		triggerSource = "manual"
	}
	policyVersion := strings.TrimSpace(rec.VerdictPolicyVersion)
	if policyVersion == "" {
		policyVersion = FingerprintVerdictPolicyVersion
	}
	exclusionReason := strings.TrimSpace(rec.AdvisorExclusionReason)
	if exclusionReason == "" && !rec.AdvisorEligible {
		exclusionReason = "manual_trigger"
	}
	var id int64
	var startedAt, createdAt, updatedAt time.Time
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO berth_fingerprint_tests (
			account_id, triggered_by_user_id, idempotency_key, status, trigger_source,
			requested_model, upstream_model, expected_identity,
			total_outputs, model_in_bank,
			sdk_version, bank_built_at, detector_sha256, bank_sha256, verdict_policy_version,
			advisor_eligible, advisor_exclusion_reason
		) VALUES (
			$1, $2, $3, 'running', $4,
			$5, $6, $7,
			$8, $9,
			$10, $11, $12, $13, $14,
			$15, $16
		)
		RETURNING id, started_at, created_at, updated_at
	`,
		rec.AccountID, actor, idem, triggerSource,
		rec.RequestedModel, rec.UpstreamModel, rec.ExpectedIdentity,
		rec.TotalOutputs, rec.ModelInBank,
		rec.SDKVersion, rec.BankBuiltAt, rec.DetectorSHA256, rec.BankSHA256, policyVersion,
		rec.AdvisorEligible, exclusionReason,
	).Scan(&id, &startedAt, &createdAt, &updatedAt)
	if err != nil {
		if isRunningAccountUniqueViolation(err) {
			return 0, ErrFingerprintRunInProgress
		}
		return 0, err
	}
	rec.ID = id
	rec.Status = "running"
	rec.StartedAt = startedAt
	rec.CreatedAt = createdAt
	rec.UpdatedAt = updatedAt
	return id, nil
}

func (r *BerthFingerprintRepository) FindByIdempotencyKey(ctx context.Context, accountID int64, key string) (*BerthFingerprintTestRecord, error) {
	if r == nil || r.db == nil || strings.TrimSpace(key) == "" {
		return nil, nil
	}
	row := r.db.QueryRowContext(ctx, fingerprintSelectCols+`
		FROM berth_fingerprint_tests
		WHERE account_id = $1 AND idempotency_key = $2
		LIMIT 1
	`, accountID, strings.TrimSpace(key))
	rec, err := scanFingerprintRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return rec, err
}

func (r *BerthFingerprintRepository) Finalize(ctx context.Context, rec *BerthFingerprintTestRecord) error {
	if r == nil || r.db == nil {
		return errors.New("fingerprint repository database is unavailable")
	}
	candidatesJSON, err := json.Marshal(nonNilCandidates(rec.TopCandidates))
	if err != nil {
		return err
	}
	samplesJSON, err := json.Marshal(nonNilSamples(rec.Samples))
	if err != nil {
		return err
	}
	var seqJSON any
	if rec.Sequence != nil {
		b, err := json.Marshal(rec.Sequence)
		if err != nil {
			return err
		}
		seqJSON = string(b)
	}
	var updatedAt, finishedAt time.Time
	err = r.db.QueryRowContext(ctx, `
		UPDATE berth_fingerprint_tests
		SET status = $1,
		    requested_model = $2,
		    upstream_model = $3,
		    expected_identity = $4,
		    predicted_model = $5,
		    predicted_display_name = $6,
		    predicted_family = $7,
		    predicted_family_name = $8,
		    decision = $9,
		    verdict = $10,
		    verdict_reason = $11,
		    confidence = $12,
		    requested_model_probability = $13,
		    requested_model_rank = $14,
		    ranking_score = $15,
		    probability_status = $16,
		    probability_scope = $17,
		    used_outputs = $18,
		    total_outputs = $19,
		    model_in_bank = $20,
		    model_like = $21,
		    sdk_version = $22,
		    bank_built_at = $23,
		    detector_sha256 = $24,
		    bank_sha256 = $25,
		    protocol = $26,
		    prompt_profile = $27,
		    observed_concurrency = $28,
		    top_candidates_json = $29::jsonb,
		    samples_json = $30::jsonb,
		    sequence_json = $31::jsonb,
		    error_message = $32,
		    duration_ms = $33,
		    finished_at = NOW(),
		    updated_at = NOW()
		WHERE id = $34 AND account_id = $35 AND status = 'running'
		RETURNING finished_at, updated_at
	`,
		rec.Status,
		rec.RequestedModel,
		rec.UpstreamModel,
		rec.ExpectedIdentity,
		rec.PredictedModel,
		rec.PredictedDisplayName,
		rec.PredictedFamily,
		rec.PredictedFamilyName,
		rec.Decision,
		rec.Verdict,
		rec.VerdictReason,
		rec.Confidence,
		rec.RequestedModelProbability,
		rec.RequestedModelRank,
		rec.RankingScore,
		rec.ProbabilityStatus,
		rec.ProbabilityScope,
		rec.UsedOutputs,
		rec.TotalOutputs,
		rec.ModelInBank,
		rec.ModelLike,
		rec.SDKVersion,
		rec.BankBuiltAt,
		rec.DetectorSHA256,
		rec.BankSHA256,
		rec.Protocol,
		rec.PromptProfile,
		rec.ObservedConcurrency,
		string(candidatesJSON),
		string(samplesJSON),
		seqJSON,
		truncateFingerprintError(rec.ErrorMessage),
		maxInt64(0, rec.DurationMs),
		rec.ID,
		rec.AccountID,
	).Scan(&finishedAt, &updatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFingerprintOwnershipLost
		}
		return err
	}
	rec.FinishedAt = &finishedAt
	rec.UpdatedAt = updatedAt
	return nil
}

// TouchRunning updates updated_at on an active running record as a liveness heartbeat so
// periodic stale recovery only reclaims genuinely abandoned runs, never slow live runs.
func (r *BerthFingerprintRepository) TouchRunning(ctx context.Context, accountID, testID int64) (bool, error) {
	if r == nil || r.db == nil || testID <= 0 {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE berth_fingerprint_tests
		SET updated_at = NOW()
		WHERE id = $1 AND account_id = $2 AND status = 'running'
	`, testID, accountID)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	return affected > 0, nil
}

// RecoverStaleRunning marks orphaned 'running' records whose liveness heartbeat (updated_at)
// has expired (e.g. after an unclean server restart).
func (r *BerthFingerprintRepository) RecoverStaleRunning(ctx context.Context, olderThan time.Duration) (int64, error) {
	if r == nil || r.db == nil {
		return 0, nil
	}
	cutoff := time.Now().UTC().Add(-olderThan)
	res, err := r.db.ExecContext(ctx, `
		UPDATE berth_fingerprint_tests
		SET status = 'failed',
		    verdict = 'failed',
		    verdict_reason = 'interrupted_restart',
		    error_message = 'interrupted by server restart',
		    finished_at = NOW(),
		    updated_at = NOW()
		WHERE status = 'running' AND updated_at < $1
	`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RecoverOrphanedForAccount marks expired 'running' rows for an account whose liveness heartbeat
// (updated_at) is older than olderThan, ensuring crashed runs self-heal without ever reclaiming
// an active live run on another replica.
func (r *BerthFingerprintRepository) RecoverOrphanedForAccount(ctx context.Context, accountID int64, olderThan time.Duration) (int64, error) {
	if r == nil || r.db == nil {
		return 0, nil
	}
	cutoff := time.Now().UTC().Add(-olderThan)
	res, err := r.db.ExecContext(ctx, `
		UPDATE berth_fingerprint_tests
		SET status = 'failed',
		    verdict = 'failed',
		    verdict_reason = 'interrupted_restart',
		    error_message = 'interrupted before completion',
		    finished_at = NOW(),
		    updated_at = NOW()
		WHERE account_id = $1 AND status = 'running' AND updated_at < $2
	`, accountID, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (r *BerthFingerprintRepository) ListByAccount(ctx context.Context, accountID int64, requestedModel string, excludeCancelled bool, limit, offset int) ([]BerthFingerprintTestRecord, int64, error) {
	if r == nil || r.db == nil {
		return nil, 0, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	requestedModel = strings.TrimSpace(requestedModel)

	where := "WHERE account_id = $1"
	args := []any{accountID}
	if requestedModel != "" {
		args = append(args, requestedModel)
		where += fmt.Sprintf(" AND requested_model = $%d", len(args))
	}
	if excludeCancelled {
		where += " AND status <> 'cancelled'"
	}

	var total int64
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM berth_fingerprint_tests "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	listArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(`%s FROM berth_fingerprint_tests %s ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d`,
		fingerprintSelectCols, where, len(args)+1, len(args)+2,
	), listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]BerthFingerprintTestRecord, 0, limit)
	for rows.Next() {
		rec, scanErr := scanFingerprintRecord(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, *rec)
	}
	return items, total, rows.Err()
}

// DeleteByAccountAndID deletes one finalized record using a composite predicate so IDOR across
// accounts is impossible and active 'running' records cannot be deleted mid-flight.
func (r *BerthFingerprintRepository) DeleteByAccountAndID(ctx context.Context, accountID, testID int64) (bool, error) {
	if r == nil || r.db == nil {
		return false, errors.New("fingerprint repository database is unavailable")
	}
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM berth_fingerprint_tests WHERE id = $1 AND account_id = $2 AND status <> 'running'`,
		testID, accountID,
	)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	if affected > 0 {
		return true, nil
	}
	var existingStatus string
	err = r.db.QueryRowContext(ctx,
		`SELECT status FROM berth_fingerprint_tests WHERE id = $1 AND account_id = $2`,
		testID, accountID,
	).Scan(&existingStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if existingStatus == "running" {
		return false, ErrFingerprintDeleteRunning
	}
	// The record transitioned out of 'running' between the DELETE and SELECT; retry the atomic delete once.
	retryRes, retryErr := r.db.ExecContext(ctx,
		`DELETE FROM berth_fingerprint_tests WHERE id = $1 AND account_id = $2 AND status <> 'running'`,
		testID, accountID,
	)
	if retryErr != nil {
		return false, retryErr
	}
	retryAffected, _ := retryRes.RowsAffected()
	return retryAffected > 0, nil
}

// LatestSummariesForAccounts batch-fetches the latest fingerprint test per account using deterministic
// ordering (account_id, created_at DESC, id DESC). Prefers the latest non-cancelled record if one exists.
func (r *BerthFingerprintRepository) LatestSummariesForAccounts(ctx context.Context, accountIDs []int64) map[int64]*AccountFingerprintSummary {
	out := make(map[int64]*AccountFingerprintSummary)
	if r == nil || r.db == nil || len(accountIDs) == 0 {
		return out
	}
	placeholders, args := idPlaceholdersOffset(accountIDs, 1)
	if len(args) == 0 {
		return out
	}
	query := fmt.Sprintf(`
		SELECT DISTINCT ON (account_id)
			id, account_id, status, requested_model, upstream_model, expected_identity,
			predicted_model, predicted_display_name, predicted_family,
			verdict, verdict_reason, confidence, model_in_bank,
			used_outputs, total_outputs, duration_ms,
			created_at, updated_at, finished_at
		FROM berth_fingerprint_tests
		WHERE account_id IN (%s)
		  AND status <> 'cancelled'
		ORDER BY account_id, created_at DESC, id DESC
	`, placeholders)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var accountID int64
		var s AccountFingerprintSummary
		var conf sql.NullFloat64
		var finished sql.NullTime
		if err := rows.Scan(
			&s.ID, &accountID, &s.Status, &s.RequestedModel, &s.UpstreamModel, &s.ExpectedIdentity,
			&s.PredictedModel, &s.PredictedDisplayName, &s.PredictedFamily,
			&s.Verdict, &s.VerdictReason, &conf, &s.ModelInBank,
			&s.UsedOutputs, &s.TotalOutputs, &s.DurationMs,
			&s.CreatedAt, &s.UpdatedAt, &finished,
		); err != nil {
			continue
		}
		if conf.Valid {
			v := conf.Float64
			s.Confidence = &v
		}
		if finished.Valid {
			t := finished.Time
			s.FinishedAt = &t
		}
		copySummary := s
		out[accountID] = &copySummary
	}
	return out
}

const fingerprintSelectCols = `
	SELECT
		id, account_id, triggered_by_user_id, COALESCE(idempotency_key, ''),
		status, trigger_source,
		requested_model, upstream_model, expected_identity,
		predicted_model, predicted_display_name, predicted_family, predicted_family_name,
		decision, verdict, verdict_reason,
		confidence, requested_model_probability, requested_model_rank, ranking_score,
		probability_status, probability_scope,
		used_outputs, total_outputs, model_in_bank, model_like,
		sdk_version, bank_built_at, detector_sha256, bank_sha256, verdict_policy_version,
		protocol, prompt_profile, observed_concurrency,
		advisor_eligible, advisor_exclusion_reason,
		top_candidates_json, samples_json, sequence_json,
		error_message, duration_ms, started_at, finished_at, created_at, updated_at
`

type fingerprintRowScanner interface {
	Scan(dest ...any) error
}

func scanFingerprintRecord(row fingerprintRowScanner) (*BerthFingerprintTestRecord, error) {
	var rec BerthFingerprintTestRecord
	var actor sql.NullInt64
	var conf, reqProb, rankScore sql.NullFloat64
	var reqRank sql.NullInt32
	var modelLike sql.NullBool
	var candRaw, sampRaw []byte
	var seqRaw sql.NullString
	var finished sql.NullTime

	err := row.Scan(
		&rec.ID, &rec.AccountID, &actor, &rec.IdempotencyKey,
		&rec.Status, &rec.TriggerSource,
		&rec.RequestedModel, &rec.UpstreamModel, &rec.ExpectedIdentity,
		&rec.PredictedModel, &rec.PredictedDisplayName, &rec.PredictedFamily, &rec.PredictedFamilyName,
		&rec.Decision, &rec.Verdict, &rec.VerdictReason,
		&conf, &reqProb, &reqRank, &rankScore,
		&rec.ProbabilityStatus, &rec.ProbabilityScope,
		&rec.UsedOutputs, &rec.TotalOutputs, &rec.ModelInBank, &modelLike,
		&rec.SDKVersion, &rec.BankBuiltAt, &rec.DetectorSHA256, &rec.BankSHA256, &rec.VerdictPolicyVersion,
		&rec.Protocol, &rec.PromptProfile, &rec.ObservedConcurrency,
		&rec.AdvisorEligible, &rec.AdvisorExclusionReason,
		&candRaw, &sampRaw, &seqRaw,
		&rec.ErrorMessage, &rec.DurationMs, &rec.StartedAt, &finished, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if actor.Valid {
		v := actor.Int64
		rec.TriggeredByUserID = &v
	}
	if conf.Valid {
		v := conf.Float64
		rec.Confidence = &v
	}
	if reqProb.Valid {
		v := reqProb.Float64
		rec.RequestedModelProbability = &v
	}
	if reqRank.Valid {
		v := int(reqRank.Int32)
		rec.RequestedModelRank = &v
	}
	if rankScore.Valid {
		v := rankScore.Float64
		rec.RankingScore = &v
	}
	if modelLike.Valid {
		v := modelLike.Bool
		rec.ModelLike = &v
	}
	if finished.Valid {
		t := finished.Time
		rec.FinishedAt = &t
	}
	if len(candRaw) > 0 {
		_ = json.Unmarshal(candRaw, &rec.TopCandidates)
	}
	if rec.TopCandidates == nil {
		rec.TopCandidates = []FingerprintCandidateDTO{}
	}
	if len(sampRaw) > 0 {
		_ = json.Unmarshal(sampRaw, &rec.Samples)
	}
	if rec.Samples == nil {
		rec.Samples = []FingerprintSampleRecord{}
	}
	if seqRaw.Valid && strings.TrimSpace(seqRaw.String) != "" && strings.TrimSpace(seqRaw.String) != "null" {
		var seq FingerprintSequenceDTO
		if json.Unmarshal([]byte(seqRaw.String), &seq) == nil {
			rec.Sequence = &seq
		}
	}
	return &rec, nil
}

func isRunningAccountUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == "berth_fp_account_running_uidx" {
		return true
	}
	return strings.Contains(err.Error(), "berth_fp_account_running_uidx")
}

func nonNilCandidates(v []FingerprintCandidateDTO) []FingerprintCandidateDTO {
	if v == nil {
		return []FingerprintCandidateDTO{}
	}
	return v
}

func nonNilSamples(v []FingerprintSampleRecord) []FingerprintSampleRecord {
	if v == nil {
		return []FingerprintSampleRecord{}
	}
	return v
}

func truncateFingerprintError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1024 {
		return TruncateUTF8Bytes(s, 1024) + "..."
	}
	return s
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
