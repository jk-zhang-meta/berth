package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"
)

const (
	RefreshJournalStagePending            = "pending"
	RefreshJournalStageCommitted          = "committed"
	RefreshJournalStagePreSendAborted     = "pre_send_aborted"
	RefreshJournalStageUnknownQuarantined = "unknown_quarantined"

	refreshWALPersistTimeout      = 10 * time.Second
	refreshWALMinCooldown         = 5 * time.Second
	refreshWALDefaultCooldown     = 60 * time.Second
	refreshWALMaxCooldown         = 5 * time.Minute
	refreshWALStalePendingTimeout = 90 * time.Second
)

var (
	// ErrRefreshPreSend marks an error proven to have occurred BEFORE any TCP connect succeeded.
	ErrRefreshPreSend = errors.New("oauth refresh aborted before TCP connect")
	// ErrRefreshOutcomeUnknownQuarantined indicates an ambiguous post-connect failure
	// where upstream may already have rotated the single-use refresh token.
	// Callers MUST NOT retry with the old refresh_token.
	ErrRefreshOutcomeUnknownQuarantined = errors.New("oauth refresh outcome unknown; quarantined to prevent token reuse ban")
	// ErrRefreshInFlight indicates another worker owns a pending WAL entry for this token.
	ErrRefreshInFlight = errors.New("oauth refresh already pending in WAL journal")
	// ErrRefreshRateLimitedCooldown indicates a per-token Retry-After cooldown is active.
	ErrRefreshRateLimitedCooldown = errors.New("oauth refresh in per-token retry-after cooldown")
	// ErrRefreshCredentialVersionConflict indicates optimistic CAS conflict on account_cages.credential_version.
	ErrRefreshCredentialVersionConflict = errors.New("oauth refresh credential_version CAS conflict")
)

// RefreshCooldownError wraps a clean upstream non-rotating HTTP 429 rate-limit response
// carrying an optional Retry-After duration (clamped to [5s, 5m]).
type RefreshCooldownError struct {
	RetryAfter time.Duration
	Err        error
}

// ParseRetryAfterCooldown parses an RFC 9110 Retry-After / Retry-After-Ms cooldown strictly
// for HTTP 429 (Too Many Requests) responses. Non-429 statuses (including HTTP 503) ALWAYS
// return nil because their upstream token rotation state cannot be assumed non-rotating.
func ParseRetryAfterCooldown(statusCode int, headers http.Header, cause error) *RefreshCooldownError {
	if statusCode != http.StatusTooManyRequests {
		return nil
	}
	delay := refreshWALDefaultCooldown
	parsed := false
	if headers != nil {
		if rawMs := strings.TrimSpace(headers.Get("Retry-After-Ms")); rawMs != "" {
			if ms, err := strconv.ParseInt(rawMs, 10, 64); err == nil && ms >= 0 {
				maxMs := int64(refreshWALMaxCooldown / time.Millisecond)
				if ms > maxMs {
					delay = refreshWALMaxCooldown
				} else {
					delay = time.Duration(ms) * time.Millisecond
				}
				parsed = true
			}
		}
		if !parsed {
			if raw := strings.TrimSpace(headers.Get("Retry-After")); raw != "" {
				if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs >= 0 {
					maxSecs := int64(refreshWALMaxCooldown / time.Second)
					if secs > maxSecs {
						delay = refreshWALMaxCooldown
					} else {
						delay = time.Duration(secs) * time.Second
					}
					parsed = true
				} else if ts, err := http.ParseTime(raw); err == nil {
					delay = time.Until(ts)
					parsed = true
				}
			}
		}
	}
	return &RefreshCooldownError{
		RetryAfter: clampRefreshCooldown(delay),
		Err:        cause,
	}
}

func (e *RefreshCooldownError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("oauth refresh rate-limited (retry after %s): %v", e.RetryAfter, e.Err)
	}
	return fmt.Sprintf("oauth refresh rate-limited (retry after %s)", e.RetryAfter)
}

func (e *RefreshCooldownError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ComputeRefreshTokenFingerprint computes SHA256(clientID + "\x00" + refreshToken) as 64 lowercase hex.
func ComputeRefreshTokenFingerprint(clientID, refreshToken string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(strings.TrimSpace(clientID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(refreshToken)))
	return hex.EncodeToString(h.Sum(nil))
}

// RefreshTraceTracker records low-level httptrace events during a single upstream
// OAuth refresh call so the WAL engine can prove whether TCP connect succeeded.
//
// Codex Review Blocker Gate: ONLY transport-proven pre-connect dial failures
// (!Connected()) may transition a pending WAL entry to `pre_send_aborted`.
// Any failure once TCP connect succeeds (EOF, timeout, reset, TLS/write/decode error)
// MUST transition to `unknown_quarantined`.
type RefreshTraceTracker struct {
	connectAttempted atomic.Bool
	connected        atomic.Bool
	wroteHeaders     atomic.Bool
	wroteRequest     atomic.Bool
	gotFirstByte     atomic.Bool
}

// NewRefreshTraceTracker creates a tracker and attaches an httptrace.ClientTrace to ctx.
func NewRefreshTraceTracker(ctx context.Context) (context.Context, *RefreshTraceTracker) {
	tracker := &RefreshTraceTracker{}
	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) {
			tracker.connectAttempted.Store(true)
		},
		ConnectDone: func(_, _ string, err error) {
			tracker.connectAttempted.Store(true)
			if err == nil {
				tracker.connected.Store(true)
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			// A reused pooled connection means TCP is already connected!
			if info.Conn != nil {
				tracker.connected.Store(true)
			}
		},
		WroteHeaders: func() {
			tracker.connected.Store(true)
			tracker.wroteHeaders.Store(true)
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			tracker.connected.Store(true)
			tracker.wroteHeaders.Store(true)
			tracker.wroteRequest.Store(true)
		},
		GotFirstResponseByte: func() {
			tracker.connected.Store(true)
			tracker.wroteHeaders.Store(true)
			tracker.gotFirstByte.Store(true)
		},
	}
	return httptrace.WithClientTrace(ctx, trace), tracker
}

// Connected reports whether any TCP connection succeeded (or a pooled socket was acquired).
func (t *RefreshTraceTracker) Connected() bool {
	return t != nil && t.connected.Load()
}

// WroteHeaders reports whether httptrace observed WroteHeaders (or a later request/response phase).
func (t *RefreshTraceTracker) WroteHeaders() bool {
	return t != nil && t.wroteHeaders.Load()
}

// WroteRequest reports whether httptrace observed WroteRequest.
func (t *RefreshTraceTracker) WroteRequest() bool {
	return t != nil && t.wroteRequest.Load()
}

// MarkConnected manually marks the attempt as post-connect (used by custom transports/tests).
func (t *RefreshTraceTracker) MarkConnected() {
	if t != nil {
		t.connected.Store(true)
	}
}

// IsProvenPreConnectError returns true ONLY when no HTTP request headers/body were written AND
// either the error is explicitly marked ErrRefreshPreSend (covering pre-HTTP TLS handshake errors,
// Edge error_phase=="pre_send", and unclaimed Edge task cancellation) OR the tracker confirms
// no TCP connect succeeded on a dial/DNS error.
func IsProvenPreConnectError(tracker *RefreshTraceTracker, err error) bool {
	if err == nil {
		return false
	}
	// Once HTTP headers or request body have been written, the error is NEVER pre-send.
	if tracker != nil && (tracker.WroteHeaders() || tracker.WroteRequest()) {
		return false
	}
	if errors.Is(err, ErrRefreshPreSend) {
		return true
	}
	// For untagged transport errors, if TCP connect succeeded (or a pooled conn was acquired), it is NEVER pre-connect.
	if tracker != nil && tracker.Connected() {
		return false
	}
	// If httptrace observed ConnectStart without ConnectDone(nil), verify the error is a net dial/DNS error.
	if tracker != nil && tracker.connectAttempted.Load() && !tracker.Connected() {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return true
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return true
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if errors.As(urlErr.Err, &opErr) && opErr.Op == "dial" {
				return true
			}
			if errors.As(urlErr.Err, &dnsErr) {
				return true
			}
		}
	}
	return false
}

// OAuthRefreshJournalEntry mirrors a row in `oauth_refresh_journal`.
type OAuthRefreshJournalEntry struct {
	ID                    int64
	AccountID             int64
	CageID                int64
	Platform              string
	TokenFingerprint      string
	AttemptID             string
	Stage                 string
	BaseCredentialVersion int64
	NewCredentialVersion  *int64
	NewTokenFingerprint   string
	ErrorClass            string
	ErrorDetail           string
	RetryAfterUntil       *time.Time
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// CommitRefreshTxInput contains all data persisted atomically in a single transaction
// under context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second).
type CommitRefreshTxInput struct {
	JournalID                int64
	AccountID                int64
	CageID                   int64
	BaseCredentialVersion    int64
	ExpectedClientID         string
	ExpectedTokenFingerprint string
	NewCredentials           map[string]any
	NewTokenFingerprint      string
}

type oauthRefreshWALPreDialTokenVerifier interface {
	LoadActiveCageAndRefreshTokenForAccount(ctx context.Context, accountID int64) (cageID int64, credentialVersion int64, refreshToken string, clientID string, err error)
}

// WALUnknownQuarantineOutcome reports the authoritative account_cages outcome
// observed inside MarkUnknownQuarantinedWithOutcome so callers distinguish
// genuine OAuth supersession from stronger durable restrictions or missing cages.
type WALUnknownQuarantineOutcome struct {
	CageQuarantined   bool
	CageMissing       bool
	ObservedGateState string
	ObservedLastError string
}

type oauthRefreshWALVersionedQuarantineStore interface {
	MarkUnknownQuarantinedWithOutcome(ctx context.Context, journalID, cageID int64, errClass, errDetail string) (WALUnknownQuarantineOutcome, error)
}

func refreshTokenFingerprintMatches(expectedClientID, expectedFP, storedClientID, storedRT string) bool {
	rt := strings.TrimSpace(storedRT)
	if rt == "" || strings.TrimSpace(expectedFP) == "" {
		return false
	}
	effectiveClientID := strings.TrimSpace(storedClientID)
	if effectiveClientID == "" {
		effectiveClientID = strings.TrimSpace(expectedClientID)
	}
	return ComputeRefreshTokenFingerprint(effectiveClientID, rt) == expectedFP
}

// OAuthRefreshWALStore is the durable persistence contract backing BerthOAuthRefreshWAL.
type OAuthRefreshWALStore interface {
	LoadActiveCageForAccount(ctx context.Context, accountID int64) (cageID int64, credentialVersion int64, err error)
	FindLatestByTokenFingerprint(ctx context.Context, platform, tokenFingerprint string) (*OAuthRefreshJournalEntry, error)
	InsertPending(ctx context.Context, entry *OAuthRefreshJournalEntry) (int64, error)
	MarkPreSendAborted(ctx context.Context, journalID int64, errClass, errDetail string, retryAfter *time.Time) error
	MarkUnknownQuarantined(ctx context.Context, journalID, cageID int64, errClass, errDetail string) error
	CommitRefreshTx(ctx context.Context, in CommitRefreshTxInput) (newVersion int64, applied bool, err error)
}

// PostgresOAuthRefreshWALStore implements OAuthRefreshWALStore using PostgreSQL `*sql.DB`.
type PostgresOAuthRefreshWALStore struct {
	db *sql.DB
}

// NewPostgresOAuthRefreshWALStore creates a PostgreSQL-backed WAL journal store.
func NewPostgresOAuthRefreshWALStore(db *sql.DB) *PostgresOAuthRefreshWALStore {
	return &PostgresOAuthRefreshWALStore{db: db}
}

// oauthRefreshWALCageStateLoader is an optional store capability used during
// reconciliation to verify BOTH the last OAuth reauthorization credential
// version (distinct from unrelated credential_version bumps) AND gate_state /
// last_error before quarantining LiveGate.
type oauthRefreshWALCageStateLoader interface {
	LoadActiveCageStateForAccount(ctx context.Context, accountID int64) (cageID int64, lastOAuthReauthCredVer int64, gateState string, lastError string, err error)
}

func (s *PostgresOAuthRefreshWALStore) LoadActiveCageForAccount(ctx context.Context, accountID int64) (int64, int64, error) {
	var cageID, credVer int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, credential_version
		  FROM account_cages
		 WHERE account_id = $1 AND deleted_at IS NULL
	`, accountID).Scan(&cageID, &credVer)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrCageNotFound
	}
	if err != nil {
		return 0, 0, err
	}
	return cageID, credVer, nil
}

func (s *PostgresOAuthRefreshWALStore) LoadActiveCageStateForAccount(ctx context.Context, accountID int64) (int64, int64, string, string, error) {
	var (
		cageID                 int64
		lastOAuthReauthCredVer int64
		gateState              string
		lastError              string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id,
		       COALESCE(NULLIF(extra_identity ->> 'last_oauth_reauth_cred_ver', '')::bigint, 0),
		       COALESCE(gate_state, ''),
		       COALESCE(last_error, '')
		  FROM account_cages
		 WHERE account_id = $1 AND deleted_at IS NULL
	`, accountID).Scan(&cageID, &lastOAuthReauthCredVer, &gateState, &lastError)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, "", "", ErrCageNotFound
	}
	if err != nil {
		return 0, 0, "", "", err
	}
	return cageID, lastOAuthReauthCredVer, gateState, lastError, nil
}

// LoadActiveCageAndRefreshTokenForAccount atomically reads the active cage version
// together with the account's currently stored refresh_token/client_id so a concurrent
// reauthorization between reading accounts.credentials and entering the WAL cannot
// proceed using a stale refresh_token paired with the post-reauth credential_version.
func (s *PostgresOAuthRefreshWALStore) LoadActiveCageAndRefreshTokenForAccount(ctx context.Context, accountID int64) (int64, int64, string, string, error) {
	var cageID, credVer int64
	var storedRT, storedClientID string
	err := s.db.QueryRowContext(ctx, `
		SELECT c.id,
		       c.credential_version,
		       COALESCE(NULLIF(BTRIM(a.credentials->>'refresh_token'), ''), NULLIF(BTRIM(a.credentials->>'grok_refresh_token'), ''), ''),
		       COALESCE(BTRIM(a.credentials->>'client_id'), '')
		  FROM account_cages c
		  JOIN accounts a ON a.id = c.account_id
		 WHERE c.account_id = $1 AND c.deleted_at IS NULL
	`, accountID).Scan(&cageID, &credVer, &storedRT, &storedClientID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, "", "", ErrCageNotFound
	}
	if err != nil {
		return 0, 0, "", "", err
	}
	return cageID, credVer, storedRT, storedClientID, nil
}

func (s *PostgresOAuthRefreshWALStore) FindLatestByTokenFingerprint(ctx context.Context, platform, tokenFingerprint string) (*OAuthRefreshJournalEntry, error) {
	var e OAuthRefreshJournalEntry
	var newVer sql.NullInt64
	var newFP, errClass, errDetail sql.NullString
	var retryUntil sql.NullTime

	err := s.db.QueryRowContext(ctx, `
		SELECT id, account_id, cage_id, platform, token_fingerprint, attempt_id::text,
		       stage, base_credential_version, new_credential_version, new_token_fingerprint,
		       error_class, error_detail, retry_after_until, created_at, updated_at
		  FROM oauth_refresh_journal
		 WHERE platform = $1 AND token_fingerprint = $2
		 ORDER BY id DESC
		 LIMIT 1
	`, platform, tokenFingerprint).Scan(
		&e.ID, &e.AccountID, &e.CageID, &e.Platform, &e.TokenFingerprint, &e.AttemptID,
		&e.Stage, &e.BaseCredentialVersion, &newVer, &newFP,
		&errClass, &errDetail, &retryUntil, &e.CreatedAt, &e.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if newVer.Valid {
		v := newVer.Int64
		e.NewCredentialVersion = &v
	}
	e.NewTokenFingerprint = newFP.String
	e.ErrorClass = errClass.String
	e.ErrorDetail = errDetail.String
	if retryUntil.Valid {
		t := retryUntil.Time
		e.RetryAfterUntil = &t
	}
	return &e, nil
}

func (s *PostgresOAuthRefreshWALStore) InsertPending(ctx context.Context, entry *OAuthRefreshJournalEntry) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO oauth_refresh_journal (
			account_id, cage_id, platform, token_fingerprint, attempt_id,
			stage, base_credential_version
		) VALUES ($1, $2, $3, $4, $5::uuid, 'pending', $6)
		RETURNING id
	`, entry.AccountID, entry.CageID, entry.Platform, entry.TokenFingerprint, entry.AttemptID, entry.BaseCredentialVersion).Scan(&id)
	if err != nil {
		// Unique partial index violation (PG 23505) means another worker already owns pending/quarantined entry.
		if strings.Contains(err.Error(), "uq_oauth_rj_active_token") || strings.Contains(err.Error(), "23505") {
			return 0, fmt.Errorf("%w: %v", ErrRefreshInFlight, err)
		}
		return 0, err
	}
	return id, nil
}

func (s *PostgresOAuthRefreshWALStore) MarkPreSendAborted(ctx context.Context, journalID int64, errClass, errDetail string, retryAfter *time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE oauth_refresh_journal
		   SET stage = 'pre_send_aborted',
		       error_class = $2,
		       error_detail = $3,
		       retry_after_until = $4,
		       updated_at = NOW()
		 WHERE id = $1 AND stage = 'pending'
	`, journalID, errClass, errDetail, retryAfter)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark oauth_refresh_journal pre_send_aborted rows affected: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("oauth_refresh_journal %d not pending for pre_send_aborted (rows_affected=%d)", journalID, n)
	}
	return nil
}

func (s *PostgresOAuthRefreshWALStore) MarkUnknownQuarantined(ctx context.Context, journalID, cageID int64, errClass, errDetail string) error {
	_, err := s.MarkUnknownQuarantinedWithOutcome(ctx, journalID, cageID, errClass, errDetail)
	return err
}

// MarkUnknownQuarantinedWithOutcome transitions the pending WAL row to
// `unknown_quarantined` and quarantines `account_cages` ONLY when:
//  1. No verified OAuth reauthorization superseded the journal row's
//     `base_credential_version` (`last_oauth_reauth_cred_ver <= base_credential_version`);
//     unrelated credential_version bumps (e.g. api_key edits) do NOT suppress quarantine.
//  2. The cage is in an OAuth-eligible state (`open`, `checking`, or already
//     `quarantined` with an `oauth_refresh_` error prefix), preserving stronger
//     security/manual quarantines and deliberately `closed` cages.
//
// If an operator already replaced OAuth credentials while this refresh was in
// flight, the old token stays quarantined in `oauth_refresh_journal` while the
// freshly re-authorized cage is NOT re-quarantined.
func (s *PostgresOAuthRefreshWALStore) MarkUnknownQuarantinedWithOutcome(ctx context.Context, journalID, cageID int64, errClass, errDetail string) (WALUnknownQuarantineOutcome, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return WALUnknownQuarantineOutcome{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE oauth_refresh_journal
		   SET stage = 'unknown_quarantined',
		       error_class = $2,
		       error_detail = $3,
		       updated_at = NOW()
		 WHERE id = $1 AND stage = 'pending'
	`, journalID, errClass, errDetail)
	if err != nil {
		return WALUnknownQuarantineOutcome{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return WALUnknownQuarantineOutcome{}, fmt.Errorf("mark oauth_refresh_journal unknown_quarantined rows affected: %w", err)
	}
	if n != 1 {
		return WALUnknownQuarantineOutcome{}, fmt.Errorf("oauth_refresh_journal %d not pending for unknown_quarantined (rows_affected=%d)", journalID, n)
	}

	var outcome WALUnknownQuarantineOutcome
	if cageID > 0 {
		// Strict supersession & precedence guards:
		//  1. Suppress quarantine ONLY when a verified OAuth reauthorization
		//     superseded base_credential_version (last_oauth_reauth_cred_ver >
		//     base_credential_version). Unrelated authentication edits (e.g.
		//     api_key / aws_access_key_id) advance credential_version without
		//     advancing last_oauth_reauth_cred_ver and MUST NOT suppress WAL
		//     quarantine of an unchanged failed refresh token.
		//  2. NEVER overwrite a stronger security/manual quarantine
		//     (non-'oauth_refresh_' last_error) or convert a deliberately
		//     'closed' cage into an OAuth-reopenable quarantine.
		cageRes, execErr := tx.ExecContext(ctx, `
			UPDATE account_cages
			   SET gate_state = 'quarantined',
			       gate_epoch = gate_epoch + 1,
			       lease_expires_at = NULL,
			       last_error = $2
			 WHERE id = $1
			   AND deleted_at IS NULL
			   AND COALESCE(NULLIF(extra_identity ->> 'last_oauth_reauth_cred_ver', '')::bigint, 0) <= (
			       SELECT base_credential_version
			         FROM oauth_refresh_journal
			        WHERE id = $3
			   )
			   AND (
			       gate_state IN ('open', 'checking')
			       OR (
			           gate_state = 'quarantined'
			           AND LEFT(COALESCE(last_error, ''), 14) = 'oauth_refresh_'
			       )
			   )
		`, cageID, "oauth_refresh_unknown_quarantined: "+errDetail, journalID)
		if execErr != nil {
			return WALUnknownQuarantineOutcome{}, execErr
		}
		rows, rowsErr := cageRes.RowsAffected()
		if rowsErr != nil {
			return WALUnknownQuarantineOutcome{}, fmt.Errorf("mark account_cages unknown_quarantined rows affected: %w", rowsErr)
		}
		if rows > 0 {
			outcome.CageQuarantined = true
		} else {
			// Distinguish genuine OAuth supersession from stronger durable
			// restrictions or a missing cage inside the same transaction so
			// callers can immediately converge stale in-process LiveGate state.
			var obsState, obsErr string
			obsQueryErr := tx.QueryRowContext(ctx, `
				SELECT COALESCE(gate_state, ''), COALESCE(last_error, '')
				  FROM account_cages
				 WHERE id = $1 AND deleted_at IS NULL
			`, cageID).Scan(&obsState, &obsErr)
			if errors.Is(obsQueryErr, sql.ErrNoRows) {
				outcome.CageMissing = true
			} else if obsQueryErr != nil {
				return WALUnknownQuarantineOutcome{}, fmt.Errorf("inspect account_cages after conditional quarantine: %w", obsQueryErr)
			} else {
				outcome.ObservedGateState = obsState
				outcome.ObservedLastError = obsErr
			}
		}
	}

	if err := tx.Commit(); err != nil {
		// Our own quarantine UPDATE rolled back, but any already-committed
		// durable restriction observed by the SELECT remains authoritative.
		outcome.CageQuarantined = false
		return outcome, err
	}
	return outcome, nil
}

// CommitRefreshTx atomically persists rotated credentials + account_cages.credential_version CAS
// + oauth_refresh_journal stage='committed' inside ONE PostgreSQL transaction.
func (s *PostgresOAuthRefreshWALStore) CommitRefreshTx(ctx context.Context, in CommitRefreshTxInput) (int64, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	if strings.TrimSpace(in.ExpectedTokenFingerprint) != "" {
		var storedRT, storedClientID string
		err = tx.QueryRowContext(ctx, `
			SELECT COALESCE(NULLIF(BTRIM(credentials->>'refresh_token'), ''), NULLIF(BTRIM(credentials->>'grok_refresh_token'), ''), ''),
			       COALESCE(BTRIM(credentials->>'client_id'), '')
			  FROM accounts
			 WHERE id = $1
			 FOR UPDATE
		`, in.AccountID).Scan(&storedRT, &storedClientID)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, fmt.Errorf("verify account refresh_token in wal tx: %w", err)
		}
		if !refreshTokenFingerprintMatches(in.ExpectedClientID, in.ExpectedTokenFingerprint, storedClientID, storedRT) {
			return 0, false, nil
		}
	}

	var newVersion int64
	err = tx.QueryRowContext(ctx, `
		UPDATE account_cages
		   SET credential_version = credential_version + 1,
		       updated_at = NOW()
		 WHERE id = $1 AND credential_version = $2 AND deleted_at IS NULL
		 RETURNING credential_version
	`, in.CageID, in.BaseCredentialVersion).Scan(&newVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("cas account_cages credential_version: %w", err)
	}

	credsJSON, err := json.Marshal(in.NewCredentials)
	if err != nil {
		return 0, false, fmt.Errorf("marshal refreshed credentials: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE accounts
		   SET credentials = $2::jsonb,
		       updated_at = NOW()
		 WHERE id = $1
	`, in.AccountID, string(credsJSON)); err != nil {
		return 0, false, fmt.Errorf("update account credentials in wal tx: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE oauth_refresh_journal
		   SET stage = 'committed',
		       new_credential_version = $2,
		       new_token_fingerprint = $3,
		       updated_at = NOW()
		 WHERE id = $1 AND stage = 'pending'
	`, in.JournalID, newVersion, nullableHex64(in.NewTokenFingerprint))
	if err != nil {
		return 0, false, fmt.Errorf("commit oauth_refresh_journal: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, false, fmt.Errorf("commit oauth_refresh_journal rows affected: %w", err)
	}
	if n != 1 {
		return 0, false, fmt.Errorf("oauth_refresh_journal %d not pending for commit (rows_affected=%d)", in.JournalID, n)
	}

	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return newVersion, true, nil
}

func nullableHex64(v string) any {
	if len(v) == 64 {
		return v
	}
	return nil
}

// WALRefreshRequest describes one guarded OAuth token refresh attempt.
type WALRefreshRequest struct {
	AccountID    int64
	Platform     string
	ClientID     string
	RefreshToken string
}

// WALRefreshResult returns the outcome of a WAL-guarded refresh attempt.
type WALRefreshResult struct {
	AlreadyCommitted     bool
	Committed            bool
	JournalID            int64
	NewCredentialVersion int64
	NewCredentials       map[string]any
}

// WALRefreshFunc performs the actual single upstream OAuth refresh request using tracedCtx.
type WALRefreshFunc func(tracedCtx context.Context, tracker *RefreshTraceTracker) (map[string]any, error)

// BerthOAuthRefreshWAL coordinates rotating OAuth refresh tokens with a DB-backed
// Write-Ahead Log (`oauth_refresh_journal`), per-process singleflight, httptrace
// pre-connect vs post-connect ambiguity classification, and detached 10s transactional CAS commits.
type BerthOAuthRefreshWAL struct {
	store       OAuthRefreshWALStore
	cageService *BerthAccountCageService
	flight      singleflight.Group
	nowFn       func() time.Time
}

// NewBerthOAuthRefreshWAL creates a WAL refresh coordinator.
func NewBerthOAuthRefreshWAL(store OAuthRefreshWALStore, cageService *BerthAccountCageService) *BerthOAuthRefreshWAL {
	return &BerthOAuthRefreshWAL{
		store:       store,
		cageService: cageService,
		nowFn:       time.Now,
	}
}

func (w *BerthOAuthRefreshWAL) now() time.Time {
	if w != nil && w.nowFn != nil {
		return w.nowFn()
	}
	return time.Now()
}

// ExecuteRefresh executes fn strictly under per-process singleflight + DB WAL fencing.
func (w *BerthOAuthRefreshWAL) ExecuteRefresh(
	ctx context.Context,
	req WALRefreshRequest,
	fn WALRefreshFunc,
) (*WALRefreshResult, error) {
	if w == nil || w.store == nil {
		return nil, errors.New("oauth refresh WAL store is not configured")
	}
	if fn == nil {
		return nil, errors.New("oauth refresh callback is nil")
	}
	if req.AccountID <= 0 || strings.TrimSpace(req.RefreshToken) == "" {
		return nil, errors.New("account_id and refresh_token are required for WAL refresh")
	}

	flightKey := req.Platform + ":" + strconv.FormatInt(req.AccountID, 10)
	rawRes, err, _ := w.flight.Do(flightKey, func() (any, error) {
		return w.executeSingleFlight(ctx, req, fn)
	})
	if err != nil {
		return nil, err
	}
	return rawRes.(*WALRefreshResult), nil
}

func isRetainedSameRefreshToken(entry *OAuthRefreshJournalEntry, tokenFP string, baseCredVer int64) bool {
	if entry == nil {
		return false
	}
	return entry.NewTokenFingerprint != "" &&
		entry.NewTokenFingerprint == tokenFP &&
		(entry.NewCredentialVersion == nil || *entry.NewCredentialVersion == baseCredVer)
}

func committedWALResult(entry *OAuthRefreshJournalEntry) *WALRefreshResult {
	res := &WALRefreshResult{
		AlreadyCommitted: true,
		JournalID:        entry.ID,
	}
	if entry.NewCredentialVersion != nil {
		res.NewCredentialVersion = *entry.NewCredentialVersion
	}
	return res
}

func wrapUnknownQuarantinedCause(cause error) error {
	if cause == nil {
		return ErrRefreshOutcomeUnknownQuarantined
	}
	return fmt.Errorf("%w: %w", ErrRefreshOutcomeUnknownQuarantined, cause)
}

func (w *BerthOAuthRefreshWAL) withCageTransitionLock(cageID int64, fn func()) {
	if w != nil && w.cageService != nil && cageID > 0 {
		w.cageService.withCageTransitionLock(cageID, fn)
		return
	}
	fn()
}

func (w *BerthOAuthRefreshWAL) markUnknownQuarantined(
	ctx context.Context,
	journalID, cageID int64,
	errClass, errDetail string,
) (WALUnknownQuarantineOutcome, error) {
	if versioned, ok := w.store.(oauthRefreshWALVersionedQuarantineStore); ok {
		return versioned.MarkUnknownQuarantinedWithOutcome(ctx, journalID, cageID, errClass, errDetail)
	}
	if err := w.store.MarkUnknownQuarantined(ctx, journalID, cageID, errClass, errDetail); err != nil {
		return WALUnknownQuarantineOutcome{}, err
	}
	return WALUnknownQuarantineOutcome{CageQuarantined: cageID > 0}, nil
}

func isOAuthQuarantineEligibleCageState(gateState, lastError string) bool {
	switch gateState {
	case CageGateStateOpen, CageGateStateChecking:
		return true
	case CageGateStateQuarantined:
		return isOAuthRefreshQuarantineError(lastError)
	default:
		return false
	}
}

func (w *BerthOAuthRefreshWAL) applyUnknownQuarantineOutcomeToLiveGate(
	cageID int64,
	outcome WALUnknownQuarantineOutcome,
	gateReason string,
) {
	if w == nil || w.cageService == nil || cageID <= 0 {
		return
	}
	switch {
	case outcome.CageQuarantined:
		w.quarantineLiveGateOAuth(cageID, gateReason)
	case outcome.CageMissing:
		_, _ = w.cageService.LiveGate(cageID).CloseIfNotQuarantined("durable_cage_missing")
	case outcome.ObservedGateState == CageGateStateQuarantined || outcome.ObservedGateState == CageGateStateClosed:
		w.cageService.reconcileObservedDurableRestriction(cageID, outcome.ObservedGateState, outcome.ObservedLastError)
	}
}

func (w *BerthOAuthRefreshWAL) reconcileLiveGateForReconciledUnknownQuarantine(
	ctx context.Context,
	accountID, cageID int64,
	reconciled *OAuthRefreshJournalEntry,
	gateReason string,
) {
	if w == nil || w.cageService == nil || cageID <= 0 {
		return
	}
	if reconciled == nil {
		w.quarantineLiveGateOAuth(cageID, gateReason)
		return
	}
	if stateLoader, ok := w.store.(oauthRefreshWALCageStateLoader); ok {
		curCageID, lastOAuthReauthCredVer, gateState, lastError, err := stateLoader.LoadActiveCageStateForAccount(ctx, accountID)
		if errors.Is(err, ErrCageNotFound) {
			_, _ = w.cageService.LiveGate(cageID).CloseIfNotQuarantined("durable_cage_missing")
			return
		}
		if err != nil {
			// Fail closed on lookup error (QuarantinePreservingStronger still protects
			// any stronger local LiveGate restriction).
			w.quarantineLiveGateOAuth(cageID, gateReason)
			return
		}
		if curCageID != cageID {
			_, _ = w.cageService.LiveGate(cageID).CloseIfNotQuarantined("durable_cage_replaced")
			return
		}
		// Always reconcile observed durable restrictions (IP drift, manual
		// quarantine, explicit closure, or durable oauth_refresh_ quarantine)
		// into LiveGate so a stale open gate never outlives a durable restriction.
		if gateState == CageGateStateQuarantined || gateState == CageGateStateClosed {
			w.cageService.reconcileObservedDurableRestriction(cageID, gateState, lastError)
			return
		}
		// Durable cage is open/checking: quarantine locally ONLY if no verified
		// OAuth reauthorization superseded this journal's base_credential_version.
		if lastOAuthReauthCredVer <= reconciled.BaseCredentialVersion && isOAuthQuarantineEligibleCageState(gateState, lastError) {
			w.quarantineLiveGateOAuth(cageID, gateReason)
		}
		return
	}
	curCageID, curCredVer, err := w.store.LoadActiveCageForAccount(ctx, accountID)
	if errors.Is(err, ErrCageNotFound) {
		_, _ = w.cageService.LiveGate(cageID).CloseIfNotQuarantined("durable_cage_missing")
		return
	}
	if err != nil {
		// Fail closed on lookup error only if we cannot prove credentials moved on.
		w.quarantineLiveGateOAuth(cageID, gateReason)
		return
	}
	if curCageID == cageID && curCredVer == reconciled.BaseCredentialVersion {
		w.quarantineLiveGateOAuth(cageID, gateReason)
	}
}

func (w *BerthOAuthRefreshWAL) quarantineLiveGateOAuth(cageID int64, reason string) {
	if w == nil || w.cageService == nil || cageID <= 0 {
		return
	}
	_, _ = w.cageService.LiveGate(cageID).QuarantinePreservingStronger(oauthRefreshQuarantineErrorPrefix, reason)
}

func (w *BerthOAuthRefreshWAL) abortPendingPreSend(
	persistCtx context.Context,
	req WALRefreshRequest,
	tokenFP string,
	journalID, cageID int64,
	errClass, errDetail string,
	retryAfter *time.Time,
	cause error,
) (*WALRefreshResult, error) {
	markErr := w.store.MarkPreSendAborted(persistCtx, journalID, errClass, errDetail, retryAfter)
	if markErr == nil {
		return nil, cause
	}
	slog.Warn("oauth_refresh_wal.mark_pre_send_aborted_failed",
		"journal_id", journalID,
		"account_id", req.AccountID,
		"platform", req.Platform,
		"error_class", errClass,
		"error", markErr,
	)
	reconciled, findErr := w.store.FindLatestByTokenFingerprint(persistCtx, req.Platform, tokenFP)
	if findErr == nil && reconciled != nil && reconciled.ID == journalID {
		switch reconciled.Stage {
		case RefreshJournalStagePreSendAborted:
			return nil, cause
		case RefreshJournalStageCommitted:
			return committedWALResult(reconciled), nil
		case RefreshJournalStageUnknownQuarantined:
			w.withCageTransitionLock(cageID, func() {
				w.reconcileLiveGateForReconciledUnknownQuarantine(persistCtx, req.AccountID, cageID, reconciled, "oauth_refresh_unknown_quarantined")
			})
			if cause != nil {
				return nil, fmt.Errorf("%w: journal_id=%d transitioned to unknown_quarantined before pre-send abort: %w", ErrRefreshOutcomeUnknownQuarantined, journalID, cause)
			}
			return nil, fmt.Errorf("%w: journal_id=%d transitioned to unknown_quarantined before pre-send abort", ErrRefreshOutcomeUnknownQuarantined, journalID)
		}
	}
	return nil, fmt.Errorf("oauth refresh WAL mark pre_send_aborted failed for journal_id=%d (pending row may remain stranded): %w (cause: %w)", journalID, markErr, cause)
}

func (w *BerthOAuthRefreshWAL) quarantineUnknownOutcome(
	persistCtx context.Context,
	req WALRefreshRequest,
	tokenFP string,
	journalID, cageID int64,
	errClass, errDetail, gateReason string,
	cause error,
) (*WALRefreshResult, error) {
	var (
		qErr                 error
		reconciledCommitted  *WALRefreshResult
		unknownQuarantineHit bool
	)
	w.withCageTransitionLock(cageID, func() {
		var outcome WALUnknownQuarantineOutcome
		outcome, qErr = w.markUnknownQuarantined(persistCtx, journalID, cageID, errClass, errDetail)
		if qErr == nil {
			w.applyUnknownQuarantineOutcomeToLiveGate(cageID, outcome, gateReason)
			unknownQuarantineHit = true
			return
		}
		// Even on SQL/commit error, enforce any already-committed durable
		// restriction observed before rollback.
		w.applyUnknownQuarantineOutcomeToLiveGate(cageID, outcome, gateReason)
		slog.Warn("oauth_refresh_wal.mark_unknown_quarantined_failed",
			"journal_id", journalID,
			"cage_id", cageID,
			"account_id", req.AccountID,
			"platform", req.Platform,
			"error_class", errClass,
			"error", qErr,
		)
		reconciled, findErr := w.store.FindLatestByTokenFingerprint(persistCtx, req.Platform, tokenFP)
		if findErr == nil && reconciled != nil && reconciled.ID == journalID {
			switch reconciled.Stage {
			case RefreshJournalStageCommitted:
				// Row was already committed by another goroutine/path; NEVER quarantine LiveGate.
				reconciledCommitted = committedWALResult(reconciled)
			case RefreshJournalStageUnknownQuarantined:
				w.reconcileLiveGateForReconciledUnknownQuarantine(persistCtx, req.AccountID, cageID, reconciled, gateReason)
				unknownQuarantineHit = true
			}
		}
	})
	if reconciledCommitted != nil {
		return reconciledCommitted, nil
	}
	if unknownQuarantineHit {
		return nil, wrapUnknownQuarantinedCause(cause)
	}
	if cause != nil {
		return nil, fmt.Errorf("oauth refresh WAL mark unknown_quarantined failed for journal_id=%d: %w (cause: %w)", journalID, qErr, cause)
	}
	return nil, fmt.Errorf("oauth refresh WAL mark unknown_quarantined failed for journal_id=%d: %w", journalID, qErr)
}

func (w *BerthOAuthRefreshWAL) executeSingleFlight(
	ctx context.Context,
	req WALRefreshRequest,
	fn WALRefreshFunc,
) (*WALRefreshResult, error) {
	tokenFP := ComputeRefreshTokenFingerprint(req.ClientID, req.RefreshToken)

	var (
		cageID         int64
		baseCredVer    int64
		storedRT       string
		storedClientID string
		hasPreDialTok  bool
		err            error
	)
	if verifier, ok := w.store.(oauthRefreshWALPreDialTokenVerifier); ok {
		cageID, baseCredVer, storedRT, storedClientID, err = verifier.LoadActiveCageAndRefreshTokenForAccount(ctx, req.AccountID)
		hasPreDialTok = true
	} else {
		cageID, baseCredVer, err = w.store.LoadActiveCageForAccount(ctx, req.AccountID)
	}
	if err != nil {
		return nil, err
	}

	// Step 1: Consult WAL journal BEFORE dialing.
	latest, err := w.store.FindLatestByTokenFingerprint(ctx, req.Platform, tokenFP)
	if err != nil {
		return nil, fmt.Errorf("read oauth_refresh_journal: %w", err)
	}
	if latest != nil && latest.Stage == RefreshJournalStageCommitted {
		// Distinguish retained non-rotating refresh tokens (e.g. Gemini/Google, where
		// upstream keeps returning the same refresh_token) from already-rotated ones.
		// When a single-use refresh token was already rotated away (NewTokenFingerprint != tokenFP),
		// late callers presenting the old token MUST follow the committed receipt and NEVER
		// re-dial upstream — even after credential_version has already advanced in the DB.
		if !isRetainedSameRefreshToken(latest, tokenFP, baseCredVer) {
			// Another worker already rotated this exact refresh_token; caller should reload DB.
			return committedWALResult(latest), nil
		}
	}

	// Guard against concurrent reauthorization between reading accounts.credentials and
	// loading account_cages.credential_version: if DB already holds a different refresh_token
	// (and this token was NOT committed by an earlier WAL rotation), abort immediately before
	// touching the WAL or dialing upstream.
	if hasPreDialTok && !refreshTokenFingerprintMatches(req.ClientID, tokenFP, storedClientID, storedRT) {
		return nil, ErrRefreshCredentialVersionConflict
	}

	if latest != nil {
		switch latest.Stage {
		case RefreshJournalStageUnknownQuarantined:
			w.withCageTransitionLock(cageID, func() {
				w.reconcileLiveGateForReconciledUnknownQuarantine(ctx, req.AccountID, cageID, latest, "oauth_refresh_unknown_quarantined")
			})
			return nil, fmt.Errorf("%w: journal_id=%d", ErrRefreshOutcomeUnknownQuarantined, latest.ID)
		case RefreshJournalStagePending:
			refTime := latest.UpdatedAt
			if refTime.IsZero() {
				refTime = latest.CreatedAt
			}
			if !refTime.IsZero() && w.now().Sub(refTime) > refreshWALStalePendingTimeout {
				// Abandoned pending WAL row (e.g. crashed worker process): transition safely
				// to unknown_quarantined instead of leaving the account permanently stuck in_flight.
				persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), refreshWALPersistTimeout)
				var (
					qErr                 error
					reconciledCommitted  *WALRefreshResult
					unknownQuarantineHit bool
				)
				w.withCageTransitionLock(cageID, func() {
					var outcome WALUnknownQuarantineOutcome
					outcome, qErr = w.markUnknownQuarantined(persistCtx, latest.ID, cageID, "stale_pending_abandoned", "pending refresh timed out without completion")
					if qErr == nil {
						w.applyUnknownQuarantineOutcomeToLiveGate(cageID, outcome, "oauth_refresh_stale_pending")
						unknownQuarantineHit = true
						return
					}
					w.applyUnknownQuarantineOutcomeToLiveGate(cageID, outcome, "oauth_refresh_stale_pending")
					slog.Warn("oauth_refresh_wal.stale_pending_quarantine_failed",
						"journal_id", latest.ID,
						"cage_id", cageID,
						"account_id", req.AccountID,
						"platform", req.Platform,
						"error", qErr,
					)
					reconciled, findErr := w.store.FindLatestByTokenFingerprint(persistCtx, req.Platform, tokenFP)
					if findErr == nil && reconciled != nil && reconciled.ID == latest.ID {
						switch reconciled.Stage {
						case RefreshJournalStageCommitted:
							if !isRetainedSameRefreshToken(reconciled, tokenFP, baseCredVer) {
								reconciledCommitted = committedWALResult(reconciled)
							}
						case RefreshJournalStageUnknownQuarantined:
							w.reconcileLiveGateForReconciledUnknownQuarantine(persistCtx, req.AccountID, cageID, reconciled, "oauth_refresh_stale_pending")
							unknownQuarantineHit = true
						}
					}
				})
				persistCancel()
				if reconciledCommitted != nil {
					return reconciledCommitted, nil
				}
				if unknownQuarantineHit {
					return nil, fmt.Errorf("%w: abandoned pending journal_id=%d", ErrRefreshOutcomeUnknownQuarantined, latest.ID)
				}
				return nil, fmt.Errorf("stale pending recovery failed for journal_id=%d: %w", latest.ID, qErr)
			}
			return nil, fmt.Errorf("%w: journal_id=%d", ErrRefreshInFlight, latest.ID)
		case RefreshJournalStagePreSendAborted:
			if latest.RetryAfterUntil != nil && latest.RetryAfterUntil.After(w.now()) {
				return nil, fmt.Errorf("%w: until %s", ErrRefreshRateLimitedCooldown, latest.RetryAfterUntil.UTC().Format(time.RFC3339))
			}
		}
	}

	// Step 2: Persist stage='pending' BEFORE dialing (enforced by unique partial index).
	pendingEntry := &OAuthRefreshJournalEntry{
		AccountID:             req.AccountID,
		CageID:                cageID,
		Platform:              req.Platform,
		TokenFingerprint:      tokenFP,
		AttemptID:             uuid.NewString(),
		Stage:                 RefreshJournalStagePending,
		BaseCredentialVersion: baseCredVer,
	}
	journalID, err := w.store.InsertPending(ctx, pendingEntry)
	if err != nil {
		return nil, err
	}

	// Step 3: Execute upstream refresh with httptrace pre-connect vs post-connect tracking.
	tracedCtx, tracker := NewRefreshTraceTracker(ctx)
	tracedCtx = WithEdgeOAuthAccountID(tracedCtx, req.AccountID)
	newCreds, refreshErr := fn(tracedCtx, tracker)

	// Detached bounded persistence context (10s) so caller cancellation NEVER drops a rotated token
	// or leaves a journal row stuck in pending.
	persistBase := context.Background()
	if ctx != nil {
		persistBase = context.WithoutCancel(ctx)
	}
	persistCtx, persistCancel := context.WithTimeout(persistBase, refreshWALPersistTimeout)
	defer persistCancel()

	// Step 4A: Failure path — classify strictly!
	if refreshErr != nil {
		// Case 1: Clean non-rotating rate limit cooldown (e.g. HTTP 429 with Retry-After).
		var cooldownErr *RefreshCooldownError
		if errors.As(refreshErr, &cooldownErr) {
			wait := clampRefreshCooldown(cooldownErr.RetryAfter)
			until := w.now().Add(wait)
			return w.abortPendingPreSend(persistCtx, req, tokenFP, journalID, cageID, "rate_limited", cooldownErr.Error(), &until, refreshErr)
		}

		// Case 2: Transport-proven pre-connect dial error (TCP connect NEVER succeeded).
		if IsProvenPreConnectError(tracker, refreshErr) {
			return w.abortPendingPreSend(persistCtx, req, tokenFP, journalID, cageID, "pre_send", refreshErr.Error(), nil, refreshErr)
		}

		// Case 3: Deterministic shared provider config errors (invalid_client,
		// unauthorized_client, invalid_scope, unknown scope) are rejected before
		// token rotation and must NEVER quarantine individual account cages.
		if isSharedProviderRefreshError(refreshErr) {
			return w.abortPendingPreSend(persistCtx, req, tokenFP, journalID, cageID, "provider_config", refreshErr.Error(), nil, refreshErr)
		}

		// Case 4: ALL post-connect or ambiguous errors -> unknown_quarantined (NEVER retry old RT!).
		return w.quarantineUnknownOutcome(persistCtx, req, tokenFP, journalID, cageID, "outcome_unknown", refreshErr.Error(), "oauth_refresh_unknown_quarantined", refreshErr)
	}

	// Step 4B: Success path — ALWAYS commit credentials + credential_version CAS + journal='committed'
	// inside a single transaction under context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second).
	if newCreds == nil {
		return w.quarantineUnknownOutcome(persistCtx, req, tokenFP, journalID, cageID, "outcome_unknown", "refresh returned nil credentials", "oauth_refresh_nil_credentials", errors.New("empty credentials returned"))
	}

	credsToCommit := shallowCopyMap(newCreds)
	credsToCommit["_token_version"] = w.now().UnixMilli()

	newRT, _ := credsToCommit["refresh_token"].(string)
	newFP := ""
	if strings.TrimSpace(newRT) != "" {
		newFP = ComputeRefreshTokenFingerprint(req.ClientID, newRT)
	}

	newVersion, applied, commitErr := w.store.CommitRefreshTx(persistCtx, CommitRefreshTxInput{
		JournalID:                journalID,
		AccountID:                req.AccountID,
		CageID:                   cageID,
		BaseCredentialVersion:    baseCredVer,
		ExpectedClientID:         req.ClientID,
		ExpectedTokenFingerprint: tokenFP,
		NewCredentials:           credsToCommit,
		NewTokenFingerprint:      newFP,
	})
	if commitErr != nil {
		return nil, fmt.Errorf("wal commit refresh tx: %w", commitErr)
	}
	if !applied {
		// CommitRefreshTx rolled back on CAS/token mismatch, leaving journalID in
		// stage='pending'. Distinguish genuine token replacement (reauth/rotation by
		// another worker/admin) from a version-only metadata edit while upstream
		// ALREADY rotated our refresh_token:
		// - If the stored refresh_token CHANGED: safe to finalize as superseded pre_send_aborted.
		// - If the stored refresh_token is UNCHANGED: reconcile/retry once against the
		//   updated credential_version (still token-guarded FOR UPDATE), and if still
		//   uncommitted (or unverifiable), fail closed by quarantining unknown_quarantined
		//   so the already-consumed refresh_token is NEVER resubmitted.
		if verifier, ok := w.store.(oauthRefreshWALPreDialTokenVerifier); ok {
			curCageID, curCredVer, curRT, curClientID, loadErr := verifier.LoadActiveCageAndRefreshTokenForAccount(persistCtx, req.AccountID)
			if loadErr == nil {
				if !refreshTokenFingerprintMatches(req.ClientID, tokenFP, curClientID, curRT) {
					return w.abortPendingPreSend(
						persistCtx,
						req,
						tokenFP,
						journalID,
						cageID,
						"cas_conflict",
						"refresh_token changed before WAL commit (superseded)",
						nil,
						ErrRefreshCredentialVersionConflict,
					)
				}
				if curCageID == cageID && curCredVer > baseCredVer {
					retryVersion, retryApplied, retryErr := w.store.CommitRefreshTx(persistCtx, CommitRefreshTxInput{
						JournalID:                journalID,
						AccountID:                req.AccountID,
						CageID:                   cageID,
						BaseCredentialVersion:    curCredVer,
						ExpectedClientID:         req.ClientID,
						ExpectedTokenFingerprint: tokenFP,
						NewCredentials:           credsToCommit,
						NewTokenFingerprint:      newFP,
					})
					if retryErr != nil {
						return nil, fmt.Errorf("wal commit refresh tx retry: %w", retryErr)
					}
					if retryApplied {
						return &WALRefreshResult{
							Committed:            true,
							JournalID:            journalID,
							NewCredentialVersion: retryVersion,
							NewCredentials:       credsToCommit,
						}, nil
					}
					_, _, afterRT, afterClientID, afterErr := verifier.LoadActiveCageAndRefreshTokenForAccount(persistCtx, req.AccountID)
					if afterErr == nil && !refreshTokenFingerprintMatches(req.ClientID, tokenFP, afterClientID, afterRT) {
						return w.abortPendingPreSend(
							persistCtx,
							req,
							tokenFP,
							journalID,
							cageID,
							"cas_conflict",
							"refresh_token changed before WAL commit retry (superseded)",
							nil,
							ErrRefreshCredentialVersionConflict,
						)
					}
				}
			}
		}
		return w.quarantineUnknownOutcome(
			persistCtx,
			req,
			tokenFP,
			journalID,
			cageID,
			"cas_conflict_token_unchanged",
			"credential_version changed before WAL commit while refresh_token remained unchanged",
			"oauth_refresh_cas_conflict_quarantined",
			ErrRefreshCredentialVersionConflict,
		)
	}

	return &WALRefreshResult{
		Committed:            true,
		JournalID:            journalID,
		NewCredentialVersion: newVersion,
		NewCredentials:       credsToCommit,
	}, nil
}

func clampRefreshCooldown(d time.Duration) time.Duration {
	if d < refreshWALMinCooldown {
		return refreshWALMinCooldown
	}
	if d > refreshWALMaxCooldown {
		return refreshWALMaxCooldown
	}
	return d
}
