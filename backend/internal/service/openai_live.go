package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/logger"
	coderws "github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
)

const (
	defaultLiveMaxSessionDuration = time.Hour
	liveRedisOperationTimeout     = 3 * time.Second
	liveClosedRecordTTL           = 24 * time.Hour
	liveObserverPollInterval      = 250 * time.Millisecond
	liveObserverStoreRetryLimit   = 5
	liveUpstreamBodyLimit         = 2 << 20
	liveSidebandDialTimeout       = 15 * time.Second
)

// liveLeaseRefreshInterval、liveObserverStoreRetryInterval、liveObserverRetryInterval
// 与 liveProviderMaxSessionDuration 是 var 以便测试覆盖。
var (
	liveLeaseRefreshInterval       = 20 * time.Second
	liveObserverStoreRetryInterval = time.Second
	liveObserverRetryInterval      = time.Second
	liveProviderMaxSessionDuration = defaultLiveMaxSessionDuration
	liveCloseAckTimeout            = 2 * time.Second
	liveClaimRPCTimeout            = 15 * time.Second

	// errLiveProviderClosed marks confirmed upstream media termination (either
	// an upstream session.closed/ended/normal-close frame, HTTP 404/410 sideband
	// dial, or provider-acknowledged close after sending session.close).
	errLiveProviderClosed = errors.New("openai live provider media closed")
	// errLiveCloseUnconfirmed marks that termination was requested (local
	// expiry, lease loss, or missing Redis mapping) but upstream provider closure
	// was NOT yet confirmed.
	errLiveCloseUnconfirmed = errors.New("openai live close unconfirmed")
	// errLiveMappingMissing distinguishes Redis mapping eviction/absence from
	// provider-confirmed HTTP 404/410 session termination.
	errLiveMappingMissing = errors.New("openai live mapping missing in store")
)

type liveLeaseRefreshResult uint8

const (
	liveLeaseRefreshOK liveLeaseRefreshResult = iota
	liveLeaseRefreshLost
	liveLeaseRefreshError
)

var (
	chatGPTLiveCallsURL        = "https://chatgpt.com/backend-api/codex/realtime/calls?intent=quicksilver&architecture=avas"
	chatGPTLiveSidebandBaseURL = "wss://chatgpt.com/backend-api/codex"
)

type liveFrameConn interface {
	ReadFrame(ctx context.Context) (coderws.MessageType, []byte, error)
	WriteFrame(ctx context.Context, msgType coderws.MessageType, payload []byte) error
	Close() error
}

func liveSidebandReadError(err error) error {
	if coderws.CloseStatus(err) == coderws.StatusNormalClosure {
		return ErrLiveCallNotFound
	}
	return err
}

func hashLiveCallID(callID string) string {
	sum := sha256.Sum256([]byte(callID))
	return hex.EncodeToString(sum[:])
}

func liveGroupID(groupID *int64) int64 {
	if groupID == nil {
		return 0
	}
	return *groupID
}

func liveOptionalID(value int64) *int64 {
	if value <= 0 {
		return nil
	}
	result := value
	return &result
}

func (s *OpenAIGatewayService) liveStore() (LiveCallStore, error) {
	if s == nil || s.cache == nil {
		return nil, ErrLiveUnavailable
	}
	store, ok := s.cache.(LiveCallStore)
	if !ok {
		return nil, ErrLiveUnavailable
	}
	return store, nil
}

func (s *OpenAIGatewayService) liveConcurrencyCache() (LiveConcurrencyCache, error) {
	if s == nil || s.concurrencyService == nil || s.concurrencyService.cache == nil {
		return nil, ErrLiveUnavailable
	}
	cache, ok := s.concurrencyService.cache.(LiveConcurrencyCache)
	if !ok {
		return nil, ErrLiveUnavailable
	}
	return cache, nil
}

func (s *OpenAIGatewayService) liveMaxSessionDuration() time.Duration {
	if s != nil && s.cfg != nil && s.cfg.Gateway.Live.MaxSessionDurationSeconds > 0 {
		return time.Duration(s.cfg.Gateway.Live.MaxSessionDurationSeconds) * time.Second
	}
	return defaultLiveMaxSessionDuration
}

func ValidateLiveCallRequest(request *LiveCallRequest) error {
	if request == nil || strings.TrimSpace(request.SDP) == "" {
		return errors.New("sdp is required")
	}
	if len(request.Session) == 0 || !json.Valid(request.Session) {
		return errors.New("session must be valid JSON")
	}
	var sessionObject map[string]json.RawMessage
	if err := json.Unmarshal(request.Session, &sessionObject); err != nil {
		return errors.New("session must be a JSON object")
	}
	if sessionObject == nil {
		return errors.New("session must be a JSON object")
	}
	return nil
}

// CreateLiveCall 创建 Frameless 会话。调用方须在调用期间持有普通用户槽位；
// 调度器持有的普通账号槽位会被同一个 Live 租约原子接替。
func (s *OpenAIGatewayService) CreateLiveCall(
	ctx context.Context,
	request *LiveCallRequest,
	identity LiveCallIdentity,
	userMaxConcurrency int,
) (*LiveCallCreated, error) {
	if err := ValidateLiveCallRequest(request); err != nil {
		return nil, err
	}
	store, err := s.liveStore()
	if err != nil {
		return nil, err
	}
	liveCache, err := s.liveConcurrencyCache()
	if err != nil {
		return nil, err
	}
	attestation, attestationCiphertext, err := s.prepareLiveAttestation(ctx)
	if err != nil {
		return nil, err
	}

	excluded := make(map[int64]struct{})
	// Live 按通话时长计费，不属于 token 利润门的语义范围：显式豁免，避免
	// 防御性装门按文本 D 过滤 Live 账号池且门与计费时刻不同源。
	ctx = WithOpenAIProfitControlSuppressed(ctx)
	var lastErr error
	for attempt := 0; attempt <= 3; attempt++ {
		selection, _, selectErr := s.SelectAccountWithSchedulerForCapability(
			ctx,
			identity.GroupID,
			"",
			uuid.NewString(),
			"",
			excluded,
			OpenAIUpstreamTransportHTTPSSE,
			OpenAIEndpointCapabilityLive,
			false,
			false,
			false,
		)
		if selectErr != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, selectErr
		}
		if selection == nil || selection.Account == nil || !selection.Acquired {
			if selection != nil && selection.ReleaseFunc != nil {
				selection.ReleaseFunc()
			}
			return nil, ErrLiveConcurrencyFull
		}

		account := selection.Account
		if modErr := checkAccountModerationHook(ctx, account.ID); modErr != nil {
			if selection.ReleaseFunc != nil {
				selection.ReleaseFunc()
			}
			return nil, modErr
		}
		effectiveAccountCap := account.Concurrency
		var parentAccountID int64
		var parentAccountCap int
		if s.concurrencyService != nil {
			snap, validated, vErr := s.concurrencyService.LookupAccountCapSnapshot(ctx, account.ID)
			if vErr != nil {
				selection.ReleaseFunc()
				return nil, vErr
			}
			if validated {
				if !snap.Active || snap.MaxConcurrency <= 0 {
					selection.ReleaseFunc()
					return nil, ErrLiveConcurrencyFull
				}
				if effectiveAccountCap <= 0 || snap.MaxConcurrency < effectiveAccountCap {
					effectiveAccountCap = snap.MaxConcurrency
				}
				if snap.ParentAccountID > 0 && snap.ParentAccountID != account.ID {
					if !snap.ParentActive || snap.ParentMaxConcurrency <= 0 {
						selection.ReleaseFunc()
						return nil, ErrLiveConcurrencyFull
					}
					parentAccountID = snap.ParentAccountID
					parentAccountCap = snap.ParentMaxConcurrency
				}
			}
		}
		leaseID := generateRequestID()
		var acquired bool
		var acquireErr error
		if parentAccountID > 0 {
			shadowLive, ok := liveCache.(ShadowLiveConcurrencyCache)
			if !ok {
				selection.ReleaseFunc()
				return nil, ErrLiveUnavailable
			}
			acquired, acquireErr = shadowLive.AcquireLiveLeaseWithParent(
				ctx,
				account.ID,
				effectiveAccountCap,
				parentAccountID,
				parentAccountCap,
				identity.UserID,
				userMaxConcurrency,
				identity.APIKeyID,
				leaseID,
				true,
			)
		} else {
			acquired, acquireErr = liveCache.AcquireLiveLease(
				ctx,
				account.ID,
				effectiveAccountCap,
				identity.UserID,
				userMaxConcurrency,
				identity.APIKeyID,
				leaseID,
				true,
			)
		}
		if acquireErr != nil || !acquired {
			selection.ReleaseFunc()
			if acquireErr != nil {
				return nil, acquireErr
			}
			return nil, ErrLiveConcurrencyFull
		}

		// Start Live lease renewal IMMEDIATELY upon acquisition (BEFORE the upstream SDP
		// handshake and SaveLiveCall) and hand off cleanly into observeLiveCall so a slow
		// provider response or controller claim can NEVER let the 60s Live lease expire!
		provisional := &LiveCallRecord{
			AccountID:       account.ID,
			ParentAccountID: parentAccountID,
			APIKeyID:        identity.APIKeyID,
			UserID:          identity.UserID,
			LeaseID:         leaseID,
		}
		stopCreateKeepAlive, createLeaseLost, createKeepAliveDone := s.startLiveLeaseKeepAlive(provisional)

		created, createErr := s.createUpstreamLiveCall(ctx, account, request, attestation)
		selection.ReleaseFunc()
		if createErr != nil {
			var bodyErr *liveCreatedBodyError
			if errors.As(createErr, &bodyErr) && bodyErr.callID != "" {
				// Provider already returned 2xx with a valid CallID in Location before the
				// SDP body read/size failure: NEVER release the lease or fail over to another
				// account; hand off active keepalive directly into provider close confirmation!
				now := time.Now()
				model := strings.TrimSpace(gjson.GetBytes(request.Session, "model").String())
				if model == "" {
					model = "gpt-live"
				}
				orphanRecord := &LiveCallRecord{
					CallID:                bodyErr.callID,
					CallHash:              hashLiveCallID(bodyErr.callID),
					AccountID:             account.ID,
					ParentAccountID:       parentAccountID,
					APIKeyID:              identity.APIKeyID,
					UserID:                identity.UserID,
					GroupID:               liveGroupID(identity.GroupID),
					SubscriptionID:        liveGroupID(identity.SubscriptionID),
					LeaseID:               leaseID,
					Model:                 model,
					CreatedAt:             now,
					ExpiresAt:             now.Add(s.liveMaxSessionDuration()),
					Controller:            LiveControllerPending,
					UserAgent:             identity.UserAgent,
					IPAddress:             identity.IPAddress,
					InboundEndpoint:       identity.InboundEndpoint,
					AttestationCiphertext: attestationCiphertext,
				}
				go s.confirmLiveCloseAndFinalizeWithHandoff(orphanRecord, stopCreateKeepAlive, true)
				return nil, createErr
			}
			stopCreateKeepAlive()
			<-createKeepAliveDone
			s.releaseLiveLease(account.ID, parentAccountID, identity.UserID, identity.APIKeyID, leaseID)
			if !s.shouldFailoverLiveCreateError(account, createErr) {
				return nil, createErr
			}
			excluded[account.ID] = struct{}{}
			lastErr = createErr
			continue
		}

		now := time.Now()
		model := strings.TrimSpace(gjson.GetBytes(request.Session, "model").String())
		if model == "" {
			model = "gpt-live"
		}
		record := &LiveCallRecord{
			CallID:                created.CallID,
			CallHash:              hashLiveCallID(created.CallID),
			AccountID:             account.ID,
			ParentAccountID:       parentAccountID,
			APIKeyID:              identity.APIKeyID,
			UserID:                identity.UserID,
			GroupID:               liveGroupID(identity.GroupID),
			SubscriptionID:        liveGroupID(identity.SubscriptionID),
			LeaseID:               leaseID,
			Model:                 model,
			CreatedAt:             now,
			ExpiresAt:             now.Add(s.liveMaxSessionDuration()),
			Controller:            LiveControllerPending,
			UserAgent:             identity.UserAgent,
			IPAddress:             identity.IPAddress,
			InboundEndpoint:       identity.InboundEndpoint,
			AttestationCiphertext: attestationCiphertext,
		}
		// Never expose SDP or publish an active Live mapping if our Live lease was
		// definitely lost during upstream creation! Hand off immediately into provider
		// close confirmation so the provider allocation is torn down without media!
		createLost := false
		select {
		case <-createLeaseLost:
			createLost = true
		default:
		}
		if !createLost {
			if _, cacheErr := s.liveConcurrencyCache(); cacheErr == nil {
				if s.refreshLiveLeaseDetailed(record) == liveLeaseRefreshLost {
					createLost = true
				}
			}
		}
		if createLost {
			go s.confirmLiveCloseAndFinalizeWithHandoff(record, stopCreateKeepAlive, true)
			return nil, ErrLiveUnavailable
		}
		// Mapping TTL MUST cover the full provider-enforced lifetime (+5m margin) even
		// when Gateway.Live.MaxSessionDurationSeconds is configured shorter, so a prolonged
		// sideband outage can never expire the mapping before liveProviderHardExpiry!
		mappingLifetime := s.liveMaxSessionDuration()
		if liveProviderMaxSessionDuration > mappingLifetime {
			mappingLifetime = liveProviderMaxSessionDuration
		}
		mappingTTL := mappingLifetime + 5*time.Minute
		if saveErr := store.SaveLiveCall(ctx, record, mappingTTL); saveErr != nil {
			// Upstream media call ALREADY exists at the provider and SaveLiveCall may have
			// committed `pending` before the reply dropped: hand off with
			// releaseDirectlyIfUnstored=false so confirmLiveCloseAndFinalizeWithHandoff marks
			// admission `closing`, retries provider close (even if key is absent), and finalizes
			// (releasing lease + logging usage if stored, or releasing lease idempotently if absent).
			go s.confirmLiveCloseAndFinalizeWithHandoff(record, stopCreateKeepAlive, false)
			return nil, fmt.Errorf("save live call mapping: %w", saveErr)
		}
		// Re-verify Live lease ownership AFTER SaveLiveCall too: execute the synchronous
		// refresh FIRST, then re-sample createLeaseLost AFTER that network call, and FAIL
		// CLOSED on EITHER definite loss OR an unconfirmed refresh so SDP can NEVER be
		// written to the HTTP handler after lease loss! Hand off with
		// releaseDirectlyIfUnstored=false so finalizeLiveCall retries MarkLiveCallClosed
		// even if the immediate close marker returned an error.
		postSaveUnsafe := false
		if _, cacheErr := s.liveConcurrencyCache(); cacheErr == nil {
			if s.refreshLiveLeaseDetailed(record) != liveLeaseRefreshOK {
				postSaveUnsafe = true
			}
		}
		select {
		case <-createLeaseLost:
			postSaveUnsafe = true
		default:
		}
		if postSaveUnsafe {
			// Mark admission closed (`closing`, NOT `closed`) so no client/observer can claim
			// or attach to this call while confirmLiveCloseAndFinalizeWithHandoff actively retries
			// provider teardown and finalizeLiveCall transitions `closing -> closed` (`first=true`)
			// to release the lease and write the usage log once provider closure is confirmed!
			closeCtx, closeCancel := context.WithTimeout(context.Background(), liveRedisOperationTimeout)
			_, _ = store.MarkLiveCallClosing(closeCtx, record.CallHash)
			closeCancel()
			go s.confirmLiveCloseAndFinalizeWithHandoff(record, stopCreateKeepAlive, false)
			return nil, ErrLiveUnavailable
		}
		created.Account = account
		go s.observeLiveCallWithHandoff(record, stopCreateKeepAlive)
		return created, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrLiveUnavailable
}

type liveCreatedBodyError struct {
	callID   string
	location string
	err      error
}

func (e *liveCreatedBodyError) Error() string {
	return e.err.Error()
}

func (e *liveCreatedBodyError) Unwrap() error {
	return e.err
}

func (s *OpenAIGatewayService) shouldFailoverLiveCreateError(account *Account, err error) bool {
	var createdBodyErr *liveCreatedBodyError
	if errors.As(err, &createdBodyErr) {
		return false
	}
	var upstreamErr *UpstreamFailoverError
	if !errors.As(err, &upstreamErr) {
		// 凭证读取和网络传输错误都可能只影响当前账号或代理。
		return true
	}
	return s.shouldFailoverOpenAIUpstreamResponse(account,
		upstreamErr.StatusCode,
		"",
		upstreamErr.ResponseBody,
	)
}

func (s *OpenAIGatewayService) createUpstreamLiveCall(
	ctx context.Context,
	account *Account,
	request *LiveCallRequest,
	attestation string,
) (*LiveCallCreated, error) {
	token, _, err := s.GetAccessToken(ctx, account)
	if err != nil {
		logLiveCreateStageFailure(ctx, account.ID, "access_token", err)
		return nil, err
	}
	body, err := json.Marshal(struct {
		SDP     string          `json:"sdp"`
		Session json.RawMessage `json:"session"`
	}{
		SDP:     request.SDP,
		Session: request.Session,
	})
	if err != nil {
		return nil, err
	}
	reqCtx := WithHTTPUpstreamRedirectsDisabled(WithHTTPUpstreamProfile(ctx, HTTPUpstreamProfileOpenAI))
	upstreamReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, chatGPTLiveCallsURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	authHeaders, err := s.buildOpenAIAuthenticationHeaders(ctx, account, token)
	if err != nil {
		logLiveCreateStageFailure(ctx, account.ID, "authentication_headers", err)
		return nil, err
	}
	for key, values := range authHeaders {
		for _, value := range values {
			upstreamReq.Header.Add(key, value)
		}
	}
	upstreamReq.Host = "chatgpt.com"
	if err := resolveAndSetOpenAIChatGPTAccountHeaders(ctx, s.accountRepo, upstreamReq.Header, account); err != nil {
		logLiveCreateStageFailure(ctx, account.ID, "account_headers", err)
		return nil, err
	}
	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("Accept", "application/sdp")
	upstreamReq.Header.Set(liveAttestationHeader, attestation)
	applyLiveUpstreamIdentityHeaders(upstreamReq.Header)

	resp, err := s.doOpenAIUpstream(upstreamReq, resolveAccountProxyURL(account), account)
	if err != nil {
		logLiveCreateStageFailure(ctx, account.ID, "upstream_transport", err)
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var headerCallID, headerLocation string
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		headerLocation = resp.Header.Get("Location")
		headerCallID, _ = liveCallIDFromLocation(headerLocation)
	}
	responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, liveUpstreamBodyLimit+1))
	if readErr != nil {
		if headerCallID != "" {
			return nil, &liveCreatedBodyError{callID: headerCallID, location: headerLocation, err: readErr}
		}
		return nil, readErr
	}
	if len(responseBody) > liveUpstreamBodyLimit {
		tooLargeErr := errors.New("live upstream response is too large")
		if headerCallID != "" {
			return nil, &liveCreatedBodyError{callID: headerCallID, location: headerLocation, err: tooLargeErr}
		}
		return nil, tooLargeErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		logLiveUpstreamFailure(ctx, account.ID, resp.StatusCode, resp.Header, responseBody)
		return nil, &UpstreamFailoverError{
			StatusCode:      resp.StatusCode,
			ResponseBody:    responseBody,
			ResponseHeaders: resp.Header.Clone(),
		}
	}
	callID, err := liveCallIDFromLocation(headerLocation)
	if err != nil {
		return nil, err
	}
	return &LiveCallCreated{
		SDP:      responseBody,
		CallID:   callID,
		Location: headerLocation,
	}, nil
}

func logLiveCreateStageFailure(ctx context.Context, accountID int64, stage string, err error) {
	logger.FromContext(ctx).Warn(
		"OpenAI Live 创建阶段失败",
		zap.Int64("account_id", accountID),
		zap.String("stage", stage),
		zap.String("error_type", fmt.Sprintf("%T", err)),
	)
}

func logLiveUpstreamFailure(
	ctx context.Context,
	accountID int64,
	statusCode int,
	headers http.Header,
	body []byte,
) {
	errorType := strings.TrimSpace(gjson.GetBytes(body, "error.type").String())
	errorCode := strings.TrimSpace(gjson.GetBytes(body, "error.code").String())
	errorMessage := strings.TrimSpace(gjson.GetBytes(body, "error.message").String())
	if errorType == "" {
		errorType = strings.TrimSpace(gjson.GetBytes(body, "type").String())
	}
	if errorCode == "" {
		errorCode = strings.TrimSpace(gjson.GetBytes(body, "code").String())
	}
	if errorMessage == "" {
		errorMessage = strings.TrimSpace(gjson.GetBytes(body, "message").String())
	}
	if errorMessage == "" {
		errorMessage = strings.TrimSpace(gjson.GetBytes(body, "detail").String())
	}

	logger.FromContext(ctx).Warn(
		"OpenAI Live 上游拒绝请求",
		zap.Int64("account_id", accountID),
		zap.Int("upstream_status_code", statusCode),
		zap.String("upstream_error_type", truncateOpenAIWSLogValue(errorType, 120)),
		zap.String("upstream_error_code", truncateOpenAIWSLogValue(errorCode, 120)),
		zap.String("upstream_error_message", truncateOpenAIWSLogValue(errorMessage, 300)),
		zap.String("upstream_content_type", truncateOpenAIWSLogValue(headers.Get("Content-Type"), 120)),
		zap.String("upstream_server", truncateOpenAIWSLogValue(headers.Get("Server"), 120)),
		zap.String("upstream_cf_mitigated", truncateOpenAIWSLogValue(headers.Get("Cf-Mitigated"), 120)),
		zap.String("upstream_cf_ray", truncateOpenAIWSLogValue(headers.Get("Cf-Ray"), 120)),
		zap.String("upstream_request_id", truncateOpenAIWSLogValue(headers.Get("X-Request-Id"), 120)),
	)
}

func liveCallIDFromLocation(location string) (string, error) {
	location = strings.TrimSpace(location)
	if location == "" {
		return "", errors.New("live upstream response has no Location")
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return "", fmt.Errorf("parse live Location: %w", err)
	}
	callID := strings.TrimSpace(path.Base(strings.TrimSuffix(parsed.Path, "/")))
	if callID == "" || callID == "." || callID == "codex" {
		return "", errors.New("live upstream Location has no call id")
	}
	return callID, nil
}

func applyLiveUpstreamIdentityHeaders(headers http.Header) {
	headers.Set("OpenAI-Alpha", "quicksilver=v2")
	ensureCodexIdentityHeaders(headers)
	enforceCodexIdentityHeaders(headers)
	if strings.TrimSpace(headers.Get("session-id")) == "" {
		headers.Set("session-id", uuid.NewString())
	}
	if strings.TrimSpace(headers.Get("thread-id")) == "" {
		headers.Set("thread-id", uuid.NewString())
	}
	// Realtime/Live 不使用 Responses 的实验头。
	headers.Del("OpenAI-Beta")
}

func (s *OpenAIGatewayService) liveSidebandHeaders(
	ctx context.Context,
	account *Account,
	record *LiveCallRecord,
) (http.Header, error) {
	token, _, err := s.GetAccessToken(ctx, account)
	if err != nil {
		return nil, err
	}
	headers, err := s.buildOpenAIAuthenticationHeaders(ctx, account, token)
	if err != nil {
		return nil, err
	}
	if err := resolveAndSetOpenAIChatGPTAccountHeaders(ctx, s.accountRepo, headers, account); err != nil {
		return nil, err
	}
	attestation, err := s.decryptLiveAttestation(record)
	if err != nil {
		return nil, err
	}
	headers.Set(liveAttestationHeader, attestation)
	applyLiveUpstreamIdentityHeaders(headers)
	return headers, nil
}

func (s *OpenAIGatewayService) dialLiveSideband(ctx context.Context, record *LiveCallRecord) (liveFrameConn, error) {
	if s.accountRepo == nil {
		return nil, errors.New("account repository unavailable")
	}
	account, err := s.accountRepo.GetByID(ctx, record.AccountID)
	if err != nil {
		return nil, err
	}
	if account == nil || !account.SupportsOpenAIEndpointCapability(OpenAIEndpointCapabilityLive) {
		return nil, ErrLiveUnavailable
	}
	headers, err := s.liveSidebandHeaders(ctx, account, record)
	if err != nil {
		return nil, err
	}
	target := strings.TrimRight(chatGPTLiveSidebandBaseURL, "/") + "/" + url.PathEscape(record.CallID)
	conn, status, _, err := s.getOpenAIWSPassthroughDialer().Dial(ctx, target, headers, resolveAccountProxyURL(account))
	if err != nil {
		if status == http.StatusNotFound || status == http.StatusGone {
			return nil, fmt.Errorf("%w: dial live sideband (status %d): %v", ErrLiveCallNotFound, status, err)
		}
		return nil, fmt.Errorf("dial live sideband (status %d): %w", status, err)
	}
	raw, ok := conn.(liveFrameConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("live sideband transport does not support raw frames")
	}
	return raw, nil
}

func (s *OpenAIGatewayService) GetLiveCallForIdentity(
	ctx context.Context,
	callID string,
	identity LiveCallIdentity,
) (*LiveCallRecord, error) {
	store, err := s.liveStore()
	if err != nil {
		return nil, err
	}
	record, err := store.GetLiveCall(ctx, hashLiveCallID(callID))
	if err != nil {
		return nil, err
	}
	if record.CallID != callID ||
		record.APIKeyID != identity.APIKeyID ||
		record.UserID != identity.UserID ||
		record.GroupID != liveGroupID(identity.GroupID) {
		return nil, ErrLiveIdentityMismatch
	}
	if record.Controller == LiveControllerClosed || record.Controller == LiveControllerClosing {
		return nil, ErrLiveCallNotFound
	}
	return record, nil
}

// ProxyLiveSideband 让认证后的客户端接管控制连接；媒体始终不经过这里。
func (s *OpenAIGatewayService) ProxyLiveSideband(
	ctx context.Context,
	record *LiveCallRecord,
	downstream *coderws.Conn,
) error {
	if record == nil || downstream == nil {
		return ErrLiveCallNotFound
	}
	store, err := s.liveStore()
	if err != nil {
		return err
	}
	owner := uuid.NewString()
	// Start Live lease renewal BEFORE ClaimLiveController AND bound the claim RPC timeout
	// well below the 60s Live lease TTL: if Redis commits controller=proxy (causing the
	// observer to exit) while the claim reply stalls or drops, lease renewal stays continuous
	// with ZERO gap!
	stopClaimKeepAlive, claimLeaseLost, claimKeepAliveDone := s.startLiveLeaseKeepAlive(record)
	claimCtx, claimCancel := context.WithTimeout(ctx, liveClaimRPCTimeout)
	claimed, err := store.ClaimLiveController(claimCtx, record.CallHash, LiveControllerProxy, owner)
	claimCancel()
	if err != nil {
		// Ambiguous Redis reply: hand off to the single bounded per-callHash recovery worker
		// so repeated reconnect failures never multiply recovery goroutines/keepers while
		// preserving every outstanding owner release!
		s.enqueueAmbiguousClaimRecovery(record, stopClaimKeepAlive, owner)
		return err
	}
	if !claimed {
		stopClaimKeepAlive()
		<-claimKeepAliveDone
		return ErrLiveControllerChanged
	}

	// observer 轮询到接管状态后会关闭旧控制连接；同一个 call 可重新加入。
	// Reuse the already-running lease keeper across controller handoff AND dialLiveSideband.
	stopDialKeepAlive, dialLeaseLost, dialKeepAliveDone := stopClaimKeepAlive, claimLeaseLost, claimKeepAliveDone
	time.Sleep(liveObserverPollInterval)
	if _, cacheErr := s.liveConcurrencyCache(); cacheErr == nil {
		lostDuringWait := false
		select {
		case <-dialLeaseLost:
			lostDuringWait = true
		default:
		}
		if lostDuringWait || s.refreshLiveLeaseDetailed(record) == liveLeaseRefreshLost {
			relCtx, relCancel := boundedHardExpiryCtx(s.liveProviderHardExpiry(record))
			_, _ = store.ReleaseLiveController(relCtx, record.CallHash, owner)
			relCancel()
			go s.confirmLiveCloseAndFinalizeWithHandoff(record, stopDialKeepAlive, false)
			return ErrLiveUnavailable
		}
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, liveSidebandDialTimeout)
	upstream, err := s.dialLiveSideband(dialCtx, record)
	dialCancel()
	if err != nil {
		if errors.Is(err, ErrLiveCallNotFound) {
			stopDialKeepAlive()
			<-dialKeepAliveDone
			_, _ = store.ReleaseLiveController(context.Background(), record.CallHash, owner)
			s.finalizeLiveCall(record)
			return err
		}
		s.handoffFromProxyWithKeepAlive(store, record, owner, err, stopDialKeepAlive)
		return err
	}
	stopDialKeepAlive()
	<-dialKeepAliveDone
	defer func() { _ = upstream.Close() }()
	downstream.SetReadLimit(openAIWSMessageReadLimitBytes)

	proxyCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	go func() {
		for {
			messageType, payload, readErr := downstream.Read(proxyCtx)
			if readErr != nil {
				errCh <- readErr
				return
			}
			if writeErr := upstream.WriteFrame(proxyCtx, messageType, payload); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()
	go func() {
		for {
			messageType, payload, readErr := upstream.ReadFrame(proxyCtx)
			if readErr != nil {
				errCh <- liveSidebandReadError(readErr)
				return
			}
			if messageType == coderws.MessageText {
				eventType := strings.TrimSpace(gjson.GetBytes(payload, "type").String())
				if eventType == "session.closed" || eventType == "session.ended" {
					_ = downstream.Write(proxyCtx, messageType, payload)
					errCh <- ErrLiveCallNotFound
					return
				}
			}
			if writeErr := downstream.Write(proxyCtx, messageType, payload); writeErr != nil {
				errCh <- writeErr
				return
			}
		}
	}()

	runErr := s.runLiveController(proxyCtx, record, upstream, errCh)
	cancel()
	confirmedClosed := errors.Is(runErr, ErrLiveCallNotFound) || errors.Is(runErr, errLiveProviderClosed)
	hardExpired := !time.Now().Before(s.liveProviderHardExpiry(record))
	if confirmedClosed || hardExpired {
		_, _ = store.ReleaseLiveController(context.Background(), record.CallHash, owner)
		s.finalizeLiveCall(record)
		return runErr
	}
	stopProxyHandoff, _, _ := s.startLiveLeaseKeepAlive(record)
	s.handoffFromProxyWithKeepAlive(store, record, owner, runErr, stopProxyHandoff)
	return runErr
}

// startLiveLeaseKeepAlive runs an independent goroutine refreshing child+parent Live leases
// every liveLeaseRefreshInterval until stop() is called or Redis reports definite ownership loss.
func (s *OpenAIGatewayService) startLiveLeaseKeepAlive(record *LiveCallRecord) (stop func(), lost <-chan struct{}, done <-chan struct{}) {
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	lostCh := make(chan struct{})
	started := make(chan struct{})
	var stopOnce sync.Once
	var lostOnce sync.Once
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(liveLeaseRefreshInterval)
		defer ticker.Stop()
		close(started)
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if s.refreshLiveLeaseDetailed(record) == liveLeaseRefreshLost {
					lostOnce.Do(func() { close(lostCh) })
					return
				}
			}
		}
	}()
	<-started
	stop = func() {
		stopOnce.Do(func() {
			close(stopCh)
		})
	}
	return stop, lostCh, doneCh
}

// boundedHardExpiryCtx returns a Redis operation context capped at the earlier of
// `now + liveRedisOperationTimeout` and `hardExpiry`. Using an absolute deadline ensures
// that if `hardExpiry` elapses concurrently, the returned context is immediately expired
// instead of granting a fresh liveRedisOperationTimeout window.
func boundedHardExpiryCtx(hardExpiry time.Time) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(liveRedisOperationTimeout)
	if !hardExpiry.IsZero() && hardExpiry.Before(deadline) {
		deadline = hardExpiry
	}
	return context.WithDeadline(context.Background(), deadline)
}

// handoffFromProxyWithKeepAlive releases the proxy controller token and guarantees continuous
// Live lease renewal across EVERY outcome — including failed Redis ReleaseLiveController where
// the mapping remains marked `proxy` and a plain observeLiveCall would exit without claiming!
func (s *OpenAIGatewayService) handoffFromProxyWithKeepAlive(
	store LiveCallStore,
	record *LiveCallRecord,
	owner string,
	runErr error,
	stopHandoff func(),
) {
	hardExpiry := s.liveProviderHardExpiry(record)
	relCtx, relCancel := boundedHardExpiryCtx(hardExpiry)
	released, relErr := store.ReleaseLiveController(relCtx, record.CallHash, owner)
	relCancel()
	if liveSessionEnded(runErr) || !time.Now().Before(record.ExpiresAt) {
		go s.confirmLiveCloseAndFinalizeWithHandoff(record, stopHandoff, false)
		return
	}
	if relErr != nil {
		// ReleaseLiveController failed: mapping may still be marked `proxy` with our owner,
		// so observeLiveCall would fail ClaimLiveController and exit. Hand off into the
		// owner-aware recovery worker which keeps renewing independently, retries releasing
		// our stale proxy marker, and either restores observer or finalizes at hard expiry!
		go s.finalizeLiveCallAfterExpiryWithOwner(record, stopHandoff, owner)
		return
	}
	if !released {
		getCtx, getCancel := boundedHardExpiryCtx(hardExpiry)
		ctrl, gErr := store.GetLiveController(getCtx, record.CallHash)
		getCancel()
		if errors.Is(gErr, ErrLiveCallNotFound) {
			// Mapping disappeared in Redis: NEVER drop lease keeper without confirming
			// provider close! Hand off to provider-close recovery with keeper running.
			go s.confirmLiveCloseAndFinalizeWithHandoff(record, stopHandoff, false)
			return
		}
		if gErr == nil && (ctrl == LiveControllerClosed || ctrl == LiveControllerClosing || ctrl == LiveControllerProxy || ctrl == LiveControllerObserver) {
			if stopHandoff != nil {
				stopHandoff()
			}
			return
		}
		if gErr != nil {
			go s.finalizeLiveCallAfterExpiryWithOwner(record, stopHandoff, "")
			return
		}
	}
	go s.observeLiveCallWithHandoff(record, stopHandoff)
}

func sendLiveSessionClose(upstream liveFrameConn) bool {
	if upstream == nil {
		return false
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return upstream.WriteFrame(closeCtx, coderws.MessageText, []byte(`{"type":"session.close"}`)) == nil
}

// awaitLiveProviderCloseOnConn sends {"type":"session.close"} on an exclusively owned
// sideband connection and waits up to liveCloseAckTimeout for explicit provider
// acknowledgment (`session.closed`, `session.ended`, or WebSocket StatusNormalClosure).
// An outbound WriteFrame alone NEVER counts as provider confirmation!
func awaitLiveProviderCloseOnConn(upstream liveFrameConn) bool {
	if !sendLiveSessionClose(upstream) {
		return false
	}
	ackCtx, cancel := context.WithTimeout(context.Background(), liveCloseAckTimeout)
	defer cancel()
	for {
		msgType, payload, readErr := upstream.ReadFrame(ackCtx)
		if readErr != nil {
			return errors.Is(liveSidebandReadError(readErr), ErrLiveCallNotFound)
		}
		if msgType == coderws.MessageText {
			eventType := strings.TrimSpace(gjson.GetBytes(payload, "type").String())
			if eventType == "session.closed" || eventType == "session.ended" {
				return true
			}
		}
	}
}

// liveProviderHardExpiry returns the provider-enforced maximum lifetime for a Live
// media call. When local Gateway.Live.MaxSessionDurationSeconds is configured shorter
// than liveProviderMaxSessionDuration, record.ExpiresAt triggers active session.close
// while liveProviderHardExpiry prevents releasing capacity early if sideband close
// cannot be confirmed during an outage.
func (s *OpenAIGatewayService) liveProviderHardExpiry(record *LiveCallRecord) time.Time {
	if record == nil {
		return time.Time{}
	}
	if s != nil && s.cfg != nil && s.cfg.Gateway.Live.MaxSessionDurationSeconds > 0 {
		configured := time.Duration(s.cfg.Gateway.Live.MaxSessionDurationSeconds) * time.Second
		if configured < liveProviderMaxSessionDuration && !record.CreatedAt.IsZero() {
			hard := record.CreatedAt.Add(liveProviderMaxSessionDuration)
			if record.ExpiresAt.After(hard) {
				return record.ExpiresAt
			}
			return hard
		}
	}
	return record.ExpiresAt
}

// liveSessionEnded 判断控制连接的退出原因是否意味着会话已终结（应触发终止与 finalize），
// 而不是可以交给 observer 重连的临时错误。
func liveSessionEnded(err error) bool {
	return errors.Is(err, ErrLiveCallNotFound) ||
		errors.Is(err, ErrLiveUnavailable) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errLiveProviderClosed) ||
		errors.Is(err, errLiveCloseUnconfirmed)
}

func (s *OpenAIGatewayService) runLiveController(
	ctx context.Context,
	record *LiveCallRecord,
	upstream liveFrameConn,
	errCh <-chan error,
) error {
	refreshTicker := time.NewTicker(liveLeaseRefreshInterval)
	defer refreshTicker.Stop()
	maxTimer := time.NewTimer(time.Until(record.ExpiresAt))
	defer maxTimer.Stop()
	closeAndAwaitProviderAck := func(cause error) error {
		if !sendLiveSessionClose(upstream) {
			return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
		}
		ackTimer := time.NewTimer(liveCloseAckTimeout)
		defer ackTimer.Stop()
		for {
			select {
			case err := <-errCh:
				if errors.Is(err, ErrLiveCallNotFound) {
					return fmt.Errorf("%w: %w", errLiveProviderClosed, cause)
				}
				return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
			case <-ackTimer.C:
				return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
			case <-ctx.Done():
				return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case err := <-errCh:
			return err
		case <-maxTimer.C:
			return closeAndAwaitProviderAck(context.DeadlineExceeded)
		case <-refreshTicker.C:
			// Only terminate on definite ownership loss; transient Redis errors MUST keep
			// retrying instead of finalizing an active WebRTC media call prematurely!
			if s.refreshLiveLeaseDetailed(record) == liveLeaseRefreshLost {
				return closeAndAwaitProviderAck(ErrLiveUnavailable)
			}
		}
	}
}

func (s *OpenAIGatewayService) observeLiveCall(record *LiveCallRecord) {
	s.observeLiveCallWithHandoff(record, nil)
}

func (s *OpenAIGatewayService) observeLiveCallWithHandoff(record *LiveCallRecord, stopCreateKeepAlive func()) {
	stopHandoff := func() {
		if stopCreateKeepAlive != nil {
			stopCreateKeepAlive()
			stopCreateKeepAlive = nil
		}
	}
	defer stopHandoff()
	if record == nil {
		return
	}
	store, err := s.liveStore()
	if err != nil {
		return
	}
	owner := uuid.NewString()
	claimed, claimErr := store.ClaimLiveController(context.Background(), record.CallHash, LiveControllerObserver, owner)
	if claimErr != nil {
		// store 报错时无法确认控制权归属，不能静默退出：保持续租并移交给兜底关闭/到期逻辑。
		s.finalizeLiveCallAfterExpiryWithHandoff(record, stopHandoff)
		return
	}
	if !claimed {
		chkCtx, chkCancel := boundedHardExpiryCtx(s.liveProviderHardExpiry(record))
		ctrl, gErr := store.GetLiveController(chkCtx, record.CallHash)
		chkCancel()
		if errors.Is(gErr, ErrLiveCallNotFound) {
			// Mapping disappeared in Redis before observer claim: keep leases alive
			// and confirm provider closure (or hold until hardExpiry)!
			s.confirmLiveCloseAndFinalizeWithHandoff(record, stopHandoff, false)
			return
		}
		if gErr != nil || (ctrl != LiveControllerProxy && ctrl != LiveControllerObserver && ctrl != LiveControllerClosed && ctrl != LiveControllerClosing) {
			// Indeterminate controller ownership (Redis error or unexpected pending state):
			// NEVER drop the incoming lease keeper silently!
			s.finalizeLiveCallAfterExpiryWithHandoff(record, stopHandoff)
		}
		return
	}
	// Run a media-session-scoped lease keeper for the ENTIRE observer lifetime — including
	// across sideband dial failures and retries — so child+parent Live reservations NEVER expire
	// while the WebRTC media session continues during a sideband outage!
	obsCtx, cancelObs := context.WithCancelCause(context.Background())
	defer cancelObs(nil)
	leaseKeeperDone := make(chan struct{})
	keeperStarted := make(chan struct{})
	go func(initial *LiveCallRecord) {
		defer close(leaseKeeperDone)
		ticker := time.NewTicker(liveLeaseRefreshInterval)
		defer ticker.Stop()
		close(keeperStarted)
		for {
			select {
			case <-obsCtx.Done():
				return
			case <-ticker.C:
				if !time.Now().Before(initial.ExpiresAt) {
					cancelObs(context.DeadlineExceeded)
					return
				}
				// Only cancel on definite lease loss (or unparented legacy record);
				// keep retrying across transient Redis I/O blips so live WebRTC media never
				// drops its child/parent reservation prematurely while still running!
				if s.refreshLiveLeaseDetailed(initial) == liveLeaseRefreshLost {
					cancelObs(ErrLiveUnavailable)
					return
				}
			}
		}
	}(record)
	<-keeperStarted
	stopHandoff()

	stopObsKeeper := func() {
		cancelObs(nil)
		<-leaseKeeperDone
	}
	endOrConfirmClose := func(runErr error) {
		confirmedClosed := errors.Is(runErr, ErrLiveCallNotFound) || errors.Is(runErr, errLiveProviderClosed)
		hardExpired := !time.Now().Before(s.liveProviderHardExpiry(record))
		if confirmedClosed || hardExpired {
			s.finalizeLiveCall(record)
			return
		}
		s.confirmLiveCloseAndFinalizeWithHandoff(record, stopObsKeeper, false)
	}

	storeErrStreak := 0
	for {
		if obsErr := context.Cause(obsCtx); obsErr != nil {
			if liveSessionEnded(obsErr) {
				endOrConfirmClose(obsErr)
			}
			return
		}
		latest, getErr := store.GetLiveCall(context.Background(), record.CallHash)
		if getErr != nil {
			if errors.Is(getErr, ErrLiveCallNotFound) {
				// Redis mapping disappeared (eviction/restart): NEVER drop lease renewal
				// silently while the provider media call may still be running! Hand off
				// to provider-close recovery (404 returns immediately; live call stays
				// reserved until confirmed closed or hardExpiry).
				s.confirmLiveCloseAndFinalizeWithHandoff(record, stopObsKeeper, false)
				return
			}
			// store 抖动不等于控制权被接管：有限次重试；仍失败则转入续租+确认关闭/硬到期兜底。
			storeErrStreak++
			if storeErrStreak >= liveObserverStoreRetryLimit {
				s.finalizeLiveCallAfterExpiryWithHandoff(record, stopObsKeeper)
				return
			}
			select {
			case <-obsCtx.Done():
				if cause := context.Cause(obsCtx); liveSessionEnded(cause) {
					endOrConfirmClose(cause)
				}
				return
			case <-time.After(liveObserverStoreRetryInterval):
			}
			continue
		}
		storeErrStreak = 0
		record = latest
		if record.Controller != LiveControllerObserver {
			return
		}
		if !time.Now().Before(record.ExpiresAt) {
			endOrConfirmClose(context.DeadlineExceeded)
			return
		}
		dialCtx, dialCancel := context.WithTimeout(obsCtx, liveSidebandDialTimeout)
		upstream, dialErr := s.dialLiveSideband(dialCtx, record)
		dialCancel()
		if dialErr != nil {
			if errors.Is(dialErr, ErrLiveCallNotFound) {
				s.finalizeLiveCall(record)
				return
			}
			if obsErr := context.Cause(obsCtx); obsErr != nil {
				if liveSessionEnded(obsErr) {
					endOrConfirmClose(obsErr)
				}
				return
			}
			retry, mappingMissing := s.waitForLiveObserverRetryOutcome(obsCtx, record)
			if !retry {
				if cause := context.Cause(obsCtx); liveSessionEnded(cause) {
					endOrConfirmClose(cause)
				} else if mappingMissing {
					s.confirmLiveCloseAndFinalizeWithHandoff(record, stopObsKeeper, false)
				}
				return
			}
			continue
		}
		runErr := s.runLiveObserverConnection(obsCtx, record, upstream)
		_ = upstream.Close()
		if errors.Is(runErr, ErrLiveControllerChanged) {
			return
		}
		if liveSessionEnded(runErr) || liveSessionEnded(context.Cause(obsCtx)) {
			if liveSessionEnded(runErr) {
				endOrConfirmClose(runErr)
			} else {
				endOrConfirmClose(context.Cause(obsCtx))
			}
			return
		}
		retry, mappingMissing := s.waitForLiveObserverRetryOutcome(obsCtx, record)
		if !retry {
			if cause := context.Cause(obsCtx); liveSessionEnded(cause) {
				endOrConfirmClose(cause)
			} else if mappingMissing {
				s.confirmLiveCloseAndFinalizeWithHandoff(record, stopObsKeeper, false)
			}
			return
		}
	}
}

func (s *OpenAIGatewayService) runLiveObserverConnection(parentCtx context.Context, record *LiveCallRecord, upstream liveFrameConn) error {
	// Decouple reader context from parentCtx so cancelling parentCtx (e.g. on lease loss
	// or local expiry) keeps the reader alive during liveCloseAckTimeout to receive the
	// provider's session.closed / session.ended / normal-close acknowledgment!
	readCtx, cancelRead := context.WithCancel(context.Background())
	defer cancelRead()
	frameCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		for {
			messageType, payload, err := upstream.ReadFrame(readCtx)
			if err != nil {
				select {
				case errCh <- liveSidebandReadError(err):
				case <-readCtx.Done():
				}
				return
			}
			if messageType == coderws.MessageText {
				select {
				case frameCh <- payload:
				case <-readCtx.Done():
					return
				}
			}
		}
	}()
	controllerTicker := time.NewTicker(liveObserverPollInterval)
	defer controllerTicker.Stop()
	maxTimer := time.NewTimer(time.Until(record.ExpiresAt))
	defer maxTimer.Stop()
	store, _ := s.liveStore()
	attemptClose := func(cause error) error {
		if !sendLiveSessionClose(upstream) {
			return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
		}
		ackTimer := time.NewTimer(liveCloseAckTimeout)
		defer ackTimer.Stop()
		for {
			select {
			case payload := <-frameCh:
				eventType := strings.TrimSpace(gjson.GetBytes(payload, "type").String())
				if eventType == "session.closed" || eventType == "session.ended" {
					return fmt.Errorf("%w: %w", errLiveProviderClosed, cause)
				}
			case err := <-errCh:
				if errors.Is(err, ErrLiveCallNotFound) {
					return fmt.Errorf("%w: %w", errLiveProviderClosed, cause)
				}
				return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
			case <-ackTimer.C:
				return fmt.Errorf("%w: %w", errLiveCloseUnconfirmed, cause)
			}
		}
	}
	for {
		select {
		case <-parentCtx.Done():
			cause := context.Cause(parentCtx)
			if liveSessionEnded(cause) {
				return attemptClose(cause)
			}
			return cause
		case payload := <-frameCh:
			eventType := strings.TrimSpace(gjson.GetBytes(payload, "type").String())
			if eventType == "session.closed" || eventType == "session.ended" {
				return ErrLiveCallNotFound
			}
		case err := <-errCh:
			if errors.Is(err, ErrLiveCallNotFound) {
				return ErrLiveCallNotFound
			}
			// Prioritize parentCtx termination over a racing reader error caused by
			// ctx cancellation so we still attempt session.close and NEVER discard
			// a failed close write!
			if cause := context.Cause(parentCtx); liveSessionEnded(cause) {
				return attemptClose(cause)
			}
			return err
		case <-controllerTicker.C:
			controller, err := store.GetLiveController(context.Background(), record.CallHash)
			if err != nil {
				if errors.Is(err, ErrLiveCallNotFound) {
					// Storage mapping disappeared (Redis eviction/restart): NEVER return
					// raw ErrLiveCallNotFound where endOrConfirmClose would mistake it for
					// provider 404 confirmation! Actively attempt provider session.close on
					// this sideband connection, returning errLiveProviderClosed ONLY on
					// provider ack and errLiveCloseUnconfirmed otherwise so leases remain
					// held across confirmLiveCloseAndFinalizeWithHandoff!
					return attemptClose(errLiveMappingMissing)
				}
				return err
			}
			if controller != LiveControllerObserver {
				return ErrLiveControllerChanged
			}
		case <-maxTimer.C:
			return attemptClose(context.DeadlineExceeded)
		}
	}
}

func (s *OpenAIGatewayService) waitForLiveObserverRetry(record *LiveCallRecord) bool {
	return s.waitForLiveObserverRetryCtx(context.Background(), record)
}

func (s *OpenAIGatewayService) waitForLiveObserverRetryCtx(ctx context.Context, record *LiveCallRecord) bool {
	retry, _ := s.waitForLiveObserverRetryOutcome(ctx, record)
	return retry
}

// waitForLiveObserverRetryOutcome sleeps for liveObserverRetryInterval and performs a SINGLE
// controller lookup, carrying explicit missing-mapping / missing-store state directly to the
// caller so a subsequent Redis outage can never drop lease renewal!
func (s *OpenAIGatewayService) waitForLiveObserverRetryOutcome(ctx context.Context, record *LiveCallRecord) (retry bool, needsRecovery bool) {
	timer := time.NewTimer(liveObserverRetryInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-timer.C:
	}
	store, err := s.liveStore()
	if err != nil {
		return false, true
	}
	controller, getErr := store.GetLiveController(context.Background(), record.CallHash)
	if errors.Is(getErr, ErrLiveCallNotFound) {
		return false, true
	}
	if getErr != nil {
		return true, false
	}
	if controller == LiveControllerObserver {
		return true, false
	}
	if controller == LiveControllerProxy || controller == LiveControllerClosed || controller == LiveControllerClosing {
		return false, false
	}
	return false, true
}

// tryConfirmLiveProviderClose dials the upstream sideband and attempts to confirm
// provider-side media termination. Returns true ONLY when the provider confirms closure
// (HTTP 404/410 -> ErrLiveCallNotFound on dial OR explicit session.closed/session.ended/
// StatusNormalClosure after sending session.close).
func (s *OpenAIGatewayService) tryConfirmLiveProviderClose(record *LiveCallRecord) bool {
	if s == nil || record == nil || s.accountRepo == nil || s.getOpenAIWSPassthroughDialer() == nil {
		return false
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), liveSidebandDialTimeout)
	upstream, err := s.dialLiveSideband(dialCtx, record)
	cancel()
	if err != nil {
		return errors.Is(err, ErrLiveCallNotFound)
	}
	ok := awaitLiveProviderCloseOnConn(upstream)
	_ = upstream.Close()
	return ok
}

// confirmLiveCloseAndFinalize actively retries upstream sideband termination while
// keeping child+parent Live lease renewal alive until EITHER upstream termination is
// confirmed OR the provider-enforced maximum lifetime (liveProviderHardExpiry) elapses.
func (s *OpenAIGatewayService) confirmLiveCloseAndFinalize(record *LiveCallRecord) {
	s.confirmLiveCloseAndFinalizeWithHandoff(record, nil, false)
}

func (s *OpenAIGatewayService) confirmLiveCloseAndFinalizeWithHandoff(
	record *LiveCallRecord,
	onStarted func(),
	releaseDirectlyIfUnstored bool,
) {
	stopHandoff := func() {
		if onStarted != nil {
			onStarted()
			onStarted = nil
		}
	}
	defer stopHandoff()
	if record == nil {
		return
	}
	// Run lease renewal in its OWN dedicated goroutine so synchronous sideband redials
	// (up to liveSidebandDialTimeout + liveCloseAckTimeout each) can NEVER starve or delay
	// lease refreshes past the 60s Live lease TTL!
	stopKeeper, _, keeperDone := s.startLiveLeaseKeepAlive(record)
	stopHandoff()
	stopAndWaitKeeper := func() {
		stopKeeper()
		<-keeperDone
	}
	defer stopAndWaitKeeper()

	finishRelease := func() {
		stopAndWaitKeeper()
		if releaseDirectlyIfUnstored {
			s.releaseLiveLease(record.AccountID, record.ParentAccountID, record.UserID, record.APIKeyID, record.LeaseID)
			return
		}
		s.finalizeLiveCall(record)
	}
	store, _ := s.liveStore()
	hardExpiry := s.liveProviderHardExpiry(record)
	markAdmissionClosing := func() {
		if releaseDirectlyIfUnstored || store == nil {
			return
		}
		ctx, cancel := boundedHardExpiryCtx(hardExpiry)
		_, _ = store.MarkLiveCallClosing(ctx, record.CallHash)
		cancel()
	}
	markAdmissionClosing()
	if s.tryConfirmLiveProviderClose(record) {
		finishRelease()
		return
	}
	if wait := time.Until(hardExpiry); wait > 0 {
		hardTimer := time.NewTimer(wait)
		defer hardTimer.Stop()
		retryTicker := time.NewTicker(liveObserverRetryInterval)
		defer retryTicker.Stop()
		for {
			select {
			case <-hardTimer.C:
				_ = s.tryConfirmLiveProviderClose(record)
				finishRelease()
				return
			case <-retryTicker.C:
				if !releaseDirectlyIfUnstored && store != nil && time.Now().Before(hardExpiry) {
					getCtx, getCancel := boundedHardExpiryCtx(hardExpiry)
					ctrl, err := store.GetLiveController(getCtx, record.CallHash)
					getCancel()
					// Exit early ONLY when provider finalization is affirmatively confirmed
					// (`closed`). NEVER exit on ErrLiveCallNotFound (missing/evicted Redis
					// mapping) or `closing` — we still hold `record` and MUST keep renewing
					// the lease and retrying provider teardown until confirmed or hardExpiry!
					if err == nil && ctrl == LiveControllerClosed {
						return
					}
					if err == nil && ctrl != LiveControllerClosing {
						markAdmissionClosing()
					}
				}
				if s.tryConfirmLiveProviderClose(record) {
					finishRelease()
					return
				}
			}
		}
	}
	finishRelease()
}

// finalizeLiveCallAfterExpiry 是 store 持续报错、observer 无法继续观察时的兜底：
// 在等待提供商硬性会话上限 liveProviderHardExpiry 期间通过独立续租协程持续按
// liveLeaseRefreshInterval 续租；若携带失败释放的 staleProxyOwner 则持续重试释放并
// 移交回 observer；到达本地 ExpiresAt 或检测到租约丢失时通过 sideband 确认关闭上游媒体，
// 仅在确认关闭或达到提供商硬性生命周期上限时才释放并发容量。
func (s *OpenAIGatewayService) finalizeLiveCallAfterExpiry(record *LiveCallRecord) {
	s.finalizeLiveCallAfterExpiryWithOwner(record, nil, "")
}

func (s *OpenAIGatewayService) finalizeLiveCallAfterExpiryWithHandoff(record *LiveCallRecord, onStarted func()) {
	s.finalizeLiveCallAfterExpiryWithOwner(record, onStarted, "")
}

type liveCallClaimRecovery struct {
	mu      sync.Mutex
	owners  []string
	stopped bool
}

// enqueueAmbiguousClaimRecovery bounds ambiguous ProxyLiveSideband claim recovery to AT MOST
// ONE active keeper/release worker per callHash while preserving every outstanding ambiguous
// owner decision so repeated Redis write failures can never multiply recovery goroutines.
func (s *OpenAIGatewayService) enqueueAmbiguousClaimRecovery(
	record *LiveCallRecord,
	onStarted func(),
	staleProxyOwner string,
) {
	if record == nil || staleProxyOwner == "" {
		if onStarted != nil {
			onStarted()
		}
		return
	}
	for {
		if existingAny, ok := s.liveClaimRecovery.Load(record.CallHash); ok {
			state := existingAny.(*liveCallClaimRecovery)
			state.mu.Lock()
			if !state.stopped {
				dup := false
				for _, cur := range state.owners {
					if cur == staleProxyOwner {
						dup = true
						break
					}
				}
				if !dup {
					state.owners = append(state.owners, staleProxyOwner)
				}
				state.mu.Unlock()
				// Single existing worker already owns the lease keeper for this callHash.
				if onStarted != nil {
					onStarted()
				}
				return
			}
			state.mu.Unlock()
		}
		fresh := &liveCallClaimRecovery{owners: []string{staleProxyOwner}}
		if _, loaded := s.liveClaimRecovery.LoadOrStore(record.CallHash, fresh); !loaded {
			go s.runAmbiguousClaimRecovery(record, onStarted, fresh)
			return
		}
	}
}

func (s *OpenAIGatewayService) runAmbiguousClaimRecovery(
	record *LiveCallRecord,
	onStarted func(),
	state *liveCallClaimRecovery,
) {
	stopHandoff := func() {
		if onStarted != nil {
			onStarted()
			onStarted = nil
		}
	}
	defer stopHandoff()
	if record == nil {
		return
	}
	stopKeeper, leaseLostCh, keeperDone := s.startLiveLeaseKeepAlive(record)
	stopHandoff()
	handedOff := false
	stopAndWaitKeeper := func() {
		stopKeeper()
		<-keeperDone
	}
	tryFinish := func() bool {
		state.mu.Lock()
		if len(state.owners) > 0 {
			state.mu.Unlock()
			return false
		}
		state.stopped = true
		// Atomic CompareAndDelete ensures a finishing worker can NEVER delete a successor
		// worker's entry registered after this worker exited or during handoff!
		s.liveClaimRecovery.CompareAndDelete(record.CallHash, state)
		state.mu.Unlock()
		return true
	}
	forceCleanup := func() {
		state.mu.Lock()
		state.owners = nil
		state.stopped = true
		s.liveClaimRecovery.CompareAndDelete(record.CallHash, state)
		state.mu.Unlock()
	}
	defer func() {
		forceCleanup()
		if !handedOff {
			stopAndWaitKeeper()
		}
	}()

	hardExpiry := s.liveProviderHardExpiry(record)
	if wait := time.Until(hardExpiry); wait > 0 {
		expTimer := time.NewTimer(wait)
		defer expTimer.Stop()
		retryTicker := time.NewTicker(liveObserverRetryInterval)
		defer retryTicker.Stop()
		store, _ := s.liveStore()
		leaseLost := false
		for {
			select {
			case <-expTimer.C:
				_ = s.tryConfirmLiveProviderClose(record)
				stopAndWaitKeeper()
				s.finalizeLiveCall(record)
				return
			case <-leaseLostCh:
				leaseLost = true
				leaseLostCh = nil
				if s.tryConfirmLiveProviderClose(record) {
					stopAndWaitKeeper()
					s.finalizeLiveCall(record)
					return
				}
			case <-retryTicker.C:
				if store != nil {
					state.mu.Lock()
					pendingOwners := append([]string(nil), state.owners...)
					state.mu.Unlock()

					anyReleased := false
					var remaining []string
					for i, owner := range pendingOwners {
						if !time.Now().Before(hardExpiry) {
							remaining = append(remaining, pendingOwners[i:]...)
							break
						}
						relCtx, relCancel := boundedHardExpiryCtx(hardExpiry)
						released, relErr := store.ReleaseLiveController(relCtx, record.CallHash, owner)
						relCancel()
						if relErr != nil {
							remaining = append(remaining, owner)
							continue
						}
						if released {
							anyReleased = true
						}
					}
					state.mu.Lock()
					// Preserve any newly enqueued owners that arrived during the Redis calls.
					extra := state.owners[len(pendingOwners):]
					state.owners = append(remaining, extra...)
					ownersEmpty := len(state.owners) == 0
					state.mu.Unlock()

					if anyReleased && ownersEmpty {
						if !leaseLost && time.Now().Before(record.ExpiresAt) {
							if tryFinish() {
								handedOff = true
								s.observeLiveCallWithHandoff(record, stopKeeper)
								return
							}
							continue
						}
					} else if ownersEmpty {
						if time.Now().Before(hardExpiry) {
							getCtx, getCancel := boundedHardExpiryCtx(hardExpiry)
							ctrl, err := store.GetLiveController(getCtx, record.CallHash)
							getCancel()
							if errors.Is(err, ErrLiveCallNotFound) {
								if tryFinish() {
									handedOff = true
									s.confirmLiveCloseAndFinalizeWithHandoff(record, stopKeeper, false)
									return
								}
								continue
							}
							if err == nil && (ctrl == LiveControllerClosed || ctrl == LiveControllerClosing || ctrl == LiveControllerProxy || ctrl == LiveControllerObserver) {
								if tryFinish() {
									return
								}
								continue
							}
							if err == nil && ctrl == LiveControllerPending {
								if !leaseLost && time.Now().Before(record.ExpiresAt) {
									if tryFinish() {
										handedOff = true
										s.observeLiveCallWithHandoff(record, stopKeeper)
										return
									}
									continue
								}
							}
						}
					}
				}
				if leaseLost || !time.Now().Before(record.ExpiresAt) {
					if s.tryConfirmLiveProviderClose(record) {
						stopAndWaitKeeper()
						s.finalizeLiveCall(record)
						return
					}
				}
			}
		}
	}
	_ = s.tryConfirmLiveProviderClose(record)
	stopAndWaitKeeper()
	s.finalizeLiveCall(record)
}

func (s *OpenAIGatewayService) finalizeLiveCallAfterExpiryWithOwner(
	record *LiveCallRecord,
	onStarted func(),
	staleProxyOwner string,
) {
	stopHandoff := func() {
		if onStarted != nil {
			onStarted()
			onStarted = nil
		}
	}
	defer stopHandoff()
	if record == nil {
		return
	}
	stopKeeper, leaseLostCh, keeperDone := s.startLiveLeaseKeepAlive(record)
	stopHandoff()
	handedOff := false
	stopAndWaitKeeper := func() {
		stopKeeper()
		<-keeperDone
	}
	defer func() {
		if !handedOff {
			stopAndWaitKeeper()
		}
	}()

	hardExpiry := s.liveProviderHardExpiry(record)
	if wait := time.Until(hardExpiry); wait > 0 {
		expTimer := time.NewTimer(wait)
		defer expTimer.Stop()
		retryTicker := time.NewTicker(liveObserverRetryInterval)
		defer retryTicker.Stop()
		store, _ := s.liveStore()
		leaseLost := false
		for {
			select {
			case <-expTimer.C:
				_ = s.tryConfirmLiveProviderClose(record)
				stopAndWaitKeeper()
				s.finalizeLiveCall(record)
				return
			case <-leaseLostCh:
				leaseLost = true
				leaseLostCh = nil
				if s.tryConfirmLiveProviderClose(record) {
					stopAndWaitKeeper()
					s.finalizeLiveCall(record)
					return
				}
			case <-retryTicker.C:
				if store != nil && time.Now().Before(hardExpiry) {
					if staleProxyOwner != "" {
						relCtx, relCancel := boundedHardExpiryCtx(hardExpiry)
						released, relErr := store.ReleaseLiveController(relCtx, record.CallHash, staleProxyOwner)
						relCancel()
						if relErr == nil {
							if released {
								if !leaseLost && time.Now().Before(record.ExpiresAt) {
									handedOff = true
									s.observeLiveCallWithHandoff(record, stopKeeper)
									return
								}
								staleProxyOwner = ""
							} else if time.Now().Before(hardExpiry) {
								getCtx, getCancel := boundedHardExpiryCtx(hardExpiry)
								ctrl, err := store.GetLiveController(getCtx, record.CallHash)
								getCancel()
								if errors.Is(err, ErrLiveCallNotFound) {
									handedOff = true
									s.confirmLiveCloseAndFinalizeWithHandoff(record, stopKeeper, false)
									return
								}
								if err == nil && (ctrl == LiveControllerClosed || ctrl == LiveControllerClosing || ctrl == LiveControllerProxy || ctrl == LiveControllerObserver) {
									return
								}
								if err == nil && ctrl == LiveControllerPending {
									if !leaseLost && time.Now().Before(record.ExpiresAt) {
										handedOff = true
										s.observeLiveCallWithHandoff(record, stopKeeper)
										return
									}
									staleProxyOwner = ""
								}
							}
						}
					} else {
						getCtx, getCancel := boundedHardExpiryCtx(hardExpiry)
						ctrl, err := store.GetLiveController(getCtx, record.CallHash)
						getCancel()
						if errors.Is(err, ErrLiveCallNotFound) {
							handedOff = true
							s.confirmLiveCloseAndFinalizeWithHandoff(record, stopKeeper, false)
							return
						}
						if err == nil && (ctrl == LiveControllerProxy || ctrl == LiveControllerClosed || ctrl == LiveControllerClosing) {
							return
						}
					}
				}
				if leaseLost || !time.Now().Before(record.ExpiresAt) {
					if s.tryConfirmLiveProviderClose(record) {
						stopAndWaitKeeper()
						s.finalizeLiveCall(record)
						return
					}
				}
			}
		}
	}
	_ = s.tryConfirmLiveProviderClose(record)
	stopAndWaitKeeper()
	s.finalizeLiveCall(record)
}

func (s *OpenAIGatewayService) refreshLiveLease(record *LiveCallRecord) bool {
	return s.refreshLiveLeaseDetailed(record) == liveLeaseRefreshOK
}

func (s *OpenAIGatewayService) refreshLiveLeaseDetailed(record *LiveCallRecord) liveLeaseRefreshResult {
	cache, err := s.liveConcurrencyCache()
	if err != nil {
		return liveLeaseRefreshError
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveRedisOperationTimeout)
	defer cancel()
	// Fail closed on surviving pre-R7 legacy shadow records that lack parent_account_id
	// (and thus hold no parent Live reservation): refuse renewal so the unparented session
	// is finalized cleanly instead of continuing outside parent capacity enforcement!
	if record.ParentAccountID == 0 && s.concurrencyService != nil {
		snap, validated, vErr := s.concurrencyService.LookupAccountCapSnapshot(ctx, record.AccountID)
		if vErr != nil {
			return liveLeaseRefreshError
		}
		if validated && snap.ParentAccountID > 0 && snap.ParentAccountID != record.AccountID {
			return liveLeaseRefreshLost
		}
	}
	if record.ParentAccountID > 0 && record.ParentAccountID != record.AccountID {
		shadowLive, ok := cache.(ShadowLiveConcurrencyCache)
		if !ok {
			return liveLeaseRefreshLost
		}
		refreshed, err := shadowLive.RefreshLiveLeaseWithParent(ctx, record.AccountID, record.ParentAccountID, record.UserID, record.APIKeyID, record.LeaseID)
		if err != nil {
			return liveLeaseRefreshError
		}
		if !refreshed {
			return liveLeaseRefreshLost
		}
		return liveLeaseRefreshOK
	}
	refreshed, err := cache.RefreshLiveLease(ctx, record.AccountID, record.UserID, record.APIKeyID, record.LeaseID)
	if err != nil {
		return liveLeaseRefreshError
	}
	if !refreshed {
		return liveLeaseRefreshLost
	}
	return liveLeaseRefreshOK
}

func (s *OpenAIGatewayService) releaseLiveLease(accountID, parentAccountID, userID, apiKeyID int64, leaseID string) {
	cache, err := s.liveConcurrencyCache()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveRedisOperationTimeout)
	defer cancel()
	if parentAccountID > 0 && parentAccountID != accountID {
		if shadowLive, ok := cache.(ShadowLiveConcurrencyCache); ok {
			_ = shadowLive.ReleaseLiveLeaseWithParent(ctx, accountID, parentAccountID, userID, apiKeyID, leaseID)
			return
		}
	}
	_ = cache.ReleaseLiveLease(ctx, accountID, userID, apiKeyID, leaseID)
}

func (s *OpenAIGatewayService) finalizeLiveCall(record *LiveCallRecord) {
	if record == nil {
		return
	}
	store, err := s.liveStore()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveRedisOperationTimeout)
	first, err := store.MarkLiveCallClosed(ctx, record.CallHash, liveClosedRecordTTL)
	cancel()
	if err != nil {
		// Ambiguous Redis reply (MarkLiveCallClosed may already have committed `closed`
		// so a retry would receive first=false): release the Live lease idempotently by
		// leaseID so confirmed closed capacity is never stranded for 60s!
		s.releaseLiveLease(record.AccountID, record.ParentAccountID, record.UserID, record.APIKeyID, record.LeaseID)
		return
	}
	if !first {
		// If the Redis mapping disappeared OR GetLiveController failed transiently
		// (so we cannot confirm another worker already closed it), still release the
		// Live lease idempotently by exact leaseID so confirmed closed capacity is freed!
		chkCtx, chkCancel := context.WithTimeout(context.Background(), liveRedisOperationTimeout)
		_, gErr := store.GetLiveController(chkCtx, record.CallHash)
		chkCancel()
		if gErr != nil {
			s.releaseLiveLease(record.AccountID, record.ParentAccountID, record.UserID, record.APIKeyID, record.LeaseID)
		}
		return
	}
	s.releaseLiveLease(record.AccountID, record.ParentAccountID, record.UserID, record.APIKeyID, record.LeaseID)
	if s.usageLogRepo == nil {
		return
	}
	duration := int(time.Since(record.CreatedAt).Milliseconds())
	if duration < 0 {
		duration = 0
	}
	inboundEndpoint := record.InboundEndpoint
	upstreamEndpoint := "/backend-api/codex/realtime/calls"
	userAgent := record.UserAgent
	ipAddress := record.IPAddress
	billingType := int8(BillingTypeBalance)
	if record.SubscriptionID > 0 {
		billingType = BillingTypeSubscription
	}
	// TODO(billing): Live 会话目前不计费：TotalCost/ActualCost 恒为 0，完全绕过
	// recordUsageCore/applyUsageBilling，余额模式下极低余额也能反复开启最长
	// liveMaxSessionDuration 的会话。若确认按时长计费，应在此接入计费管道；
	// 若确认有意免费，删除本注释即可（零值行为由
	// TestFinalizeLiveCallIsIdempotentAndWritesZeroUsage 锁定）。
	//
	// 这是该会话唯一一次落库机会（MarkLiveCallClosed 已标记 first），失败即永久
	// 丢失，因此走带日志与同步兜底的 writeUsageLogBestEffort（issue #3656）。
	writeUsageLogBestEffort(context.Background(), s.usageLogRepo, &UsageLog{
		UserID:           record.UserID,
		APIKeyID:         record.APIKeyID,
		AccountID:        record.AccountID,
		RequestID:        record.CallHash,
		Model:            record.Model,
		RequestedModel:   record.Model,
		GroupID:          liveOptionalID(record.GroupID),
		SubscriptionID:   liveOptionalID(record.SubscriptionID),
		RateMultiplier:   1,
		BillingType:      billingType,
		RequestType:      RequestTypeLive,
		DurationMs:       &duration,
		UserAgent:        &userAgent,
		IPAddress:        &ipAddress,
		InboundEndpoint:  &inboundEndpoint,
		UpstreamEndpoint: &upstreamEndpoint,
		CreatedAt:        record.CreatedAt,
	}, "service.openai_live")
}
