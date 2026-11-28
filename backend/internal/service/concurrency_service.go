package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	pkghttputil "github.com/jk-zhang-meta/berth/internal/pkg/httputil"
	"github.com/jk-zhang-meta/berth/internal/pkg/logger"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
)

// ConcurrencyCache 定义并发控制的缓存接口
// 使用有序集合存储槽位，按时间戳清理过期条目
type ConcurrencyCache interface {
	// 账号槽位管理
	// 键格式: concurrency:account:{accountID}（有序集合，成员为 requestID）
	AcquireAccountSlot(ctx context.Context, accountID int64, maxConcurrency int, requestID string) (bool, error)
	ReleaseAccountSlot(ctx context.Context, accountID int64, requestID string) error
	GetAccountConcurrency(ctx context.Context, accountID int64) (int, error)
	GetAccountConcurrencyBatch(ctx context.Context, accountIDs []int64) (map[int64]int, error)

	// 账号等待队列（账号级）
	IncrementAccountWaitCount(ctx context.Context, accountID int64, maxWait int) (bool, error)
	DecrementAccountWaitCount(ctx context.Context, accountID int64) error
	GetAccountWaitingCount(ctx context.Context, accountID int64) (int, error)

	// 用户槽位管理
	// 键格式: concurrency:user:{userID}（有序集合，成员为 requestID）
	AcquireUserSlot(ctx context.Context, userID int64, maxConcurrency int, requestID string) (bool, error)
	ReleaseUserSlot(ctx context.Context, userID int64, requestID string) error
	GetUserConcurrency(ctx context.Context, userID int64) (int, error)

	// 等待队列计数（每次入队都会刷新 TTL，避免长时间排队时计数提前过期）
	IncrementWaitCount(ctx context.Context, userID int64, maxWait int) (bool, error)
	DecrementWaitCount(ctx context.Context, userID int64) error

	// 批量负载查询（只读）
	GetAccountsLoadBatch(ctx context.Context, accounts []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error)
	GetUsersLoadBatch(ctx context.Context, users []UserWithConcurrency) (map[int64]*UserLoadInfo, error)

	// 清理过期槽位（后台任务）
	CleanupExpiredAccountSlots(ctx context.Context, accountID int64) error
	CleanupExpiredAccountSlotKeys(ctx context.Context) error

	// 启动时清理旧进程遗留槽位与等待计数
	CleanupStaleProcessSlots(ctx context.Context, activeRequestPrefix string) error
}

type APIKeyConcurrencyCache interface {
	TrackAPIKeySlot(ctx context.Context, apiKeyID int64, requestID string) error
	ReleaseAPIKeySlot(ctx context.Context, apiKeyID int64, requestID string) error
	GetAPIKeyConcurrencyBatch(ctx context.Context, apiKeyIDs []int64) (map[int64]int, error)
}

type ProxyConcurrencyCache interface {
	TrackProxySlot(ctx context.Context, proxyID int64, requestID string) error
	ReleaseProxySlot(ctx context.Context, proxyID int64, requestID string) error
	GetProxyConcurrencyBatch(ctx context.Context, proxyIDs []int64) (map[int64]int, error)
}

type ProxyCapacityCache interface {
	AcquireProxySlot(ctx context.Context, proxyID int64, maxConcurrency int, requestID string) (bool, error)
}

type ProxyRPMCache interface {
	ReserveProxyRPM(ctx context.Context, proxyID int64, maxRPM int) (count int, reserved bool, err error)
	GetProxyRPMBatch(ctx context.Context, proxyIDs []int64) (map[int64]int, error)
}

// OpenAIWSIngressLeaseCache owns the short-lived distributed lease used to
// bound live client WebSocket sessions. It is deliberately independent of the
// request-slot namespace: idle ingress connections do not occupy turn slots.
type OpenAIWSIngressLeaseCache interface {
	AcquireOpenAIWSIngressLease(ctx context.Context, apiKeyID int64, maxConnections int, leaseID string) (bool, error)
	RefreshOpenAIWSIngressLease(ctx context.Context, apiKeyID int64, leaseID string) (bool, error)
	ReleaseOpenAIWSIngressLease(ctx context.Context, apiKeyID int64, leaseID string) error
}

const (
	openAIWSIngressLeaseTTL             = 60 * time.Second
	openAIWSIngressLeaseRefreshInterval = 20 * time.Second
	openAIWSIngressLeaseOperationTO     = 2 * time.Second
)

var ErrOpenAIWSIngressLeaseLost = errors.New("openai websocket ingress lease lost")

// OpenAIWSIngressLease keeps a Redis-backed ingress lease alive and cancels
// its context if Redis cannot confirm ownership for a full lease lifetime.
// Call Release on every handler exit to reclaim capacity immediately.
type OpenAIWSIngressLease struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	cache    OpenAIWSIngressLeaseCache
	apiKeyID int64
	leaseID  string

	stopOnce    sync.Once
	stopCh      chan struct{}
	refreshDone chan struct{}
}

func (l *OpenAIWSIngressLease) Context() context.Context {
	if l == nil || l.ctx == nil {
		return context.Background()
	}
	return l.ctx
}

func (l *OpenAIWSIngressLease) Release() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() {
		if l.stopCh != nil {
			close(l.stopCh)
		}
		if l.cancel != nil {
			l.cancel(nil)
		}
		if l.refreshDone != nil {
			<-l.refreshDone
		}
		if l.cache == nil || l.apiKeyID <= 0 || l.leaseID == "" {
			return
		}
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), openAIWSIngressLeaseOperationTO)
		defer releaseCancel()
		if err := l.cache.ReleaseOpenAIWSIngressLease(releaseCtx, l.apiKeyID, l.leaseID); err != nil {
			logger.L().Warn("openai_ws_ingress_lease_release_failed",
				zap.Int64("api_key_id", l.apiKeyID),
				zap.Error(err),
			)
		}
	})
}

func (l *OpenAIWSIngressLease) refreshLoop() {
	defer func() {
		if l != nil && l.refreshDone != nil {
			close(l.refreshDone)
		}
	}()
	if l == nil || l.cache == nil {
		return
	}
	ticker := time.NewTicker(openAIWSIngressLeaseRefreshInterval)
	defer ticker.Stop()
	lastConfirmedAt := time.Now()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-l.stopCh:
			return
		case <-ticker.C:
			var lost bool
			lastConfirmedAt, lost = l.refresh(lastConfirmedAt)
			if lost {
				l.cancel(ErrOpenAIWSIngressLeaseLost)
				return
			}
		}
	}
}

// refresh confirms the lease is still owned. A missing member is an immediate
// lease loss; transient Redis errors are tolerated only for one full lease TTL.
func (l *OpenAIWSIngressLease) refresh(lastConfirmedAt time.Time) (time.Time, bool) {
	refreshCtx, refreshCancel := context.WithTimeout(context.Background(), openAIWSIngressLeaseOperationTO)
	owned, err := l.cache.RefreshOpenAIWSIngressLease(refreshCtx, l.apiKeyID, l.leaseID)
	refreshCancel()
	if err == nil && owned {
		return time.Now(), false
	}
	if err == nil {
		err = ErrOpenAIWSIngressLeaseLost
	}
	elapsed := time.Since(lastConfirmedAt)
	logger.L().Warn("openai_ws_ingress_lease_refresh_failed",
		zap.Int64("api_key_id", l.apiKeyID),
		zap.Duration("unconfirmed_for", elapsed),
		zap.Error(err),
	)
	if errors.Is(err, ErrOpenAIWSIngressLeaseLost) || elapsed >= openAIWSIngressLeaseTTL {
		logger.L().Error("openai_ws_ingress_lease_lost",
			zap.Int64("api_key_id", l.apiKeyID),
			zap.Duration("unconfirmed_for", elapsed),
			zap.Error(err),
		)
		return lastConfirmedAt, true
	}
	return lastConfirmedAt, false
}

var (
	requestIDPrefix  = initRequestIDPrefix()
	requestIDCounter atomic.Uint64
)

func initRequestIDPrefix() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err == nil {
		return "r" + strconv.FormatUint(binary.BigEndian.Uint64(b), 36)
	}
	fallback := uint64(time.Now().UnixNano()) ^ (uint64(os.Getpid()) << 16)
	return "r" + strconv.FormatUint(fallback, 36)
}

func RequestIDPrefix() string {
	return requestIDPrefix
}

func generateRequestID() string {
	seq := requestIDCounter.Add(1)
	return requestIDPrefix + "-" + strconv.FormatUint(seq, 36)
}

func (s *ConcurrencyService) CleanupStaleProcessSlots(ctx context.Context) error {
	if s == nil || s.cache == nil {
		return nil
	}
	return s.cache.CleanupStaleProcessSlots(ctx, RequestIDPrefix())
}

const (
	// 默认等待队列额外槽位
	defaultExtraWaitSlots = 20

	defaultAccountLoadBatchCacheTTL = 200 * time.Millisecond
	accountLoadBatchFetchTimeout    = 3 * time.Second
	maxAccountLoadBatchCacheEntries = 256
	apiKeyConcurrencyFetchTimeout   = 3 * time.Second
	apiKeySlotTrackTimeout          = 2 * time.Second
)

// AccountCapSnapshot holds the authoritative live SQL capacity and optional shadow parent
// relationship for an account so Central gateway acquisitions enforce the exact same
// child+parent cap contract as Edge permits.
type AccountCapSnapshot struct {
	MaxConcurrency       int
	Active               bool
	ParentAccountID      int64
	ParentMaxConcurrency int
	ParentActive         bool
}

// AccountCapValidator returns the authoritative live SQL snapshot for accountID
// to close selection->Redis TOCTOU races and enforce shadow-parent capacity across ALL
// Central gateway acquisition paths.
type AccountCapValidator func(ctx context.Context, accountID int64) (AccountCapSnapshot, error)

// RenewableAccountSlotCache allows ConcurrencyService to periodically refresh active
// regular child (and shadow-parent) Redis slot timestamps while a request is still running
// so long-running upstream calls never lose capacity when slotTTLMinutes < upstream wait.
type RenewableAccountSlotCache interface {
	AccountSlotTTLSeconds() int
	RefreshAccountSlot(ctx context.Context, accountID int64, parentAccountID int64, requestID string) (bool, error)
}

// LookupAccountCapSnapshot returns the authoritative SQL capacity + shadow-parent snapshot
// for accountID when a validator is wired. Returns (snap, true, nil) when validated,
// (zero, false, nil) when no validator is configured.
func (s *ConcurrencyService) LookupAccountCapSnapshot(ctx context.Context, accountID int64) (AccountCapSnapshot, bool, error) {
	if s == nil || s.accountCapValidator == nil || accountID <= 0 {
		return AccountCapSnapshot{}, false, nil
	}
	snap, err := s.accountCapValidator(ctx, accountID)
	return snap, true, err
}

// ShadowAccountConcurrencyCache atomically reserves and releases a slot across both a
// shadow account and its credential-owning parent account in the shared Redis namespace.
type ShadowAccountConcurrencyCache interface {
	AcquireAccountSlotWithParent(ctx context.Context, accountID int64, maxConcurrency int, parentAccountID int64, parentMaxConcurrency int, requestID string) (bool, error)
	ReleaseAccountSlotWithParent(ctx context.Context, accountID int64, parentAccountID int64, requestID string) error
}

// ConcurrencyService 管理账号和用户的并发限制。
type ConcurrencyService struct {
	cache               ConcurrencyCache
	rpmCache            RPMCache
	accountCapValidator AccountCapValidator

	accountLoadCacheTTL atomic.Int64
	accountLoadCacheMu  sync.RWMutex
	accountLoadCache    map[string]cachedAccountLoadBatch
	accountLoadGroup    singleflight.Group
}

type cachedAccountLoadBatch struct {
	loadMap   map[int64]*AccountLoadInfo
	expiresAt time.Time
}

// NewConcurrencyService 创建并发控制服务。
func NewConcurrencyService(cache ConcurrencyCache) *ConcurrencyService {
	svc := &ConcurrencyService{
		cache:            cache,
		accountLoadCache: make(map[string]cachedAccountLoadBatch),
	}
	svc.SetAccountLoadBatchCacheTTL(defaultAccountLoadBatchCacheTTL)
	return svc
}

// SetRPMCache enables hard per-account RPM admission. It is kept separate from
// the constructor so existing isolated concurrency tests and call sites remain
// lightweight.
func (s *ConcurrencyService) SetRPMCache(cache RPMCache) {
	if s != nil {
		s.rpmCache = cache
	}
}

// SetAccountCapValidator installs an authoritative post-acquire SQL cap validator
// so a Web-side account concurrency shrink or disable acknowledged between selection
// and Redis slot acquisition cannot admit over-cap work on any gateway path.
func (s *ConcurrencyService) SetAccountCapValidator(fn AccountCapValidator) {
	if s != nil {
		s.accountCapValidator = fn
	}
}

// AcquireOpenAIWSIngressLease atomically reserves one live ingress connection
// for an API key. A non-positive limit explicitly disables this protection.
func (s *ConcurrencyService) AcquireOpenAIWSIngressLease(ctx context.Context, apiKeyID int64, maxConnections int) (*OpenAIWSIngressLease, bool, error) {
	if maxConnections <= 0 {
		return nil, true, nil
	}
	if s == nil || s.cache == nil || apiKeyID <= 0 {
		return nil, false, errors.New("openai websocket ingress lease cache is unavailable")
	}
	cache, ok := s.cache.(OpenAIWSIngressLeaseCache)
	if !ok {
		return nil, false, errors.New("openai websocket ingress lease cache is unsupported")
	}
	leaseID := generateRequestID()
	baseCtx := context.Background()
	if ctx != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	acquireCtx, acquireCancel := context.WithTimeout(baseCtx, openAIWSIngressLeaseOperationTO)
	acquired, err := cache.AcquireOpenAIWSIngressLease(acquireCtx, apiKeyID, maxConnections, leaseID)
	acquireCancel()
	if err != nil || !acquired {
		return nil, acquired, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	leaseCtx, leaseCancel := context.WithCancelCause(ctx)
	lease := &OpenAIWSIngressLease{
		ctx:         leaseCtx,
		cancel:      leaseCancel,
		cache:       cache,
		apiKeyID:    apiKeyID,
		leaseID:     leaseID,
		stopCh:      make(chan struct{}),
		refreshDone: make(chan struct{}),
	}
	go lease.refreshLoop()
	return lease, true, nil
}

// SetAccountLoadBatchCacheTTL 设置账号负载批量读取的极短 TTL 缓存；非正数表示禁用缓存。
func (s *ConcurrencyService) SetAccountLoadBatchCacheTTL(ttl time.Duration) {
	if s == nil {
		return
	}
	s.accountLoadCacheTTL.Store(int64(ttl))
	if ttl <= 0 {
		s.accountLoadCacheMu.Lock()
		s.accountLoadCache = make(map[string]cachedAccountLoadBatch)
		s.accountLoadCacheMu.Unlock()
	}
}

type AcquireBlockReason uint8

const (
	AcquireBlockNone AcquireBlockReason = iota
	AcquireBlockConcurrency
	AcquireBlockRPM
)

// ErrAccountSlotLost is reported via AcquireResult.SlotCtx and any registered
// request-level AccountSlotLossCanceler when Redis reports definite slot ownership
// loss or stays unreachable past the last confirmed slot TTL deadline.
// Aliased to pkghttputil.ErrAccountSlotLost so NewUpstreamAttemptContext aborts the
// active upstream HTTP transport immediately instead of entering the 180s billing drain.
var ErrAccountSlotLost = pkghttputil.ErrAccountSlotLost

// accountSlotRenewTimingOverride allows tests to configure sub-second renewal interval
// and safeTTL deterministically without altering production behavior.
var accountSlotRenewTimingOverride func(ttlSec int) (interval, safeTTL time.Duration)

type accountSlotLossCancelerKey struct{}

// WithAccountSlotLossCanceler attaches a request-scoped cancel callback to ctx so
// ConcurrencyService.AcquireAccountSlot automatically aborts the running upstream
// request if its regular child/parent Redis slot loses ownership or expires unconfirmed.
func WithAccountSlotLossCanceler(ctx context.Context, cancel context.CancelCauseFunc) context.Context {
	if ctx == nil || cancel == nil {
		return ctx
	}
	return context.WithValue(ctx, accountSlotLossCancelerKey{}, cancel)
}

func accountSlotLossCancelerFromContext(ctx context.Context) context.CancelCauseFunc {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(accountSlotLossCancelerKey{}).(context.CancelCauseFunc)
	return fn
}

// AcquireResult represents the result of acquiring account request capacity.
type AcquireResult struct {
	Acquired    bool
	ReleaseFunc func()          // Must be called when done (typically via defer)
	SlotCtx     context.Context // Cancelled with ErrAccountSlotLost if active slot ownership is lost or expires unconfirmed
	BlockReason AcquireBlockReason
}

func (r *AcquireResult) BlockedByRPM() bool {
	return r != nil && !r.Acquired && r.BlockReason == AcquireBlockRPM
}

type AccountWithConcurrency struct {
	ID             int64
	MaxConcurrency int
}

type UserWithConcurrency struct {
	ID             int64
	MaxConcurrency int
}

type AccountLoadInfo struct {
	AccountID          int64
	CurrentConcurrency int
	WaitingCount       int
	LoadRate           int // 0-100+ (percent)
}

type UserLoadInfo struct {
	UserID             int64
	CurrentConcurrency int
	WaitingCount       int
	LoadRate           int // 0-100+ (percent)
}

// AcquireAccountSlot attempts to acquire a concurrency slot for an account.
// If the account is at max concurrency, it waits until a slot is available or timeout.
// Returns a release function that MUST be called when the request completes.
func (s *ConcurrencyService) AcquireAccountSlot(ctx context.Context, accountID int64, maxConcurrency int) (*AcquireResult, error) {
	// Fail-closed safety floor: accounts must never run with unlimited concurrency.
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	if s == nil || s.cache == nil {
		return nil, errors.New("concurrency cache is unavailable")
	}

	effectiveCap := maxConcurrency
	var parentID int64
	var parentCap int
	if s.accountCapValidator != nil {
		snap, vErr := s.accountCapValidator(ctx, accountID)
		if vErr != nil || !snap.Active || snap.MaxConcurrency <= 0 {
			return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
		}
		if snap.MaxConcurrency < effectiveCap {
			effectiveCap = snap.MaxConcurrency
		}
		if snap.ParentAccountID > 0 && snap.ParentAccountID != accountID {
			if !snap.ParentActive || snap.ParentMaxConcurrency <= 0 {
				return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
			}
			parentID = snap.ParentAccountID
			parentCap = snap.ParentMaxConcurrency
		}
	}

	// Generate unique request ID for this slot
	requestID := generateRequestID()
	acquireStart := time.Now()

	var acquired bool
	var err error
	if parentID > 0 {
		shadowCache, ok := s.cache.(ShadowAccountConcurrencyCache)
		if !ok {
			return nil, errors.New("shadow parent concurrency cache is unavailable")
		}
		acquired, err = shadowCache.AcquireAccountSlotWithParent(ctx, accountID, effectiveCap, parentID, parentCap, requestID)
	} else {
		acquired, err = s.cache.AcquireAccountSlot(ctx, accountID, effectiveCap, requestID)
	}
	if err != nil {
		return nil, err
	}

	if acquired {
		stopRenew := make(chan struct{})
		var released atomic.Bool
		var releaseOnce sync.Once
		var deadlineMu sync.Mutex
		var deadlineTimer *time.Timer
		// When the request carries an UpstreamSlotFence, decouple SlotCtx from raw client
		// cancellation so Redis slot renewal CONTINUES throughout any post-disconnect
		// upstream HTTP billing drain (up to 180s even with a 60s slot TTL) until the
		// fence executes releaseFn() or ownership loss/watchdog fires signalLoss()!
		slotFence := pkghttputil.UpstreamSlotFenceFromContext(ctx)
		slotParent := ctx
		if slotFence != nil {
			slotParent = context.WithoutCancel(ctx)
		}
		slotCtx, cancelSlot := context.WithCancelCause(slotParent)
		reqLossCancel := accountSlotLossCancelerFromContext(ctx)
		releaseRedis := func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if parentID > 0 {
				if shadowCache, ok := s.cache.(ShadowAccountConcurrencyCache); ok {
					if err := shadowCache.ReleaseAccountSlotWithParent(bgCtx, accountID, parentID, requestID); err != nil {
						logger.LegacyPrintf("service.concurrency", "Warning: failed to release shadow+parent slot for %d/%d (req=%s): %v", accountID, parentID, requestID, err)
					}
					return
				}
			}
			if err := s.cache.ReleaseAccountSlot(bgCtx, accountID, requestID); err != nil {
				logger.LegacyPrintf("service.concurrency", "Warning: failed to release account slot for %d (req=%s): %v", accountID, requestID, err)
			}
		}
		releaseFn := func() {
			releaseOnce.Do(func() {
				released.Store(true)
				close(stopRenew)
				deadlineMu.Lock()
				if deadlineTimer != nil {
					deadlineTimer.Stop()
				}
				deadlineMu.Unlock()
				releaseRedis()
				cancelSlot(nil)
			})
		}
		if s.accountCapValidator != nil {
			fresh, vErr := s.accountCapValidator(ctx, accountID)
			if vErr != nil || !fresh.Active || fresh.MaxConcurrency <= 0 {
				releaseFn()
				return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
			}
			freshParentID := fresh.ParentAccountID
			if freshParentID == accountID || freshParentID < 0 {
				freshParentID = 0
			}
			if freshParentID != parentID {
				releaseFn()
				return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
			}
			if fresh.MaxConcurrency < effectiveCap {
				cur, cErr := s.cache.GetAccountConcurrency(ctx, accountID)
				if cErr != nil || cur > fresh.MaxConcurrency {
					releaseFn()
					return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
				}
			}
			if parentID > 0 {
				if !fresh.ParentActive || fresh.ParentMaxConcurrency <= 0 {
					releaseFn()
					return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
				}
				if fresh.ParentMaxConcurrency < parentCap {
					pCur, pErr := s.cache.GetAccountConcurrency(ctx, parentID)
					if pErr != nil || pCur > fresh.ParentMaxConcurrency {
						releaseFn()
						return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
					}
				}
			}
		}
		// Keep active regular child (+ shadow parent) slots fresh while the request is running,
		// AND fail closed by cancelling SlotCtx (+ any registered request canceler) on definite
		// ownership loss or when repeated Redis errors reach the last confirmed lease deadline!
		if renewer, ok := s.cache.(RenewableAccountSlotCache); ok {
			if ttlSec := renewer.AccountSlotTTLSeconds(); ttlSec > 0 {
				var interval, safeTTL time.Duration
				if accountSlotRenewTimingOverride != nil {
					interval, safeTTL = accountSlotRenewTimingOverride(ttlSec)
				} else {
					safeTTL = time.Duration(max(ttlSec-2, 1)) * time.Second
					interval = time.Duration(max(ttlSec/3, 1)) * time.Second
					if interval > safeTTL/2 && safeTTL >= 2*time.Second {
						interval = safeTTL / 2
					}
					if interval < 200*time.Millisecond {
						interval = 200 * time.Millisecond
					}
				}
				signalLoss := func() {
					if released.Load() {
						return
					}
					cancelSlot(ErrAccountSlotLost)
					if slotFence != nil {
						slotFence.SignalSlotLoss()
					}
					if reqLossCancel != nil {
						reqLossCancel(ErrAccountSlotLost)
					}
				}
				// Independent deadline watchdog: runs via time.AfterFunc outside the renewal
				// I/O goroutine so a blocking Redis socket read inside RefreshAccountSlot can
				// NEVER delay or suppress safeTTL enforcement!
				deadline := acquireStart.Add(safeTTL)
				var onDeadline func()
				onDeadline = func() {
					deadlineMu.Lock()
					if released.Load() {
						deadlineMu.Unlock()
						return
					}
					rem := time.Until(deadline)
					if rem > 0 {
						deadlineTimer = time.AfterFunc(rem, onDeadline)
						deadlineMu.Unlock()
						return
					}
					deadlineMu.Unlock()
					signalLoss()
				}
				deadlineMu.Lock()
				initialWait := time.Until(deadline)
				if initialWait <= 0 {
					deadlineMu.Unlock()
					// Post-acquisition validation already consumed the entire safeTTL budget:
					// fail closed synchronously rather than publishing an expired acquisition!
					releaseFn()
					return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
				}
				if !released.Load() {
					deadlineTimer = time.AfterFunc(initialWait, onDeadline)
				}
				deadlineMu.Unlock()

				go func() {
					ticker := time.NewTicker(interval)
					defer ticker.Stop()
					for {
						select {
						case <-stopRenew:
							return
						case <-slotCtx.Done():
							return
						case <-ticker.C:
							deadlineMu.Lock()
							rem := time.Until(deadline)
							deadlineMu.Unlock()
							if rem <= 0 {
								signalLoss()
								return
							}
							refreshStart := time.Now()
							rTimeout := 3 * time.Second
							if rem < rTimeout {
								rTimeout = rem
							}
							rCtx, rCancel := context.WithTimeout(context.Background(), rTimeout)
							owned, rErr := renewer.RefreshAccountSlot(rCtx, accountID, parentID, requestID)
							rCancel()
							if released.Load() || slotCtx.Err() != nil {
								return
							}
							if rErr == nil && owned {
								deadlineMu.Lock()
								if !released.Load() {
									nextDeadline := refreshStart.Add(safeTTL)
									if nextDeadline.After(deadline) {
										deadline = nextDeadline
									}
								}
								deadlineMu.Unlock()
							} else if rErr == nil && !owned {
								signalLoss()
								return
							}
						}
					}
				}()
			}
		}
		return &AcquireResult{
			Acquired:    true,
			ReleaseFunc: releaseFn,
			SlotCtx:     slotCtx,
		}, nil
	}

	return &AcquireResult{
		Acquired:    false,
		ReleaseFunc: nil,
		BlockReason: AcquireBlockConcurrency,
	}, nil
}

// AcquireAccountCapacity acquires the concurrency slot and, when maxRPM is
// configured, atomically reserves one request in the current minute. If the
// RPM cap is full the just-acquired concurrency slot is released immediately.
// RPM reservations are intentionally not released: they represent request
// admission for the current minute rather than live concurrency.
func (s *ConcurrencyService) AcquireAccountCapacity(ctx context.Context, accountID int64, maxConcurrency, maxRPM int) (*AcquireResult, error) {
	result, err := s.AcquireAccountSlot(ctx, accountID, maxConcurrency)
	if err != nil || result == nil || !result.Acquired || maxRPM <= 0 {
		return result, err
	}
	if s.rpmCache == nil {
		result.ReleaseFunc()
		return nil, errors.New("hard rpm admission cache is unavailable")
	}

	_, reserved, err := s.rpmCache.ReserveRPM(ctx, accountID, maxRPM)
	if err != nil {
		result.ReleaseFunc()
		return nil, err
	}
	if !reserved {
		result.ReleaseFunc()
		return &AcquireResult{Acquired: false, BlockReason: AcquireBlockRPM}, nil
	}
	return result, nil
}

// AcquireUserSlot attempts to acquire a concurrency slot for a user.
// If the user is at max concurrency, it waits until a slot is available or timeout.
// Returns a release function that MUST be called when the request completes.
func (s *ConcurrencyService) AcquireUserSlot(ctx context.Context, userID int64, maxConcurrency int) (*AcquireResult, error) {
	// If maxConcurrency is 0 or negative, no limit
	if maxConcurrency <= 0 {
		return &AcquireResult{
			Acquired:    true,
			ReleaseFunc: func() {}, // no-op
		}, nil
	}

	// Generate unique request ID for this slot
	requestID := generateRequestID()

	acquired, err := s.cache.AcquireUserSlot(ctx, userID, maxConcurrency, requestID)
	if err != nil {
		return nil, err
	}

	if acquired {
		return &AcquireResult{
			Acquired: true,
			ReleaseFunc: func() {
				bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := s.cache.ReleaseUserSlot(bgCtx, userID, requestID); err != nil {
					logger.LegacyPrintf("service.concurrency", "Warning: failed to release user slot for %d (req=%s): %v", userID, requestID, err)
				}
			},
		}, nil
	}

	return &AcquireResult{
		Acquired:    false,
		ReleaseFunc: nil,
	}, nil
}

// TrackAPIKeySlot records one active request slot for an API key without
// applying key-level concurrency limits. It is fail-open: Redis errors are
// logged and return a no-op release function.
func (s *ConcurrencyService) TrackAPIKeySlot(ctx context.Context, apiKeyID int64) func() {
	if s == nil || s.cache == nil || apiKeyID <= 0 {
		return func() {}
	}
	cache, ok := s.cache.(APIKeyConcurrencyCache)
	if !ok {
		return func() {}
	}

	requestID := generateRequestID()
	baseCtx := context.Background()
	if ctx != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	trackCtx, cancel := context.WithTimeout(baseCtx, apiKeySlotTrackTimeout)
	err := cache.TrackAPIKeySlot(trackCtx, apiKeyID, requestID)
	cancel()
	if err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: failed to track api key slot for %d (req=%s): %v", apiKeyID, requestID, err)
		return func() {}
	}

	return func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := cache.ReleaseAPIKeySlot(bgCtx, apiKeyID, requestID); err != nil {
			logger.LegacyPrintf("service.concurrency", "Warning: failed to release api key slot for %d (req=%s): %v", apiKeyID, requestID, err)
		}
	}
}

// GetAPIKeyConcurrencyBatch gets real-time active request counts for API keys.
// Stats are best-effort: missing Redis support or Redis errors return zeroes.
func (s *ConcurrencyService) GetAPIKeyConcurrencyBatch(ctx context.Context, apiKeyIDs []int64) (map[int64]int, error) {
	result := zeroAPIKeyConcurrencyMap(apiKeyIDs)
	if len(apiKeyIDs) == 0 {
		return result, nil
	}
	if s == nil || s.cache == nil {
		return result, nil
	}
	cache, ok := s.cache.(APIKeyConcurrencyCache)
	if !ok {
		return result, nil
	}

	redisCtx, cancel := context.WithTimeout(context.Background(), apiKeyConcurrencyFetchTimeout)
	defer cancel()

	counts, err := cache.GetAPIKeyConcurrencyBatch(redisCtx, apiKeyIDs)
	if err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: get api key concurrency batch failed: %v", err)
		return result, nil
	}
	for _, apiKeyID := range apiKeyIDs {
		result[apiKeyID] = counts[apiKeyID]
	}
	return result, nil
}

func zeroAPIKeyConcurrencyMap(apiKeyIDs []int64) map[int64]int {
	result := make(map[int64]int, len(apiKeyIDs))
	for _, apiKeyID := range apiKeyIDs {
		result[apiKeyID] = 0
	}
	return result
}

// TrackProxySlot records one active request slot for a proxy without
// applying proxy-level concurrency limits. It is fail-open: Redis errors are
// logged and return a no-op release function.
func (s *ConcurrencyService) TrackProxySlot(ctx context.Context, proxyID int64) func() {
	if s == nil || s.cache == nil || proxyID <= 0 {
		return func() {}
	}
	cache, ok := s.cache.(ProxyConcurrencyCache)
	if !ok {
		return func() {}
	}

	requestID := generateRequestID()
	baseCtx := context.Background()
	if ctx != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	trackCtx, cancel := context.WithTimeout(baseCtx, apiKeySlotTrackTimeout)
	err := cache.TrackProxySlot(trackCtx, proxyID, requestID)
	cancel()
	if err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: failed to track proxy slot for %d (req=%s): %v", proxyID, requestID, err)
		return func() {}
	}

	return func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := cache.ReleaseProxySlot(bgCtx, proxyID, requestID); err != nil {
			logger.LegacyPrintf("service.concurrency", "Warning: failed to release proxy slot for %d (req=%s): %v", proxyID, requestID, err)
		}
	}
}

// AcquireProxyCapacity tracks every proxied request and enforces optional
// proxy-level concurrency/RPM caps. Zero limits keep tracking enabled without
// restricting traffic.
func (s *ConcurrencyService) AcquireProxyCapacity(ctx context.Context, proxyID int64, maxConcurrency, maxRPM int) (*AcquireResult, error) {
	if maxConcurrency <= 0 && maxRPM <= 0 {
		return &AcquireResult{Acquired: true, ReleaseFunc: s.TrackProxySlot(ctx, proxyID)}, nil
	}
	if s == nil || s.cache == nil || proxyID <= 0 {
		return nil, errors.New("proxy capacity cache is unavailable")
	}
	cache, ok := s.cache.(ProxyConcurrencyCache)
	if !ok {
		return nil, errors.New("proxy capacity cache is unsupported")
	}

	requestID := generateRequestID()
	var err error
	if maxConcurrency > 0 {
		capacityCache, supported := s.cache.(ProxyCapacityCache)
		if !supported {
			return nil, errors.New("proxy concurrency admission is unsupported")
		}
		var acquired bool
		acquired, err = capacityCache.AcquireProxySlot(ctx, proxyID, maxConcurrency, requestID)
		if err != nil {
			return nil, err
		}
		if !acquired {
			return &AcquireResult{Acquired: false, BlockReason: AcquireBlockConcurrency}, nil
		}
	} else if err = cache.TrackProxySlot(ctx, proxyID, requestID); err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: failed to track proxy slot for %d (req=%s): %v", proxyID, requestID, err)
	}

	release := func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := cache.ReleaseProxySlot(bgCtx, proxyID, requestID); err != nil {
			logger.LegacyPrintf("service.concurrency", "Warning: failed to release proxy slot for %d (req=%s): %v", proxyID, requestID, err)
		}
	}
	if maxRPM <= 0 {
		return &AcquireResult{Acquired: true, ReleaseFunc: release}, nil
	}
	rpmCache, supported := s.rpmCache.(ProxyRPMCache)
	if !supported {
		release()
		return nil, errors.New("proxy rpm admission cache is unavailable")
	}
	_, reserved, err := rpmCache.ReserveProxyRPM(ctx, proxyID, maxRPM)
	if err != nil {
		release()
		return nil, err
	}
	if !reserved {
		release()
		return &AcquireResult{Acquired: false, BlockReason: AcquireBlockRPM}, nil
	}
	return &AcquireResult{Acquired: true, ReleaseFunc: release}, nil
}

func (s *ConcurrencyService) GetProxyRPMBatch(ctx context.Context, proxyIDs []int64) (map[int64]int, error) {
	result := make(map[int64]int, len(proxyIDs))
	for _, id := range proxyIDs {
		result[id] = 0
	}
	if len(proxyIDs) == 0 || s == nil || s.rpmCache == nil {
		return result, nil
	}
	cache, ok := s.rpmCache.(ProxyRPMCache)
	if !ok {
		return result, nil
	}
	counts, err := cache.GetProxyRPMBatch(ctx, proxyIDs)
	if err != nil {
		return result, err
	}
	for _, id := range proxyIDs {
		result[id] = counts[id]
	}
	return result, nil
}

// GetProxyConcurrencyBatch gets real-time active request counts for proxies.
// Stats are best-effort: missing Redis support or Redis errors return zeroes.
func (s *ConcurrencyService) GetProxyConcurrencyBatch(ctx context.Context, proxyIDs []int64) (map[int64]int, error) {
	result := zeroProxyConcurrencyMap(proxyIDs)
	if len(proxyIDs) == 0 {
		return result, nil
	}
	if s == nil || s.cache == nil {
		return result, nil
	}
	cache, ok := s.cache.(ProxyConcurrencyCache)
	if !ok {
		return result, nil
	}

	redisCtx, cancel := context.WithTimeout(context.Background(), apiKeyConcurrencyFetchTimeout)
	defer cancel()

	counts, err := cache.GetProxyConcurrencyBatch(redisCtx, proxyIDs)
	if err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: get proxy concurrency batch failed: %v", err)
		return result, nil
	}
	for _, proxyID := range proxyIDs {
		result[proxyID] = counts[proxyID]
	}
	return result, nil
}

func zeroProxyConcurrencyMap(proxyIDs []int64) map[int64]int {
	result := make(map[int64]int, len(proxyIDs))
	for _, proxyID := range proxyIDs {
		result[proxyID] = 0
	}
	return result
}

// ProxyWithCapacity describes a proxy's configured concurrency and RPM limits for batch load checks.
type ProxyWithCapacity struct {
	ID             int64
	MaxConcurrency int
	MaxRPM         int
}

// ProxyLoadInfo reports real-time occupancy and saturation status for a landing proxy.
type ProxyLoadInfo struct {
	ProxyID            int64
	CurrentConcurrency int
	CurrentRPM         int
	MaxConcurrency     int
	MaxRPM             int
	Saturated          bool
	HeadroomRatio      float64 // 0.0 (saturated) .. 1.0 (idle/uncapped)
}

// GetProxiesLoadBatch batch-fetches live concurrency and RPM for a set of proxies
// and computes saturation + headroom ratio for Tier 0 pre-filtering and Tier 3 scoring.
func (s *ConcurrencyService) GetProxiesLoadBatch(ctx context.Context, proxies []ProxyWithCapacity) (map[int64]*ProxyLoadInfo, error) {
	out := make(map[int64]*ProxyLoadInfo, len(proxies))
	if len(proxies) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(proxies))
	seen := make(map[int64]struct{}, len(proxies))
	for _, p := range proxies {
		if p.ID <= 0 {
			continue
		}
		if _, ok := seen[p.ID]; ok {
			continue
		}
		seen[p.ID] = struct{}{}
		ids = append(ids, p.ID)
	}
	ccMap, _ := s.GetProxyConcurrencyBatch(ctx, ids)
	rpmMap, _ := s.GetProxyRPMBatch(ctx, ids)

	for _, p := range proxies {
		if p.ID <= 0 {
			continue
		}
		curCC := ccMap[p.ID]
		curRPM := rpmMap[p.ID]
		saturated := false
		headroom := 1.0

		if p.MaxConcurrency > 0 {
			if curCC >= p.MaxConcurrency {
				saturated = true
				headroom = 0
			} else {
				r := 1.0 - float64(curCC)/float64(p.MaxConcurrency)
				if r < headroom {
					headroom = r
				}
			}
		}
		if p.MaxRPM > 0 {
			if curRPM >= p.MaxRPM {
				saturated = true
				headroom = 0
			} else {
				r := 1.0 - float64(curRPM)/float64(p.MaxRPM)
				if r < headroom {
					headroom = r
				}
			}
		}
		if headroom < 0 {
			headroom = 0
		}
		out[p.ID] = &ProxyLoadInfo{
			ProxyID:            p.ID,
			CurrentConcurrency: curCC,
			CurrentRPM:         curRPM,
			MaxConcurrency:     p.MaxConcurrency,
			MaxRPM:             p.MaxRPM,
			Saturated:          saturated,
			HeadroomRatio:      headroom,
		}
	}
	return out, nil
}

// ============================================
// Wait Queue Count Methods
// ============================================

// IncrementWaitCount attempts to increment the wait queue counter for a user.
// Returns true if successful, false if the wait queue is full.
// maxWait should be user.Concurrency + defaultExtraWaitSlots
func (s *ConcurrencyService) IncrementWaitCount(ctx context.Context, userID int64, maxWait int) (bool, error) {
	if s.cache == nil {
		// Redis not available, allow request
		return true, nil
	}

	result, err := s.cache.IncrementWaitCount(ctx, userID, maxWait)
	if err != nil {
		// On error, allow the request to proceed (fail open)
		logger.LegacyPrintf("service.concurrency", "Warning: increment wait count failed for user %d: %v", userID, err)
		return true, nil
	}
	return result, nil
}

// DecrementWaitCount decrements the wait queue counter for a user.
// Should be called when a request completes or exits the wait queue.
func (s *ConcurrencyService) DecrementWaitCount(ctx context.Context, userID int64) {
	if s.cache == nil {
		return
	}

	// Use background context to ensure decrement even if original context is cancelled
	bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.cache.DecrementWaitCount(bgCtx, userID); err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: decrement wait count failed for user %d: %v", userID, err)
	}
}

// IncrementAccountWaitCount increments the wait queue counter for an account.
func (s *ConcurrencyService) IncrementAccountWaitCount(ctx context.Context, accountID int64, maxWait int) (bool, error) {
	if s.cache == nil {
		return true, nil
	}

	result, err := s.cache.IncrementAccountWaitCount(ctx, accountID, maxWait)
	if err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: increment wait count failed for account %d: %v", accountID, err)
		return true, nil
	}
	return result, nil
}

// DecrementAccountWaitCount decrements the wait queue counter for an account.
func (s *ConcurrencyService) DecrementAccountWaitCount(ctx context.Context, accountID int64) {
	if s.cache == nil {
		return
	}

	bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.cache.DecrementAccountWaitCount(bgCtx, accountID); err != nil {
		logger.LegacyPrintf("service.concurrency", "Warning: decrement wait count failed for account %d: %v", accountID, err)
	}
}

// GetAccountWaitingCount gets current wait queue count for an account.
func (s *ConcurrencyService) GetAccountWaitingCount(ctx context.Context, accountID int64) (int, error) {
	if s.cache == nil {
		return 0, nil
	}
	return s.cache.GetAccountWaitingCount(ctx, accountID)
}

// CalculateMaxWait calculates the maximum wait queue size for a user
// maxWait = userConcurrency + defaultExtraWaitSlots
func CalculateMaxWait(userConcurrency int) int {
	if userConcurrency <= 0 {
		userConcurrency = 1
	}
	return userConcurrency + defaultExtraWaitSlots
}

// GetAccountsLoadBatch 批量获取账号负载信息。
func (s *ConcurrencyService) GetAccountsLoadBatch(ctx context.Context, accounts []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error) {
	return s.getAccountsLoadBatch(ctx, accounts, true)
}

// GetAccountsLoadBatchFresh 绕过极短 TTL 缓存，用于抢槽失败后的实时刷新兜底。
func (s *ConcurrencyService) GetAccountsLoadBatchFresh(ctx context.Context, accounts []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error) {
	return s.getAccountsLoadBatch(ctx, accounts, false)
}

func (s *ConcurrencyService) getAccountsLoadBatch(ctx context.Context, accounts []AccountWithConcurrency, allowCache bool) (map[int64]*AccountLoadInfo, error) {
	if len(accounts) == 0 {
		return map[int64]*AccountLoadInfo{}, nil
	}
	if s.cache == nil {
		return map[int64]*AccountLoadInfo{}, nil
	}

	ttl := time.Duration(s.accountLoadCacheTTL.Load())
	if !allowCache || ttl <= 0 {
		return s.fetchAccountsLoadBatch(ctx, accounts)
	}

	key := accountLoadBatchCacheKey(accounts)
	if cached, ok := s.getCachedAccountLoadBatch(key, time.Now()); ok {
		return cached, nil
	}

	value, err, _ := s.accountLoadGroup.Do(key, func() (any, error) {
		now := time.Now()
		if cached, ok := s.getCachedAccountLoadBatch(key, now); ok {
			return cached, nil
		}
		loadMap, fetchErr := s.fetchAccountsLoadBatch(ctx, accounts)
		if fetchErr != nil {
			return nil, fetchErr
		}
		cached := cloneAccountLoadMap(loadMap)
		s.storeCachedAccountLoadBatch(key, cached, now.Add(ttl))
		return cached, nil
	})
	if err != nil {
		return nil, err
	}
	loadMap, _ := value.(map[int64]*AccountLoadInfo)
	if loadMap == nil {
		return map[int64]*AccountLoadInfo{}, nil
	}
	return loadMap, nil
}

func (s *ConcurrencyService) fetchAccountsLoadBatch(ctx context.Context, accounts []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error) {
	if s.cache == nil {
		return map[int64]*AccountLoadInfo{}, nil
	}
	baseCtx := context.Background()
	if ctx != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	redisCtx, cancel := context.WithTimeout(baseCtx, accountLoadBatchFetchTimeout)
	defer cancel()
	return s.cache.GetAccountsLoadBatch(redisCtx, accounts)
}

func (s *ConcurrencyService) getCachedAccountLoadBatch(key string, now time.Time) (map[int64]*AccountLoadInfo, bool) {
	s.accountLoadCacheMu.RLock()
	cached, ok := s.accountLoadCache[key]
	s.accountLoadCacheMu.RUnlock()
	if !ok {
		return nil, false
	}
	if !now.Before(cached.expiresAt) {
		s.accountLoadCacheMu.Lock()
		if current, exists := s.accountLoadCache[key]; exists && !now.Before(current.expiresAt) {
			delete(s.accountLoadCache, key)
		}
		s.accountLoadCacheMu.Unlock()
		return nil, false
	}
	return cached.loadMap, true
}

func (s *ConcurrencyService) storeCachedAccountLoadBatch(key string, loadMap map[int64]*AccountLoadInfo, expiresAt time.Time) {
	s.accountLoadCacheMu.Lock()
	if s.accountLoadCache == nil {
		s.accountLoadCache = make(map[string]cachedAccountLoadBatch)
	}
	if len(s.accountLoadCache) >= maxAccountLoadBatchCacheEntries {
		now := time.Now()
		for cacheKey, cached := range s.accountLoadCache {
			if !now.Before(cached.expiresAt) {
				delete(s.accountLoadCache, cacheKey)
			}
		}
		for len(s.accountLoadCache) >= maxAccountLoadBatchCacheEntries {
			for cacheKey := range s.accountLoadCache {
				delete(s.accountLoadCache, cacheKey)
				break
			}
		}
	}
	s.accountLoadCache[key] = cachedAccountLoadBatch{
		loadMap:   loadMap,
		expiresAt: expiresAt,
	}
	s.accountLoadCacheMu.Unlock()
}

func accountLoadBatchCacheKey(accounts []AccountWithConcurrency) string {
	hash := sha256.New()
	var buf [16]byte
	for _, account := range accounts {
		binary.LittleEndian.PutUint64(buf[:8], uint64(account.ID))
		binary.LittleEndian.PutUint64(buf[8:], uint64(int64(account.MaxConcurrency)))
		_, _ = hash.Write(buf[:])
	}
	sum := hash.Sum(nil)
	return strconv.Itoa(len(accounts)) + ":" + hex.EncodeToString(sum)
}

func cloneAccountLoadMap(loadMap map[int64]*AccountLoadInfo) map[int64]*AccountLoadInfo {
	if len(loadMap) == 0 {
		return map[int64]*AccountLoadInfo{}
	}
	clone := make(map[int64]*AccountLoadInfo, len(loadMap))
	for accountID, loadInfo := range loadMap {
		if loadInfo == nil {
			clone[accountID] = nil
			continue
		}
		copied := *loadInfo
		clone[accountID] = &copied
	}
	return clone
}

// GetUsersLoadBatch returns load info for multiple users.
func (s *ConcurrencyService) GetUsersLoadBatch(ctx context.Context, users []UserWithConcurrency) (map[int64]*UserLoadInfo, error) {
	if s.cache == nil {
		return map[int64]*UserLoadInfo{}, nil
	}
	return s.cache.GetUsersLoadBatch(ctx, users)
}

// CleanupExpiredAccountSlots removes expired slots for one account (background task).
func (s *ConcurrencyService) CleanupExpiredAccountSlots(ctx context.Context, accountID int64) error {
	if s.cache == nil {
		return nil
	}
	return s.cache.CleanupExpiredAccountSlots(ctx, accountID)
}

// StartSlotCleanupWorker starts a background cleanup worker for expired account slots.
func (s *ConcurrencyService) StartSlotCleanupWorker(_ AccountRepository, interval time.Duration) {
	if s == nil || s.cache == nil || interval <= 0 {
		return
	}

	runCleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.cache.CleanupExpiredAccountSlotKeys(cleanupCtx)
		cancel()
		if err != nil {
			logger.LegacyPrintf("service.concurrency", "Warning: cleanup expired account slots failed: %v", err)
			return
		}
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		runCleanup()
		for range ticker.C {
			runCleanup()
		}
	}()
}

// GetAccountConcurrencyBatch gets current concurrency counts for multiple accounts.
// Uses a detached context with timeout to prevent HTTP request cancellation from
// causing the entire batch to fail (which would show all concurrency as 0).
func (s *ConcurrencyService) GetAccountConcurrencyBatch(ctx context.Context, accountIDs []int64) (map[int64]int, error) {
	if len(accountIDs) == 0 {
		return map[int64]int{}, nil
	}
	if s.cache == nil {
		result := make(map[int64]int, len(accountIDs))
		for _, accountID := range accountIDs {
			result[accountID] = 0
		}
		return result, nil
	}

	// Use a detached context so that a cancelled HTTP request doesn't cause
	// the Redis pipeline to fail and return all-zero concurrency counts.
	redisCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	return s.cache.GetAccountConcurrencyBatch(redisCtx, accountIDs)
}
