package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
)

type memEdgePermitCache struct {
	mu    sync.Mutex
	slots map[int64]map[string]time.Time
}

func newMemEdgePermitCache() *memEdgePermitCache {
	return &memEdgePermitCache{slots: make(map[int64]map[string]time.Time)}
}

func (m *memEdgePermitCache) AcquireEdgeAccountPermit(
	_ context.Context,
	accountID int64,
	maxConcurrency int,
	parentAccountID int64,
	parentMaxConcurrency int,
	permitID string,
	_ int,
) (bool, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slots[accountID] == nil {
		m.slots[accountID] = make(map[string]time.Time)
	}
	if _, exists := m.slots[accountID][permitID]; exists {
		return true, len(m.slots[accountID]), nil
	}
	if len(m.slots[accountID]) >= maxConcurrency {
		return false, len(m.slots[accountID]), nil
	}
	if parentAccountID > 0 && parentAccountID != accountID {
		if m.slots[parentAccountID] == nil {
			m.slots[parentAccountID] = make(map[string]time.Time)
		}
		if len(m.slots[parentAccountID]) >= parentMaxConcurrency {
			return false, len(m.slots[accountID]), nil
		}
		m.slots[parentAccountID][permitID] = time.Now()
	}
	m.slots[accountID][permitID] = time.Now()
	return true, len(m.slots[accountID]), nil
}

func (m *memEdgePermitCache) RefreshEdgeAccountPermit(
	_ context.Context,
	accountID int64,
	parentAccountID int64,
	permitID string,
	_ int,
) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.slots[accountID][permitID]; !ok {
		return false, nil
	}
	if parentAccountID > 0 && parentAccountID != accountID {
		if _, ok := m.slots[parentAccountID][permitID]; !ok {
			return false, nil
		}
	}
	return true, nil
}

func (m *memEdgePermitCache) ReleaseEdgeAccountPermit(
	_ context.Context,
	accountID int64,
	parentAccountID int64,
	permitID string,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.slots[accountID], permitID)
	if parentAccountID > 0 && parentAccountID != accountID {
		delete(m.slots[parentAccountID], permitID)
	}
	return nil
}

type fakePermitAccountLookup struct {
	mu       sync.Mutex
	accounts map[int64]*Account
}

func (f *fakePermitAccountLookup) GetAccount(_ context.Context, id int64) (*Account, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	acc, ok := f.accounts[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *acc
	return &cp, nil
}

func TestEdgeAccountPermitLifecycleAndLiveWebConcurrencyEdit(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	zList, err := zoneSvc.ListZones(ctx)
	if err != nil || len(zList) == 0 {
		t.Fatalf("list zones: %v", err)
	}
	var revSeq int64 = 1
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub, priv, edgeproto.KeyIDFromPublicKey(pub))

	hb := time.Now()
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "land-1",
		ZoneID:          zList[2].ID,
		Roles:           []string{EdgeRoleLanding},
		PublicAddr:      "http://1.2.3.4:19443",
		TunnelAddr:      "1.2.3.4:19443",
		ExitCountryCode: "US",
		ExitTimezone:    "America/Chicago",
		ExitLocale:      "en_US.UTF-8",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID:        node.ID,
		GranteeUserID: 1,
		MaxAccounts:   10,
	}); err != nil {
		t.Fatal(err)
	}
	lease, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 1, APIKeyID: 10, WorkSessionID: 1, Platform: PlatformAnthropic,
		AccountID: 26, CageID: 1, CageEpoch: 1, LandingNodeID: node.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	lookup := &fakePermitAccountLookup{accounts: map[int64]*Account{
		26: {ID: 26, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 2, UpdatedAt: now},
	}}
	permits := newMemEdgePermitCache()

	// Acquire 2 permits under concurrency=2 -> both succeed.
	r1, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, "op-1", now)
	if err != nil || !r1.Acquired || r1.CurrentConcurrency != 1 || r1.MaxConcurrency != 2 {
		t.Fatalf("unexpected r1: %+v err=%v", r1, err)
	}
	r2, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, "op-2", now)
	if err != nil || !r2.Acquired || r2.CurrentConcurrency != 2 {
		t.Fatalf("unexpected r2: %+v err=%v", r2, err)
	}
	// Third concurrent operation MUST be rejected (saturated).
	r3, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, "op-3", now)
	if err != nil || r3.Acquired || r3.CurrentConcurrency != 2 {
		t.Fatalf("expected saturation for r3: %+v err=%v", r3, err)
	}

	// Simulate immediate Web UI edit lowering concurrency 2 -> 1 while 2 streams active.
	lookup.mu.Lock()
	lookup.accounts[26].Concurrency = 1
	lookup.accounts[26].UpdatedAt = now.Add(time.Second)
	lookup.mu.Unlock()

	// Release 1 slot (occupancy 2 -> 1): new acquire STILL blocked because cap is now 1!
	if err := ReleaseEdgeAccountPermitForNode(ctx, lookup, permits, node.ID, 26, 0, "op-1"); err != nil {
		t.Fatal(err)
	}
	r4, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, "op-4", now)
	if err != nil || r4.Acquired || r4.MaxConcurrency != 1 || r4.CurrentConcurrency != 1 {
		t.Fatalf("expected cap=1 block for r4: %+v err=%v", r4, err)
	}

	// Refresh active op-2 succeeds; refresh released op-1 returns owned=false!
	owned2, err := RefreshEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, 0, "op-2", now)
	if err != nil || !owned2 {
		t.Fatalf("expected op-2 owned=true, got owned=%v err=%v", owned2, err)
	}
	owned1, err := RefreshEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, 0, "op-1", now)
	if err != nil || owned1 {
		t.Fatalf("expected op-1 owned=false, got owned=%v err=%v", owned1, err)
	}

	// Release second slot -> now op-4 succeeds cleanly under cap=1!
	if err := ReleaseEdgeAccountPermitForNode(ctx, lookup, permits, node.ID, 26, 0, "op-2"); err != nil {
		t.Fatal(err)
	}
	r4After, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, "op-4", now)
	if err != nil || !r4After.Acquired || r4After.CurrentConcurrency != 1 {
		t.Fatalf("expected r4 acquire after drain: %+v err=%v", r4After, err)
	}

	// Verify shadow-account refresh fails closed if lookup fails (never silently drops parent slot!).
	failingLookup := &failingPermitAccountLookup{err: errors.New("db timeout")}
	if owned, rErr := RefreshEdgeAccountPermitForLease(ctx, leaseSvc, failingLookup, permits, node.ID, lease.LeaseID, 26, 99, "op-4", now); !errors.Is(rErr, ErrEdgePermitUnavailable) || owned {
		t.Fatalf("expected ErrEdgePermitUnavailable on lookup error during refresh, got owned=%v err=%v", owned, rErr)
	}

	// Verify post-acquire revalidation rejects and releases slot if cap shrinks concurrently 2 -> 1!
	if err := ReleaseEdgeAccountPermitForNode(ctx, lookup, permits, node.ID, 26, 0, "op-4"); err != nil {
		t.Fatal(err)
	}
	lookup.mu.Lock()
	lookup.accounts[26].Concurrency = 2
	lookup.mu.Unlock()
	rFirst, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, lease.LeaseID, 26, "op-hold", now)
	if err != nil || !rFirst.Acquired {
		t.Fatalf("expected hold acquire: %+v err=%v", rFirst, err)
	}
	shrinkLookup := &shrinkingPermitAccountLookup{
		first:  &Account{ID: 26, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 2, UpdatedAt: now},
		second: &Account{ID: 26, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 1, UpdatedAt: now.Add(2 * time.Second)},
	}
	rRace, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, shrinkLookup, permits, node.ID, lease.LeaseID, 26, "op-race", now)
	if err != nil || rRace.Acquired || rRace.MaxConcurrency != 1 {
		t.Fatalf("expected post-acquire shrink rejection, got %+v err=%v", rRace, err)
	}
	permits.mu.Lock()
	afterCount := len(permits.slots[26])
	permits.mu.Unlock()
	if afterCount != 1 {
		t.Fatalf("expected leaked race slot to be released immediately, remaining=%d", afterCount)
	}
}

type failingPermitAccountLookup struct{ err error }

func (f *failingPermitAccountLookup) GetAccount(_ context.Context, _ int64) (*Account, error) {
	return nil, f.err
}

type shrinkingPermitAccountLookup struct {
	mu     sync.Mutex
	calls  int
	first  *Account
	second *Account
}

func (s *shrinkingPermitAccountLookup) GetAccount(_ context.Context, _ int64) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.calls == 1 {
		cp := *s.first
		return &cp, nil
	}
	cp := *s.second
	return &cp, nil
}

type aimdThrottleOnSecondLookup struct {
	mu          sync.Mutex
	calls       int
	acc         *Account
	throttleAcc int64
	throttleCap int
}

func (l *aimdThrottleOnSecondLookup) GetAccount(_ context.Context, _ int64) (*Account, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if l.calls == 2 {
		DefaultAIMDLimiter().OnThrottle(l.throttleAcc, l.throttleCap)
	}
	cp := *l.acc
	return &cp, nil
}

func TestEdgeAccountPermitRespectsDefaultAIMDLimiter(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	zList, err := zoneSvc.ListZones(ctx)
	if err != nil || len(zList) == 0 {
		t.Fatalf("list zones: %v", err)
	}
	var revSeq int64 = 1
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, edgeproto.KeyIDFromPublicKey(pub))
	hb := time.Now()
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "aimd-land", ZoneID: zList[2].ID, Roles: []string{EdgeRoleLanding},
		PublicAddr: "http://1.2.3.5:19443", TunnelAddr: "1.2.3.5:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID:        node.ID,
		GranteeUserID: 1,
		MaxAccounts:   10,
	}); err != nil {
		t.Fatal(err)
	}

	const accID int64 = 998101
	const parentID int64 = 998102
	const childID int64 = 998103
	const raceAccID int64 = 998104
	t.Cleanup(func() {
		DefaultAIMDLimiter().mu.Lock()
		delete(DefaultAIMDLimiter().states, accID)
		delete(DefaultAIMDLimiter().states, parentID)
		delete(DefaultAIMDLimiter().states, childID)
		delete(DefaultAIMDLimiter().states, raceAccID)
		DefaultAIMDLimiter().mu.Unlock()
	})

	// 1. Pre-acquire check honors AIMD multiplicative decrease (4 -> 2).
	DefaultAIMDLimiter().OnThrottle(accID, 4)
	leaseAcc, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 1, APIKeyID: 10, WorkSessionID: 1, Platform: PlatformAnthropic,
		AccountID: accID, CageID: 1, CageEpoch: 1, LandingNodeID: node.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	pID := parentID
	lookup := &fakePermitAccountLookup{accounts: map[int64]*Account{
		accID:    {ID: accID, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 4, UpdatedAt: now},
		parentID: {ID: parentID, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 4, UpdatedAt: now},
		childID:  {ID: childID, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 4, ParentAccountID: &pID, UpdatedAt: now},
	}}
	permits := newMemEdgePermitCache()

	for i, op := range []string{"a1", "a2"} {
		res, aErr := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, leaseAcc.LeaseID, accID, op, now)
		if aErr != nil || !res.Acquired || res.MaxConcurrency != 2 || res.CurrentConcurrency != i+1 {
			t.Fatalf("expected AIMD cap=2 acquire %s: %+v err=%v", op, res, aErr)
		}
	}
	resBlocked, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, leaseAcc.LeaseID, accID, "a3", now)
	if err != nil || resBlocked.Acquired || resBlocked.MaxConcurrency != 2 {
		t.Fatalf("expected 3rd permit blocked under AIMD cap=2: %+v err=%v", resBlocked, err)
	}

	// 2. Shadow account respects parent's AIMD-throttled cap (4 -> 2 -> 1).
	DefaultAIMDLimiter().OnThrottle(parentID, 4)
	DefaultAIMDLimiter().OnThrottle(parentID, 4) // cLive = 1
	leaseChild, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 1, APIKeyID: 10, WorkSessionID: 2, Platform: PlatformOpenAI,
		AccountID: childID, CageID: 2, CageEpoch: 1, LandingNodeID: node.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	c1, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, leaseChild.LeaseID, childID, "c1", now)
	if err != nil || !c1.Acquired {
		t.Fatalf("expected first child permit under parent AIMD cap=1: %+v err=%v", c1, err)
	}
	c2, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, lookup, permits, node.ID, leaseChild.LeaseID, childID, "c2", now)
	if err != nil || c2.Acquired {
		t.Fatalf("expected second child permit blocked by parent AIMD cap=1: %+v err=%v", c2, err)
	}

	// 3. Post-acquire check detects mid-acquire AIMD throttle (2 -> 1) and releases slot!
	leaseRace, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 1, APIKeyID: 10, WorkSessionID: 3, Platform: PlatformAnthropic,
		AccountID: raceAccID, CageID: 3, CageEpoch: 1, LandingNodeID: node.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	holdLookup := &fakePermitAccountLookup{accounts: map[int64]*Account{
		raceAccID: {ID: raceAccID, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 2, UpdatedAt: now},
	}}
	h1, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, holdLookup, permits, node.ID, leaseRace.LeaseID, raceAccID, "h1", now)
	if err != nil || !h1.Acquired {
		t.Fatalf("expected hold permit: %+v err=%v", h1, err)
	}
	raceLookup := &aimdThrottleOnSecondLookup{
		acc:         &Account{ID: raceAccID, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Concurrency: 2, UpdatedAt: now},
		throttleAcc: raceAccID,
		throttleCap: 2,
	}
	r2, err := AcquireEdgeAccountPermitForLease(ctx, leaseSvc, raceLookup, permits, node.ID, leaseRace.LeaseID, raceAccID, "h2", now)
	if err != nil || r2.Acquired || r2.MaxConcurrency != 1 {
		t.Fatalf("expected post-acquire AIMD throttle rejection with MaxConcurrency=1: %+v err=%v", r2, err)
	}
	permits.mu.Lock()
	rem := len(permits.slots[raceAccID])
	permits.mu.Unlock()
	if rem != 1 {
		t.Fatalf("expected rejected mid-acquire slot to be released immediately, remaining=%d", rem)
	}
}
