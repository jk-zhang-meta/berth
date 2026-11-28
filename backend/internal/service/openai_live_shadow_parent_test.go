package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type shadowLiveTestCache struct {
	ConcurrencyCache
	mu         sync.Mutex
	childLive  map[int64]map[string]struct{}
	parentLive map[int64]map[string]struct{}
	refreshes  int
	releases   int
}

func newShadowLiveTestCache() *shadowLiveTestCache {
	return &shadowLiveTestCache{
		childLive:  make(map[int64]map[string]struct{}),
		parentLive: make(map[int64]map[string]struct{}),
	}
}

func (c *shadowLiveTestCache) AcquireLiveLease(context.Context, int64, int, int64, int, int64, string, bool) (bool, error) {
	return false, nil
}
func (c *shadowLiveTestCache) RefreshLiveLease(context.Context, int64, int64, int64, string) (bool, error) {
	return false, nil
}
func (c *shadowLiveTestCache) ReleaseLiveLease(context.Context, int64, int64, int64, string) error {
	return nil
}

func (c *shadowLiveTestCache) AcquireLiveLeaseWithParent(
	_ context.Context,
	accountID int64,
	accountMax int,
	parentAccountID int64,
	parentAccountMax int,
	_ int64,
	_ int,
	_ int64,
	leaseID string,
	_ bool,
) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.childLive[accountID]) >= accountMax || len(c.parentLive[parentAccountID]) >= parentAccountMax {
		return false, nil
	}
	if c.childLive[accountID] == nil {
		c.childLive[accountID] = make(map[string]struct{})
	}
	if c.parentLive[parentAccountID] == nil {
		c.parentLive[parentAccountID] = make(map[string]struct{})
	}
	c.childLive[accountID][leaseID] = struct{}{}
	c.parentLive[parentAccountID][leaseID] = struct{}{}
	return true, nil
}

func (c *shadowLiveTestCache) RefreshLiveLeaseWithParent(
	_ context.Context,
	accountID, parentAccountID, _, _ int64,
	leaseID string,
) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, okC := c.childLive[accountID][leaseID]
	_, okP := c.parentLive[parentAccountID][leaseID]
	if !okC || !okP {
		return false, nil
	}
	c.refreshes++
	return true, nil
}

func (c *shadowLiveTestCache) ReleaseLiveLeaseWithParent(
	_ context.Context,
	accountID, parentAccountID, _, _ int64,
	leaseID string,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.childLive[accountID], leaseID)
	delete(c.parentLive[parentAccountID], leaseID)
	c.releases++
	return nil
}

// Verifies R7: OpenAI Live shadow calls hold, refresh, and release the PARENT reservation
// throughout the entire Live lifecycle, blocking a sibling shadow call while active.
func TestOpenAILiveShadowParentLeaseHeldRefreshedAndReleased(t *testing.T) {
	cache := newShadowLiveTestCache()
	svc := &OpenAIGatewayService{
		concurrencyService: &ConcurrencyService{cache: cache},
	}

	const (
		parentID = int64(24)
		child1ID = int64(124)
		child2ID = int64(125)
	)
	acquired, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-1", true)
	require.NoError(t, err)
	require.True(t, acquired)

	// Sibling shadow account sharing parentID (cap=1) MUST be rejected while Live call is active!
	siblingAcquired, err := cache.AcquireLiveLeaseWithParent(context.Background(), child2ID, 2, parentID, 1, 1, 5, 10, "lease-2", true)
	require.NoError(t, err)
	require.False(t, siblingAcquired)

	rec := &LiveCallRecord{
		CallID:          "call-shadow-1",
		CallHash:        hashLiveCallID("call-shadow-1"),
		AccountID:       child1ID,
		ParentAccountID: parentID,
		UserID:          1,
		APIKeyID:        10,
		LeaseID:         "lease-1",
		CreatedAt:       time.Now(),
		ExpiresAt:       time.Now().Add(time.Minute),
	}
	require.True(t, svc.refreshLiveLease(rec))
	require.Equal(t, 1, cache.refreshes)

	// Releasing frees BOTH child and parent so sibling can now acquire!
	svc.releaseLiveLease(rec.AccountID, rec.ParentAccountID, rec.UserID, rec.APIKeyID, rec.LeaseID)
	require.Equal(t, 1, cache.releases)
	require.Empty(t, cache.parentLive[parentID])
	require.Empty(t, cache.childLive[child1ID])

	siblingAfter, err := cache.AcquireLiveLeaseWithParent(context.Background(), child2ID, 2, parentID, 1, 1, 5, 10, "lease-2", true)
	require.NoError(t, err)
	require.True(t, siblingAfter)
}
