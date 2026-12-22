package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"strings"
	"sync"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	dbent "github.com/jk-zhang-meta/berth/ent"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
)

var (
	ErrReservedEdgeInternalHost     = infraerrors.New(http.StatusBadRequest, "PROXY_HOST_RESERVED", "Proxy host in reserved *.edge.internal namespace can only be created via Landing Node grants")
	ErrProxyManagedInUse            = infraerrors.New(http.StatusConflict, "PROXY_MANAGED_IN_USE", "Proxy is backed by an active landing grant or marketplace rental and cannot be deleted directly")
	ErrAccountRentalActive          = infraerrors.New(http.StatusConflict, "ACCOUNT_RENTAL_ACTIVE", "Account has active marketplace rental orders; terminate them in Marketplace first")
	ErrForeignPrivateAccountGroup   = infraerrors.New(http.StatusForbidden, "PRIVATE_GROUP_FORBIDDEN", "Cannot bind an account into another account's managed private Berth group")
	ErrManagedPrivateGroupProtected = infraerrors.Conflict("MANAGED_PRIVATE_GROUP_PROTECTED", "Managed private account groups cannot be deleted, reparented to another platform, or overwritten via copy")
	ErrLandingGrantTerminal         = infraerrors.Conflict("LANDING_GRANT_TERMINAL", "Linked landing grant is in a terminal state and cannot be re-activated")
	ErrLandingGrantStatusManaged    = infraerrors.Conflict("LANDING_GRANT_STATUS_MANAGED", "落地节点授权代理的状态变更请通过「平台落地节点授权」面板撤销或重新发放")
)

func (s *APIKeyService) SetMarketplace(market *MarketplaceService) { s.marketplace = market }

func (s *StewardStore) SetMarketplace(market *MarketplaceService) { s.marketplace = market }

type LandingGrantProxyInfo struct {
	ProxyID   int64
	GrantID   int64
	ExpiresAt *time.Time
}

func (s *StewardStore) HasVerifiedProxyExit(ctx context.Context, proxyID int64) bool {
	if s == nil || s.db == nil || proxyID <= 0 {
		return false
	}
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM proxies
		WHERE id=$1 AND deleted_at IS NULL AND status='active'
		  AND NULLIF(exit_ip,'') IS NOT NULL
		  AND NULLIF(exit_timezone,'') IS NOT NULL
		  AND exit_checked_at IS NOT NULL
	)`, proxyID).Scan(&ok)
	return err == nil && ok
}

// HasActiveLandingGrantProxy reports whether proxyID is a materialized active
// Admin Landing Node grant projection belonging to userID.
func (s *StewardStore) HasActiveLandingGrantProxy(ctx context.Context, proxyID, userID int64) bool {
	if s == nil || s.db == nil || proxyID <= 0 || userID <= 0 {
		return false
	}
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1
		FROM berth_landing_node_grants g
		JOIN proxies p ON p.id = g.proxy_id
		WHERE g.proxy_id = $1
		  AND g.grantee_user_id = $2
		  AND g.status = 'active'
		  AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
		  AND p.deleted_at IS NULL
		  AND p.status = 'active'
		  AND p.source_type = $3
	)`, proxyID, userID, ProxySourceTypeEdgeLandingGrant).Scan(&ok)
	return err == nil && ok
}

// ListActiveLandingGrantProxies returns active materialized landing-grant proxy
// projections usable by userID for binding accounts (with raw exit IP redacted by callers).
func (s *StewardStore) ListActiveLandingGrantProxies(ctx context.Context, userID int64) []LandingGrantProxyInfo {
	if s == nil || s.db == nil || userID <= 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.proxy_id, g.id, g.expires_at
		FROM berth_landing_node_grants g
		JOIN proxies p ON p.id = g.proxy_id
		WHERE g.grantee_user_id = $1
		  AND g.proxy_id IS NOT NULL
		  AND g.status = 'active'
		  AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
		  AND p.deleted_at IS NULL
		  AND p.status = 'active'
		  AND p.source_type = $2
		ORDER BY g.proxy_id
	`, userID, ProxySourceTypeEdgeLandingGrant)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []LandingGrantProxyInfo
	for rows.Next() {
		var item LandingGrantProxyInfo
		var expiresAt sql.NullTime
		if err := rows.Scan(&item.ProxyID, &item.GrantID, &expiresAt); err == nil {
			if expiresAt.Valid {
				t := expiresAt.Time
				item.ExpiresAt = &t
			}
			out = append(out, item)
		}
	}
	return out
}

// IsActiveEdgeLandingGrantProxy reports whether proxyID backs an active Admin
// Landing Node grant (which is a virtual *.edge.internal projection and cannot
// be directly HTTP-probed from Central once >15m have elapsed since approval).
func (s *MarketplaceService) IsActiveEdgeLandingGrantProxy(ctx context.Context, proxyID int64) (bool, error) {
	if s == nil || s.db == nil || proxyID <= 0 {
		return false, nil
	}
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1
		FROM berth_landing_node_grants g
		JOIN proxies p ON p.id = g.proxy_id
		WHERE g.proxy_id = $1
		  AND g.status = 'active'
		  AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
		  AND p.deleted_at IS NULL
		  AND p.status = 'active'
		  AND p.source_type = $2
	)`, proxyID, ProxySourceTypeEdgeLandingGrant).Scan(&ok)
	return ok, err
}

// EdgeLandingProxyBinding reports whether proxyID is a materialized Berth
// `edge_landing_grant` proxy and returns its bound edge_node_id (if present).
func (s *MarketplaceService) EdgeLandingProxyBinding(ctx context.Context, proxyID int64) (bool, int64, error) {
	if s == nil || s.db == nil || proxyID <= 0 {
		return false, 0, nil
	}
	var sourceType string
	var edgeNodeID sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(source_type, ''), edge_node_id
		FROM proxies
		WHERE id = $1 AND deleted_at IS NULL
	`, proxyID).Scan(&sourceType, &edgeNodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, 0, nil
		}
		return false, 0, err
	}
	if sourceType != ProxySourceTypeEdgeLandingGrant {
		return false, 0, nil
	}
	return true, edgeNodeID.Int64, nil
}

// enforceEdgeLandingProxyTransport keeps virtual `*.edge.internal` landing proxy
// transport fields (`protocol`, `host`, `port`, credentials) managed by Berth so
// renaming or editing quota/status in the Web UI can never corrupt edge routing.
// Returns (isManaged, err). Fails closed if the DB binding check errors.
func (s *adminServiceImpl) enforceEdgeLandingProxyTransport(
	ctx context.Context,
	proxy *Proxy,
	origProtocol, origHost string,
	origPort int,
) (bool, error) {
	if proxy == nil {
		return false, nil
	}
	isManaged := IsReservedEdgeInternalHost(origHost)
	var edgeNodeID int64
	if s != nil && s.marketplace != nil && proxy.ID > 0 {
		bound, nid, err := s.marketplace.EdgeLandingProxyBinding(ctx, proxy.ID)
		if err != nil {
			return false, fmt.Errorf("verify edge landing proxy binding: %w", err)
		}
		if bound {
			isManaged = true
			edgeNodeID = nid
		}
	}
	if !isManaged {
		if IsReservedEdgeInternalHost(proxy.Host) {
			return false, ErrReservedEdgeInternalHost
		}
		return false, nil
	}
	proxy.Protocol = "https"
	if edgeNodeID > 0 {
		proxy.Host = EdgeInternalProxyHost(edgeNodeID)
	} else {
		proxy.Host = origHost
	}
	proxy.Port = 443
	if origPort > 0 && edgeNodeID <= 0 {
		proxy.Port = origPort
	}
	if origProtocol != "" && edgeNodeID <= 0 {
		proxy.Protocol = origProtocol
	}
	proxy.Username = ""
	proxy.Password = ""
	proxy.FallbackMode = FallbackModeNone
	proxy.BackupProxyID = nil
	return true, nil
}

// SyncEdgeLandingGrantFromProxyUpdate atomically updates berth_landing_node_grants,
// proxies (editable projection fields), and berth_edge_revocation_state.rev_seq in
// one SQL transaction using node -> grant -> proxy lock order. It forbids status
// transitions (active <-> inactive) and reactivating non-active grants via UpdateProxy,
// and requires max_accounts >= 1 for managed landing proxies.
// Returns (true, nil) when the linked grant and proxy rows were updated atomically.
func (s *MarketplaceService) SyncEdgeLandingGrantFromProxyUpdate(
	ctx context.Context,
	proxy *Proxy,
	hasStatus, hasExpires, hasMaxAccounts, hasMaxRPM, hasMaxConcurrency bool,
) (bool, error) {
	if s == nil || s.db == nil || proxy == nil || proxy.ID <= 0 {
		return false, nil
	}
	if hasMaxAccounts && proxy.MaxAccounts <= 0 {
		return false, infraerrors.BadRequest("PROXY_ACCOUNT_CAPACITY_INVALID", "max_accounts must be >= 1 for edge landing grant proxies")
	}

	var grantID, nodeID int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, node_id
		FROM berth_landing_node_grants
		WHERE proxy_id = $1
		ORDER BY id DESC
		LIMIT 1`, proxy.ID).Scan(&grantID, &nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || isUndefinedTableErr(err) {
			return false, nil
		}
		return false, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	// Strict lock hierarchy matching RevokeGrant: berth_edge_nodes -> berth_landing_node_grants -> proxies.
	var lockedNodeID int64
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM berth_edge_nodes WHERE id = $1 FOR UPDATE`, nodeID).Scan(&lockedNodeID); err != nil {
		return false, err
	}

	var curStatus string
	var curExpires sql.NullTime
	var curMaxAccounts, curMaxRPM, curMaxConc int
	if err := tx.QueryRowContext(ctx, `
		SELECT status, expires_at, max_accounts, max_rpm, max_concurrency
		FROM berth_landing_node_grants
		WHERE id = $1
		FOR UPDATE`, grantID).Scan(&curStatus, &curExpires, &curMaxAccounts, &curMaxRPM, &curMaxConc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	var curProxyStatus string
	if err := tx.QueryRowContext(ctx, `
		SELECT status
		FROM proxies
		WHERE id = $1 AND deleted_at IS NULL
		FOR UPDATE`, proxy.ID).Scan(&curProxyStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrProxyNotFound
		}
		return false, err
	}

	// Reject any status change (active <-> inactive) or attempt to reactivate a
	// paused/revoked/expired/rejected/quota_exhausted grant via UpdateProxy.
	if hasStatus {
		if proxy.Status != curProxyStatus ||
			(proxy.Status == StatusActive && curStatus != GrantStatusActive) ||
			(proxy.Status != StatusActive && curStatus == GrantStatusActive) {
			return false, ErrLandingGrantStatusManaged
		}
	}

	needsRevBump := false
	nextExpires := curExpires
	if hasExpires {
		if proxy.ExpiresAt == nil {
			nextExpires = sql.NullTime{}
		} else {
			if !curExpires.Valid || proxy.ExpiresAt.Before(curExpires.Time) {
				needsRevBump = true
			}
			nextExpires = sql.NullTime{Time: *proxy.ExpiresAt, Valid: true}
		}
	}

	nextMaxAccounts := curMaxAccounts
	if hasMaxAccounts {
		if proxy.MaxAccounts > 0 && (curMaxAccounts == 0 || proxy.MaxAccounts < curMaxAccounts) {
			needsRevBump = true
		}
		nextMaxAccounts = proxy.MaxAccounts
	}
	if nextMaxAccounts <= 0 {
		nextMaxAccounts = 1
	}

	nextMaxRPM := curMaxRPM
	if hasMaxRPM {
		if proxy.MaxRPM > 0 && (curMaxRPM == 0 || proxy.MaxRPM < curMaxRPM) {
			needsRevBump = true
		}
		nextMaxRPM = proxy.MaxRPM
	}

	nextMaxConc := curMaxConc
	if hasMaxConcurrency {
		if proxy.MaxConcurrency > 0 && (curMaxConc == 0 || proxy.MaxConcurrency < curMaxConc) {
			needsRevBump = true
		}
		nextMaxConc = proxy.MaxConcurrency
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET expires_at = $2,
		    max_accounts = $3,
		    max_rpm = $4,
		    max_concurrency = $5,
		    updated_at = NOW()
		WHERE id = $1`,
		grantID, nextExpires, nextMaxAccounts, nextMaxRPM, nextMaxConc); err != nil {
		return false, err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE proxies
		SET name = $2,
		    expires_at = $3,
		    expiry_warn_days = $4,
		    max_accounts = $5,
		    max_rpm = $6,
		    max_concurrency = $7,
		    fallback_mode = 'none',
		    backup_proxy_id = NULL,
		    updated_at = NOW()
		WHERE id = $1 AND deleted_at IS NULL`,
		proxy.ID, proxy.Name, nextExpires, proxy.ExpiryWarnDays, nextMaxAccounts, nextMaxRPM, nextMaxConc); err != nil {
		return false, err
	}

	if needsRevBump {
		if _, err := tx.ExecContext(ctx, `
			UPDATE berth_edge_revocation_state
			SET rev_seq = rev_seq + 1, updated_at = NOW()
			WHERE id = 1`); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}

	proxy.Status = curProxyStatus
	if nextExpires.Valid {
		t := nextExpires.Time
		proxy.ExpiresAt = &t
	} else {
		proxy.ExpiresAt = nil
	}
	proxy.MaxAccounts = nextMaxAccounts
	proxy.MaxRPM = nextMaxRPM
	proxy.MaxConcurrency = nextMaxConc
	proxy.FallbackMode = FallbackModeNone
	proxy.BackupProxyID = nil
	return true, nil
}

func isUndefinedTableErr(err error) bool {
	if err == nil {
		return false
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && string(pqErr.Code) == "42P01" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") || strings.Contains(msg, "does not exist")
}

// IsManagedPrivateAccountGroup reports whether groupID is owned by berth_account_groups.
func (s *MarketplaceService) IsManagedPrivateAccountGroup(ctx context.Context, groupID int64) (bool, error) {
	if s == nil || s.db == nil || groupID <= 0 {
		return false, nil
	}
	var exists bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM berth_account_groups WHERE group_id = $1)`, groupID).Scan(&exists)
	if err != nil {
		if isUndefinedTableErr(err) {
			return false, nil
		}
		return false, err
	}
	return exists, nil
}

func (s *adminServiceImpl) checkManagedPrivateGroupMutation(ctx context.Context, groupID int64) error {
	if s == nil || s.marketplace == nil || groupID <= 0 {
		return nil
	}
	managed, err := s.marketplace.IsManagedPrivateAccountGroup(ctx, groupID)
	if err != nil {
		return err
	}
	if managed {
		return ErrManagedPrivateGroupProtected
	}
	return nil
}

// CheckManagedProxyDeleteAllowed blocks deleting proxies still referenced by an
// active/pending landing grant or an active marketplace rental order.
func (s *MarketplaceService) CheckManagedProxyDeleteAllowed(ctx context.Context, proxyID int64) error {
	if s == nil || s.db == nil || proxyID <= 0 {
		return nil
	}
	var hasGrant bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM berth_landing_node_grants
			WHERE proxy_id = $1 AND status IN ('pending', 'active')
		)`, proxyID).Scan(&hasGrant); err != nil {
		return err
	}
	if hasGrant {
		return infraerrors.New(http.StatusConflict, ErrProxyManagedInUse.Reason, "proxy is managed and in use: revoke the landing node grant first")
	}
	var hasOrder bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM berth_marketplace_orders
			WHERE status = 'active'
			  AND (rental_proxy_id = $1 OR (resource_type = 'proxy' AND resource_id = $1))
		)`, proxyID).Scan(&hasOrder); err != nil {
		return err
	}
	if hasOrder {
		return infraerrors.New(http.StatusConflict, ErrProxyManagedInUse.Reason, "proxy is managed and in use: terminate active rental orders first")
	}
	return nil
}

// CheckForeignPrivateAccountGroups rejects binding accountID (0 for a brand-new
// account before insertion) into any managed private Berth group in
// berth_account_groups belonging to another account.
func (s *MarketplaceService) CheckForeignPrivateAccountGroups(ctx context.Context, accountID int64, groupIDs []int64) error {
	if s == nil || s.db == nil || len(groupIDs) == 0 {
		return nil
	}
	var foreign bool
	var err error
	if accountID > 0 {
		err = s.db.QueryRowContext(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM berth_account_groups
				WHERE group_id = ANY($1) AND account_id <> $2
			)`, pq.Array(groupIDs), accountID).Scan(&foreign)
	} else {
		err = s.db.QueryRowContext(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM berth_account_groups
				WHERE group_id = ANY($1)
			)`, pq.Array(groupIDs)).Scan(&foreign)
	}
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && string(pqErr.Code) == "42P01" {
			return nil
		}
		return err
	}
	if foreign {
		return ErrForeignPrivateAccountGroup
	}
	return nil
}

// UpdateProxyExitProfile persists ONLY verified exit-profile columns on proxies
// conditioned on the connection identity (protocol/host/port) still matching what
// was probed, preventing slow probes from overwriting concurrent renames or revocations.
func (s *MarketplaceService) UpdateProxyExitProfile(
	ctx context.Context,
	proxy *Proxy,
	expectedProto, expectedHost string,
	expectedPort int,
) (bool, error) {
	if s == nil || s.db == nil || proxy == nil || proxy.ID <= 0 {
		return false, nil
	}
	var utcOffset sql.NullInt64
	if proxy.ExitUTCOffsetSeconds != nil {
		utcOffset = sql.NullInt64{Int64: int64(*proxy.ExitUTCOffsetSeconds), Valid: true}
	}
	var checkedAt sql.NullTime
	if proxy.ExitCheckedAt != nil {
		checkedAt = sql.NullTime{Time: *proxy.ExitCheckedAt, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE proxies
		SET exit_ip = NULLIF($2, ''),
		    exit_country = NULLIF($3, ''),
		    exit_country_code = NULLIF($4, ''),
		    exit_region = NULLIF($5, ''),
		    exit_city = NULLIF($6, ''),
		    exit_timezone = NULLIF($7, ''),
		    exit_utc_offset_seconds = $8,
		    exit_asn = NULLIF($9, ''),
		    exit_isp = NULLIF($10, ''),
		    exit_checked_at = $11,
		    updated_at = NOW()
		WHERE id = $1
		  AND deleted_at IS NULL
		  AND protocol = $12
		  AND host = $13
		  AND port = $14`,
		proxy.ID,
		proxy.ExitIP, proxy.ExitCountry, proxy.ExitCountryCode, proxy.ExitRegion, proxy.ExitCity,
		proxy.ExitTimezone, utcOffset, proxy.ExitASN, proxy.ExitISP, checkedAt,
		expectedProto, expectedHost, expectedPort,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CheckAccountRentalProtection blocks deleting, disabling, or unscheduling an
// account while any marketplace rental order on that account is still active or
// draining in-flight reservations (R-6, Option A).
func (s *MarketplaceService) CheckAccountRentalProtection(ctx context.Context, accountID int64) error {
	if s == nil || s.db == nil || accountID <= 0 {
		return nil
	}
	var active bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM berth_marketplace_orders
			WHERE resource_type = 'account'
			  AND resource_id = $1
			  AND status = 'active'
			  AND (
			    terminating_at IS NOT NULL
			    OR (
			      (expires_at IS NULL OR expires_at > clock_timestamp())
			      AND (quota_limit_usd IS NULL OR quota_used_usd < quota_limit_usd)
			    )
			  )
		)`, accountID).Scan(&active)
	if err != nil {
		return err
	}
	if active {
		return ErrAccountRentalActive
	}
	return nil
}

type proxyFamilyLockEntry struct {
	mu   sync.Mutex
	refs int
}

type proxyFamilyLocalLockTable struct {
	mu    sync.Mutex
	locks map[int64]*proxyFamilyLockEntry
}

var proxyFamilyLocalLocks = &proxyFamilyLocalLockTable{
	locks: make(map[int64]*proxyFamilyLockEntry),
}

func (t *proxyFamilyLocalLockTable) lock(rootID int64) func() {
	if rootID <= 0 {
		return func() {}
	}
	t.mu.Lock()
	entry, ok := t.locks[rootID]
	if !ok {
		entry = &proxyFamilyLockEntry{}
		t.locks[rootID] = entry
	}
	entry.refs++
	t.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		t.mu.Lock()
		entry.refs--
		if entry.refs <= 0 {
			delete(t.locks, rootID)
		}
		t.mu.Unlock()
	}
}

func proxyFamilyAdvisoryLockKey(rootID int64) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(fmt.Sprintf("berth:proxy-family-capacity:%d", rootID)))
	return int64(h.Sum64())
}

func acquireProxyFamilyAdvisoryXactLock(ctx context.Context, client *dbent.Client, rootID int64) error {
	if rootID <= 0 || client == nil || client.Driver().Dialect() != dialect.Postgres {
		return nil
	}
	var rows entsql.Rows
	if err := client.Driver().Query(ctx, "SELECT pg_advisory_xact_lock($1)", []any{proxyFamilyAdvisoryLockKey(rootID)}, &rows); err != nil {
		return err
	}
	_ = rows.Close()
	return nil
}

// ResolvePhysicalRootProxyID maps proxyID (which may be a marketplace rental clone)
// to its physical root proxy ID so concurrent capacity checks serialize on the root.
func (s *MarketplaceService) ResolvePhysicalRootProxyID(ctx context.Context, proxyID int64) (int64, error) {
	if proxyID <= 0 || s == nil || s.db == nil {
		return proxyID, nil
	}
	var rootID int64
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(source_proxy_id, id)
		FROM proxies
		WHERE id = $1 AND deleted_at IS NULL`, proxyID).Scan(&rootID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return proxyID, nil
		}
		return proxyID, err
	}
	if rootID <= 0 {
		return proxyID, nil
	}
	return rootID, nil
}

// withProxyCapacityLockTx serializes account-to-proxy binding checks and writes
// against the physical root proxy ID using an in-process mutex plus a Postgres
// transaction-scoped pg_advisory_xact_lock so concurrent bindings across sibling
// rental clones cannot race past max_accounts.
func (s *adminServiceImpl) withProxyCapacityLockTx(ctx context.Context, proxyID *int64, fn func(context.Context) error) error {
	if proxyID == nil || *proxyID <= 0 {
		return fn(ctx)
	}
	rootID := *proxyID
	if s != nil && s.marketplace != nil {
		if resolved, err := s.marketplace.ResolvePhysicalRootProxyID(ctx, *proxyID); err == nil && resolved > 0 {
			rootID = resolved
		}
	}
	unlock := proxyFamilyLocalLocks.lock(rootID)
	defer unlock()

	if existingTx := dbent.TxFromContext(ctx); existingTx != nil {
		if err := acquireProxyFamilyAdvisoryXactLock(ctx, existingTx.Client(), rootID); err != nil {
			return err
		}
		return fn(ctx)
	}
	if s != nil && s.entClient != nil && s.entClient.Driver().Dialect() == dialect.Postgres {
		tx, err := s.entClient.Tx(ctx)
		if err != nil {
			return fmt.Errorf("begin proxy capacity tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := acquireProxyFamilyAdvisoryXactLock(ctx, tx.Client(), rootID); err != nil {
			return err
		}
		txCtx := dbent.NewTxContext(ctx, tx)
		if err := fn(txCtx); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit proxy capacity tx: %w", err)
		}
		return nil
	}
	return fn(ctx)
}

// PhysicalProxyFamilyCapacity returns the aggregate bound account count and
// authoritative max_accounts limit across the physical root proxy and all of
// its active marketplace rental clones (R-7). Terminal/inactive/expired rental
// proxy clones are excluded from active capacity counts while accounts bound to
// expired clones remain blocked at dispatch until rebound.
func (s *MarketplaceService) PhysicalProxyFamilyCapacity(ctx context.Context, proxyID int64) (familyCount int64, effectiveMaxAccounts int, err error) {
	if s == nil || s.db == nil || proxyID <= 0 {
		return 0, 0, nil
	}
	const rootQuery = `
		SELECT COALESCE(p.source_proxy_id, p.id),
		       COALESCE(root.max_accounts, p.max_accounts, 0)
		FROM proxies p
		LEFT JOIN proxies root ON root.id = COALESCE(p.source_proxy_id, p.id) AND root.deleted_at IS NULL
		WHERE p.id = $1 AND p.deleted_at IS NULL`
	const countQuery = `
		SELECT COUNT(*)
		FROM accounts a
		JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
		WHERE a.deleted_at IS NULL
		  AND (
		    p.id = $1
		    OR (
		      p.source_proxy_id = $1
		      AND p.status = 'active'
		      AND (p.expires_at IS NULL OR p.expires_at > clock_timestamp())
		      AND EXISTS (
		        SELECT 1 FROM berth_marketplace_orders o
		        WHERE o.rental_proxy_id = p.id
		          AND o.status = 'active'
		          AND o.starts_at <= clock_timestamp()
		          AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		      )
		    )
		  )`

	var rootID int64
	var rootMax int
	if tx := dbent.TxFromContext(ctx); tx != nil {
		rows, qErr := tx.Client().QueryContext(ctx, rootQuery, proxyID)
		if qErr != nil {
			return 0, 0, qErr
		}
		hasRow := rows.Next()
		if hasRow {
			err = rows.Scan(&rootID, &rootMax)
		}
		_ = rows.Close()
		if err != nil {
			return 0, 0, err
		}
		if !hasRow {
			return 0, 0, nil
		}
		if err = acquireProxyFamilyAdvisoryXactLock(ctx, tx.Client(), rootID); err != nil {
			return 0, 0, err
		}
		cRows, cErr := tx.Client().QueryContext(ctx, countQuery, rootID)
		if cErr != nil {
			return 0, 0, cErr
		}
		if cRows.Next() {
			err = cRows.Scan(&familyCount)
		}
		_ = cRows.Close()
		if err != nil {
			return 0, 0, err
		}
		return familyCount, rootMax, nil
	}

	err = s.db.QueryRowContext(ctx, rootQuery, proxyID).Scan(&rootID, &rootMax)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	err = s.db.QueryRowContext(ctx, countQuery, rootID).Scan(&familyCount)
	if err != nil {
		return 0, 0, err
	}
	return familyCount, rootMax, nil
}

// ResolvePhysicalProxyCapacity maps a rental proxy clone ID to its physical
// source proxy ID and live concurrency/RPM limits (R-7).
func (s *MarketplaceService) ResolvePhysicalProxyCapacity(ctx context.Context, proxyID int64) (physicalID int64, maxConcurrency, maxRPM int, ok bool, err error) {
	if s == nil || s.db == nil || proxyID <= 0 {
		return proxyID, 0, 0, false, nil
	}
	var srcID sql.NullInt64
	var srcConc, srcRPM sql.NullInt64
	err = s.db.QueryRowContext(ctx, `
		SELECT p.source_proxy_id, src.max_concurrency, src.max_rpm
		FROM proxies p
		LEFT JOIN proxies src ON src.id = p.source_proxy_id AND src.deleted_at IS NULL
		WHERE p.id = $1 AND p.deleted_at IS NULL`, proxyID).Scan(&srcID, &srcConc, &srcRPM)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return proxyID, 0, 0, false, nil
		}
		return proxyID, 0, 0, false, err
	}
	if !srcID.Valid || srcID.Int64 <= 0 {
		return proxyID, 0, 0, false, nil
	}
	return srcID.Int64, int(srcConc.Int64), int(srcRPM.Int64), true, nil
}

func (s *adminServiceImpl) checkAccountRentalModificationAllowed(ctx context.Context, accountID int64) error {
	if s == nil || s.marketplace == nil || accountID <= 0 {
		return nil
	}
	return s.marketplace.CheckAccountRentalProtection(ctx, accountID)
}

func (s *adminServiceImpl) checkManagedProxyDeletable(ctx context.Context, proxyID int64) error {
	if s == nil || s.marketplace == nil {
		return nil
	}
	return s.marketplace.CheckManagedProxyDeleteAllowed(ctx, proxyID)
}

func (s *adminServiceImpl) persistProxyExitProfile(ctx context.Context, proxy *Proxy, origProto, origHost string, origPort int) error {
	if s != nil && s.marketplace != nil && s.marketplace.db != nil {
		_, err := s.marketplace.UpdateProxyExitProfile(ctx, proxy, origProto, origHost, origPort)
		return err
	}
	return s.proxyRepo.Update(ctx, proxy)
}

func (s *adminServiceImpl) isActiveEdgeLandingGrantProxy(ctx context.Context, proxy *Proxy) bool {
	if proxy == nil || proxy.ID <= 0 {
		return false
	}
	if s != nil && s.marketplace != nil {
		ok, err := s.marketplace.IsActiveEdgeLandingGrantProxy(ctx, proxy.ID)
		return err == nil && ok
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(proxy.Host)), ".edge.internal")
}

// ProxySourceMeta carries batched source classification metadata for proxy DTOs.
type ProxySourceMeta struct {
	SourceType    string
	RentalOrderID int64
}

// CountAccountsByProxyIDs returns bound non-deleted account counts per proxy in a single query.
func (s *StewardStore) CountAccountsByProxyIDs(ctx context.Context, proxyIDs []int64) (map[int64]int64, error) {
	out := make(map[int64]int64, len(proxyIDs))
	if s == nil || s.db == nil || len(proxyIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT proxy_id, COUNT(*)
		FROM accounts
		WHERE deleted_at IS NULL AND proxy_id = ANY($1)
		GROUP BY proxy_id
	`, pq.Array(proxyIDs))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var pid, cnt int64
		if err := rows.Scan(&pid, &cnt); err != nil {
			return nil, err
		}
		out[pid] = cnt
	}
	return out, rows.Err()
}

// ProxySourceMetaForIDs returns authoritative source_type and latest rental order ID
// for each requested proxy ID in a single query so DTOs set is_rental / is_edge_landing
// unconditionally (including Platform Ops views).
func (s *StewardStore) ProxySourceMetaForIDs(ctx context.Context, proxyIDs []int64) map[int64]ProxySourceMeta {
	out := make(map[int64]ProxySourceMeta, len(proxyIDs))
	if s == nil || s.db == nil || len(proxyIDs) == 0 {
		return out
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.id,
		       COALESCE(p.source_type, ''),
		       COALESCE((
		           SELECT o.id FROM berth_marketplace_orders o
		           WHERE o.rental_proxy_id = p.id
		           ORDER BY (o.status = 'active') DESC, o.id DESC
		           LIMIT 1
		       ), 0)
		FROM proxies p
		WHERE p.id = ANY($1)
	`, pq.Array(proxyIDs))
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var pid, orderID int64
		var sourceType string
		if err := rows.Scan(&pid, &sourceType, &orderID); err == nil {
			out[pid] = ProxySourceMeta{
				SourceType:    sourceType,
				RentalOrderID: orderID,
			}
		}
	}
	return out
}

func (s *StewardStore) CanUseProxy(ctx context.Context, proxyID, userID int64) bool {
	if s == nil || !s.HasVerifiedProxyExit(ctx, proxyID) {
		return false
	}
	if s.OwnsProxy(ctx, proxyID, userID) {
		return true
	}
	if s.HasActiveLandingGrantProxy(ctx, proxyID, userID) {
		return true
	}
	if s.marketplace == nil {
		return false
	}
	allowed, err := s.marketplace.CanUseRentalProxy(ctx, userID, proxyID)
	return err == nil && allowed
}
