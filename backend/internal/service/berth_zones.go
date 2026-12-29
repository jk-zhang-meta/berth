package service

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
)

var (
	ErrEdgeZoneInvalid      = infraerrors.New(http.StatusBadRequest, "EDGE_ZONE_INVALID", "Invalid network zone or topology request")
	ErrEdgeZoneNotFound     = infraerrors.New(http.StatusNotFound, "EDGE_ZONE_NOT_FOUND", "Network zone, node, or link not found")
	ErrEdgeZoneConflict     = infraerrors.New(http.StatusConflict, "EDGE_ZONE_CONFLICT", "Network zone or link conflicts with existing state")
	ErrEdgeZoneUnresolved   = infraerrors.New(http.StatusForbidden, "EDGE_ZONE_UNRESOLVED", "Client network zone could not be resolved under strict policy")
	ErrNoRouteAvailable     = infraerrors.New(http.StatusServiceUnavailable, "EDGE_NO_ROUTE", "No healthy route available to target landing node")
	ErrEdgeNodeStale        = infraerrors.New(http.StatusServiceUnavailable, "EDGE_NODE_STALE", "Edge node heartbeat is stale; refusing to issue lease")
	ErrEdgeNodeUnauthorized = infraerrors.New(http.StatusUnauthorized, "EDGE_NODE_UNAUTHORIZED", "Edge node authentication failed")
)

const (
	ZoneResolutionUnconfigured     = "unconfigured"
	ZoneResolutionResolved         = "resolved"
	ZoneResolutionUnresolvedStrict = "unresolved_strict"

	EdgeRoleIngressRelay = "ingress_relay"
	EdgeRoleTransit      = "transit"
	EdgeRoleLanding      = "landing"
	EdgeRoleCompat       = "compat"
	EdgeRoleMgmtEntry    = "mgmt_entry"

	ConnectModeDirect        = "direct"
	ConnectModeReverseTunnel = "reverse_tunnel"

	LinkDirectionBidirectional = "bidirectional"
	LinkDirectionOneWay        = "one_way"

	LinkClassDirect        = "direct"
	LinkClassIPLC          = "iplc"
	LinkClassReverseTunnel = "reverse_tunnel"

	EdgeNodeStatusActive    = "active"
	EdgeNodeStatusDraining  = "draining"
	EdgeNodeStatusOffline   = "offline"
	EdgeNodeStatusSuspended = "suspended"
)

// NetworkZone maps to berth_network_zones.
type NetworkZone struct {
	ID                int64     `json:"id"`
	Slug              string    `json:"slug"`
	DisplayName       string    `json:"display_name"`
	IsCentre          bool      `json:"is_centre"`
	DefaultMgmtPolicy string    `json:"default_mgmt_policy"`
	DNSHintDomains    []string  `json:"dns_hint_domains"`
	GeoCountryCodes   []string  `json:"geo_country_codes"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// EdgeNode maps to berth_edge_nodes.
type EdgeNode struct {
	ID                   int64           `json:"id"`
	Name                 string          `json:"name"`
	ZoneID               int64           `json:"zone_id"`
	Roles                []string        `json:"roles"`
	PublicAddr           string          `json:"public_addr"`
	TunnelAddr           string          `json:"tunnel_addr"`
	MgmtEntryAddr        string          `json:"mgmt_entry_addr"`
	ConnectMode          string          `json:"connect_mode"`
	ProviderRegion       string          `json:"provider_region"`
	ExitIP               string          `json:"exit_ip"`
	ExitCountryCode      string          `json:"exit_country_code"`
	ExitTimezone         string          `json:"exit_timezone"`
	ExitLocale           string          `json:"exit_locale"`
	ExitASNClass         string          `json:"exit_asn_class"`
	PubkeyEd25519        string          `json:"pubkey_ed25519"`
	AgentCertFingerprint string          `json:"agent_cert_fingerprint"`
	Status               string          `json:"status"`
	MaxBytesMonth        int64           `json:"max_bytes_month"`
	UsedBytesMonth       int64           `json:"used_bytes_month"`
	ReservedBytesMonth   int64           `json:"reserved_bytes_month"`
	LastHeartbeatAt      *time.Time      `json:"last_heartbeat_at,omitempty"`
	Meta                 json.RawMessage `json:"meta,omitempty"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

// HasRole reports whether the edge node advertises the given role.
func (n *EdgeNode) HasRole(role string) bool {
	if n == nil {
		return false
	}
	return slices.Contains(n.Roles, role)
}

// ServerLink maps to berth_server_links.
type ServerLink struct {
	ID        int64     `json:"id"`
	SrcNodeID int64     `json:"src_node_id"`
	DstNodeID int64     `json:"dst_node_id"`
	Direction string    `json:"direction"`  // bidirectional | one_way
	LinkClass string    `json:"link_class"` // direct | iplc | reverse_tunnel
	Weight    int       `json:"weight"`
	RTTMs     int       `json:"rtt_ms"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ZoneResolutionInput provides FR-138 client zone resolution inputs.
type ZoneResolutionInput struct {
	PinnedZoneSlug      string
	PreferredZoneSlug   string
	PhysicalCountryCode string
	PhysicalObservedAt  *time.Time
	PeerCountryCode     string
	DNSHintDomain       string
	DefaultRouteVPN     bool
	LastCleanZoneSlug   string
	Now                 time.Time
}

// ZoneResolutionResult describes the 3-state MeshHarbor zone resolution outcome.
type ZoneResolutionResult struct {
	Status string       `json:"status"` // resolved | unresolved_strict | unconfigured
	Zone   *NetworkZone `json:"zone,omitempty"`
	Source string       `json:"source"`
}

// EdgeHeartbeatUpdate captures node telemetry reported on heartbeat.
// EdgeProbeTarget describes an active peer node advertised to berth-edge for FR-125 auto-probing.
type EdgeProbeTarget struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Addr     string `json:"addr"`
}

// MeasuredPeerLink mirrors berth-edge's directional peer probe report.
type MeasuredPeerLink struct {
	TargetNodeID   int64  `json:"target_node_id"`
	TargetName     string `json:"target_name,omitempty"`
	Reachable      bool   `json:"reachable"`
	RTTMs          int    `json:"rtt_ms"`
	LinkClass      string `json:"link_class"`
	MeasuredAtUnix int64  `json:"measured_at_unix"`
}

// LiveTopologyEdge is a directional auto-discovered edge in Central's live FR-125 mesh graph.
type LiveTopologyEdge struct {
	SrcNodeID      int64  `json:"src_node_id"`
	SrcNodeName    string `json:"src_node_name"`
	DstNodeID      int64  `json:"dst_node_id"`
	DstNodeName    string `json:"dst_node_name"`
	LinkClass      string `json:"link_class"`
	RTTMs          int    `json:"rtt_ms"`
	WeightBias     int    `json:"weight_bias"`
	EffectiveCost  int    `json:"effective_cost"`
	MeasuredAtUnix int64  `json:"measured_at_unix"`
	Source         string `json:"source"` // measured | reverse_tunnel
}

const (
	measuredTopologyFreshTTL = 90 * time.Second

	// DefaultEdgeHeartbeatInterval mirrors berth-edge's default 15s heartbeat period
	// (edge/src/config.rs & backend/internal/edge/config.go).
	DefaultEdgeHeartbeatInterval = 15 * time.Second
	// DefaultEdgeNodeHeartbeatFreshTTL is the default maximum allowed age of
	// berth_edge_nodes.last_heartbeat_at for lease allocation and route selection.
	//
	// Math:
	//   - berth-edge sends heartbeats every 15s (CENTRAL_RPC_TIMEOUT = 15s).
	//   - Central signs RevocationSnapshot with DefaultSnapshotTTL = 60s and
	//     berth-edge fails closed (HTTP 503 revocation_snapshot_stale) at valid_until.
	//   - 45s = 3/4 * 60s = 3 * 15s: tolerates 2 consecutive missed heartbeats
	//     (including a full 15s RPC timeout plus retry) while stopping new lease
	//     allocation 15s BEFORE the edge node's RevocationSnapshot expires.
	DefaultEdgeNodeHeartbeatFreshTTL    = 45 * time.Second
	MaxDefaultEdgeNodeHeartbeatFreshTTL = 90 * time.Second
)

// EdgeHeartbeatFreshTTLForSnapshotTTL derives the stale-heartbeat cutoff from
// Central's RevocationSnapshot TTL so nodes are excluded before snapshot expiry.
func EdgeHeartbeatFreshTTLForSnapshotTTL(snapshotTTL time.Duration) time.Duration {
	if snapshotTTL <= 0 {
		return DefaultEdgeNodeHeartbeatFreshTTL
	}
	d := snapshotTTL - snapshotTTL/4
	if d > MaxDefaultEdgeNodeHeartbeatFreshTTL {
		d = MaxDefaultEdgeNodeHeartbeatFreshTTL
	}
	if snapshotTTL >= time.Second && d < time.Second {
		d = time.Second
	}
	if d <= 0 {
		d = snapshotTTL
	}
	return d
}

// IsEdgeNodeHeartbeatFresh reports whether n has reported a heartbeat within maxAge of now
// (and not excessively in the future beyond edgeproto.DefaultMaxClockSkew).
// Nodes with a NULL last_heartbeat_at have never received a signed RevocationSnapshot and fail closed.
func IsEdgeNodeHeartbeatFresh(n *EdgeNode, now time.Time, maxAge time.Duration) bool {
	if n == nil || n.LastHeartbeatAt == nil {
		return false
	}
	if maxAge <= 0 {
		maxAge = DefaultEdgeNodeHeartbeatFreshTTL
	}
	if now.IsZero() {
		now = time.Now()
	}
	age := now.Sub(*n.LastHeartbeatAt)
	if age < -edgeproto.DefaultMaxClockSkew {
		return false
	}
	return age <= maxAge
}

func staleEdgeNodeError(node *EdgeNode, now time.Time, maxAge time.Duration) error {
	if node == nil {
		return ErrEdgeNodeStale
	}
	if maxAge <= 0 {
		maxAge = DefaultEdgeNodeHeartbeatFreshTTL
	}
	if node.LastHeartbeatAt == nil {
		return infraerrors.Newf(
			http.StatusServiceUnavailable,
			"EDGE_NODE_STALE",
			"Edge node %q has not reported a heartbeat yet; refusing to issue lease",
			node.Name,
		)
	}
	if now.IsZero() {
		now = time.Now()
	}
	age := now.Sub(*node.LastHeartbeatAt).Round(time.Second)
	if age < 0 {
		age = 0
	}
	return infraerrors.Newf(
		http.StatusServiceUnavailable,
		"EDGE_NODE_STALE",
		"Edge node %q heartbeat is stale (%s ago; max %s); refusing to issue lease",
		node.Name, age, maxAge.Round(time.Second),
	)
}

type edgeNodeRoutingMeta struct {
	NoTransit  bool `json:"no_transit"`
	BackupOnly bool `json:"backup_only"`
}

func parseEdgeNodeRoutingMeta(n *EdgeNode) edgeNodeRoutingMeta {
	if n == nil || len(n.Meta) == 0 {
		return edgeNodeRoutingMeta{}
	}
	var m edgeNodeRoutingMeta
	_ = json.Unmarshal(n.Meta, &m)
	return m
}

type EdgeHeartbeatUpdate struct {
	Status             string             `json:"status"`
	ExitIP             string             `json:"exit_ip,omitempty"`
	ExitCountryCode    string             `json:"exit_country_code,omitempty"`
	ExitTimezone       string             `json:"exit_timezone,omitempty"`
	ExitLocale         string             `json:"exit_locale,omitempty"`
	ExitASNClass       string             `json:"exit_asn_class,omitempty"`
	AgentVersion       string             `json:"agent_version,omitempty"`
	AgentArch          string             `json:"agent_arch,omitempty"`
	AgentSHA256        string             `json:"agent_sha256,omitempty"`
	MeasuredLinks      []MeasuredPeerLink `json:"measured_links,omitempty"`
	LiveReverseTunnels []int64            `json:"live_reverse_tunnels,omitempty"`
	Meta               json.RawMessage    `json:"meta,omitempty"`
	// SnapshotOnly is set internally when a heartbeat omits status, version,
	// telemetry, and meta so existing capability flags in meta are preserved.
	SnapshotOnly bool `json:"-"`
}

// BerthZoneStore abstracts persistence for zones, edge nodes, and server links.
type BerthZoneStore interface {
	ListZones(ctx context.Context) ([]NetworkZone, error)
	CreateZone(ctx context.Context, z NetworkZone) (*NetworkZone, error)
	ListNodes(ctx context.Context) ([]EdgeNode, error)
	GetNode(ctx context.Context, id int64) (*EdgeNode, error)
	CreateNode(ctx context.Context, n EdgeNode) (*EdgeNode, error)
	UpdateNode(ctx context.Context, n EdgeNode) (*EdgeNode, error)
	RecordHeartbeat(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error)
	ListLinks(ctx context.Context) ([]ServerLink, error)
	CreateLink(ctx context.Context, l ServerLink) (*ServerLink, error)
	DeleteLink(ctx context.Context, id int64) error
}

type nodeMeasuredReport struct {
	reportedAt         time.Time
	links              []MeasuredPeerLink
	liveReverseTunnels []int64
}

// BerthZoneService manages logical zones, edge nodes, FR-125 auto-probed mesh topology,
// FR-138 zone resolution, and Dijkstra shortest-path routing across direct, IPLC, and reverse tunnels.
type BerthZoneService struct {
	store BerthZoneStore

	measuredMu        sync.RWMutex
	measuredByNode    map[int64]nodeMeasuredReport
	heartbeatFreshTTL time.Duration
	nowFn             func() time.Time
}

// NewBerthZoneService creates a PostgreSQL-backed BerthZoneService.
func NewBerthZoneService(db *sql.DB) *BerthZoneService {
	return &BerthZoneService{
		store:          &sqlZoneStore{db: db},
		measuredByNode: make(map[int64]nodeMeasuredReport),
	}
}

// NewBerthZoneServiceWithStore creates a BerthZoneService backed by a custom store.
func NewBerthZoneServiceWithStore(store BerthZoneStore) *BerthZoneService {
	return &BerthZoneService{
		store:          store,
		measuredByNode: make(map[int64]nodeMeasuredReport),
	}
}

// SetHeartbeatFreshTTL overrides the maximum allowed heartbeat age for edge node eligibility.
func (s *BerthZoneService) SetHeartbeatFreshTTL(d time.Duration) {
	if s == nil {
		return
	}
	s.measuredMu.Lock()
	if d > 0 {
		s.heartbeatFreshTTL = d
	} else {
		s.heartbeatFreshTTL = 0
	}
	s.measuredMu.Unlock()
}

// HeartbeatFreshTTL returns the active stale-heartbeat threshold (defaults to DefaultEdgeNodeHeartbeatFreshTTL).
func (s *BerthZoneService) HeartbeatFreshTTL() time.Duration {
	if s == nil {
		return DefaultEdgeNodeHeartbeatFreshTTL
	}
	s.measuredMu.RLock()
	d := s.heartbeatFreshTTL
	s.measuredMu.RUnlock()
	if d > 0 {
		return d
	}
	return DefaultEdgeNodeHeartbeatFreshTTL
}

// SetNowFunc overrides the wall clock used for freshness evaluation (intended for deterministic tests).
func (s *BerthZoneService) SetNowFunc(fn func() time.Time) {
	if s == nil {
		return
	}
	s.measuredMu.Lock()
	s.nowFn = fn
	s.measuredMu.Unlock()
}

func (s *BerthZoneService) now() time.Time {
	if s != nil {
		s.measuredMu.RLock()
		fn := s.nowFn
		s.measuredMu.RUnlock()
		if fn != nil {
			return fn()
		}
	}
	return time.Now()
}

// IsNodeHeartbeatFresh checks whether n's heartbeat is fresh relative to now under this service's threshold.
func (s *BerthZoneService) IsNodeHeartbeatFresh(n *EdgeNode, now time.Time) bool {
	if now.IsZero() {
		now = s.now()
	}
	return IsEdgeNodeHeartbeatFresh(n, now, s.HeartbeatFreshTTL())
}

func normalizeCountryCode(cc string) string {
	return strings.ToUpper(strings.TrimSpace(cc))
}

func validateZone(z *NetworkZone) error {
	z.Slug = strings.ToLower(strings.TrimSpace(z.Slug))
	z.DisplayName = strings.TrimSpace(z.DisplayName)
	if z.Slug == "" || z.DisplayName == "" {
		return fmt.Errorf("%w: slug and display_name are required", ErrEdgeZoneInvalid)
	}
	if z.DefaultMgmtPolicy == "" {
		z.DefaultMgmtPolicy = "entry_required"
	}
	switch z.DefaultMgmtPolicy {
	case "direct_allowed", "entry_required", "direct_preferred":
	default:
		return fmt.Errorf("%w: invalid default_mgmt_policy %q", ErrEdgeZoneInvalid, z.DefaultMgmtPolicy)
	}
	if z.IsCentre && len(z.GeoCountryCodes) > 0 {
		return fmt.Errorf("%w: centre zone cannot claim geo_country_codes", ErrEdgeZoneInvalid)
	}
	for i, cc := range z.GeoCountryCodes {
		c := normalizeCountryCode(cc)
		if len(c) != 2 || c == "XX" || c == "ZZ" {
			return fmt.Errorf("%w: invalid country code %q", ErrEdgeZoneInvalid, cc)
		}
		z.GeoCountryCodes[i] = c
	}
	for i, dom := range z.DNSHintDomains {
		z.DNSHintDomains[i] = strings.ToLower(strings.TrimSpace(dom))
	}
	if z.DNSHintDomains == nil {
		z.DNSHintDomains = []string{}
	}
	if z.GeoCountryCodes == nil {
		z.GeoCountryCodes = []string{}
	}
	return nil
}

func validateEdgeNode(n *EdgeNode) error {
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" || n.ZoneID <= 0 {
		return fmt.Errorf("%w: name and zone_id are required", ErrEdgeZoneInvalid)
	}
	if n.ConnectMode == "" {
		n.ConnectMode = ConnectModeDirect
	}
	if n.ConnectMode != ConnectModeDirect && n.ConnectMode != ConnectModeReverseTunnel {
		return fmt.Errorf("%w: invalid connect_mode %q", ErrEdgeZoneInvalid, n.ConnectMode)
	}
	if n.Status == "" {
		n.Status = EdgeNodeStatusOffline
	}
	switch n.Status {
	case EdgeNodeStatusActive, EdgeNodeStatusDraining, EdgeNodeStatusOffline, EdgeNodeStatusSuspended:
	default:
		return fmt.Errorf("%w: invalid status %q", ErrEdgeZoneInvalid, n.Status)
	}
	if n.MaxBytesMonth < 0 {
		return fmt.Errorf("%w: max_bytes_month must be >= 0", ErrEdgeZoneInvalid)
	}
	for _, r := range n.Roles {
		switch r {
		case EdgeRoleIngressRelay, EdgeRoleTransit, EdgeRoleLanding, EdgeRoleCompat, EdgeRoleMgmtEntry:
		default:
			return fmt.Errorf("%w: invalid role %q", ErrEdgeZoneInvalid, r)
		}
	}
	if n.Roles == nil {
		n.Roles = []string{}
	}
	if len(n.Meta) == 0 {
		n.Meta = json.RawMessage(`{}`)
	}
	return nil
}

func validateServerLink(l *ServerLink) error {
	if l.SrcNodeID <= 0 || l.DstNodeID <= 0 || l.SrcNodeID == l.DstNodeID {
		return fmt.Errorf("%w: src_node_id and dst_node_id must be distinct positive IDs", ErrEdgeZoneInvalid)
	}
	if l.Direction == "" {
		l.Direction = LinkDirectionOneWay
	}
	if l.Direction != LinkDirectionBidirectional && l.Direction != LinkDirectionOneWay {
		return fmt.Errorf("%w: invalid direction %q", ErrEdgeZoneInvalid, l.Direction)
	}
	if l.LinkClass == "" {
		l.LinkClass = LinkClassDirect
	}
	switch l.LinkClass {
	case LinkClassDirect, LinkClassIPLC, LinkClassReverseTunnel:
	default:
		return fmt.Errorf("%w: invalid link_class %q", ErrEdgeZoneInvalid, l.LinkClass)
	}
	if l.Weight < 0 || l.RTTMs < 0 {
		return fmt.Errorf("%w: weight and rtt_ms must be >= 0", ErrEdgeZoneInvalid)
	}
	return nil
}

func (s *BerthZoneService) ListZones(ctx context.Context) ([]NetworkZone, error) {
	return s.store.ListZones(ctx)
}

func (s *BerthZoneService) CreateZone(ctx context.Context, z NetworkZone) (*NetworkZone, error) {
	if err := validateZone(&z); err != nil {
		return nil, err
	}
	return s.store.CreateZone(ctx, z)
}

func (s *BerthZoneService) ListNodes(ctx context.Context) ([]EdgeNode, error) {
	return s.store.ListNodes(ctx)
}

func (s *BerthZoneService) GetNode(ctx context.Context, id int64) (*EdgeNode, error) {
	if id <= 0 {
		return nil, ErrEdgeZoneInvalid
	}
	return s.store.GetNode(ctx, id)
}

func (s *BerthZoneService) CreateNode(ctx context.Context, n EdgeNode) (*EdgeNode, error) {
	if err := validateEdgeNode(&n); err != nil {
		return nil, err
	}
	return s.store.CreateNode(ctx, n)
}

func (s *BerthZoneService) UpdateNode(ctx context.Context, n EdgeNode) (*EdgeNode, error) {
	if n.ID <= 0 {
		return nil, ErrEdgeZoneInvalid
	}
	if err := validateEdgeNode(&n); err != nil {
		return nil, err
	}
	return s.store.UpdateNode(ctx, n)
}

func (s *BerthZoneService) RecordHeartbeat(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error) {
	if nodeID <= 0 {
		return nil, ErrEdgeZoneInvalid
	}
	isSnapshotOnly := strings.TrimSpace(upd.Status) == "" &&
		strings.TrimSpace(upd.AgentVersion) == "" &&
		strings.TrimSpace(upd.AgentArch) == "" &&
		strings.TrimSpace(upd.AgentSHA256) == "" &&
		strings.TrimSpace(upd.ExitIP) == "" &&
		strings.TrimSpace(upd.ExitCountryCode) == "" &&
		strings.TrimSpace(upd.ExitTimezone) == "" &&
		strings.TrimSpace(upd.ExitLocale) == "" &&
		strings.TrimSpace(upd.ExitASNClass) == "" &&
		len(upd.MeasuredLinks) == 0 &&
		len(upd.LiveReverseTunnels) == 0 &&
		!hasEdgeHeartbeatMetaObject(upd.Meta)
	upd.SnapshotOnly = isSnapshotOnly
	if !isSnapshotOnly {
		if upd.Status == "" {
			upd.Status = EdgeNodeStatusActive
		}
		switch upd.Status {
		case EdgeNodeStatusActive, EdgeNodeStatusDraining, EdgeNodeStatusOffline, EdgeNodeStatusSuspended:
		default:
			return nil, fmt.Errorf("%w: invalid heartbeat status %q", ErrEdgeZoneInvalid, upd.Status)
		}
	}
	if at.IsZero() {
		at = s.now()
	}
	// Normalize to PostgreSQL TIMESTAMPTZ microsecond precision before persistence and
	// monotonic comparison so sub-microsecond rounding in lib/pq/Postgres never makes
	// at.Before(*node.LastHeartbeatAt) true for a heartbeat's own successful write.
	at = at.UTC().Truncate(time.Microsecond)
	if upd.AgentVersion != "" || upd.AgentArch != "" || upd.AgentSHA256 != "" || hasEdgeHeartbeatMetaObject(upd.Meta) {
		metaMap := map[string]any{}
		if trimmed := strings.TrimSpace(string(upd.Meta)); trimmed != "" && trimmed != "null" {
			_ = json.Unmarshal([]byte(trimmed), &metaMap)
		}
		normalizeEdgeHeartbeatCapabilities(metaMap)
		if upd.AgentVersion != "" {
			metaMap["agent_version"] = strings.TrimSpace(upd.AgentVersion)
		}
		if upd.AgentArch != "" {
			metaMap["agent_arch"] = strings.TrimSpace(upd.AgentArch)
		}
		if upd.AgentSHA256 != "" {
			metaMap["agent_sha256"] = strings.ToLower(strings.TrimSpace(upd.AgentSHA256))
		}
		if b, mErr := json.Marshal(metaMap); mErr == nil {
			upd.Meta = b
		}
	}

	// Persist heartbeat to backing store BEFORE publishing in-memory telemetry so DB failures
	// never expose unpersisted tunnel state and monotonic timestamps prevent stale overwrites.
	node, err := s.store.RecordHeartbeat(ctx, nodeID, upd, at)
	if err != nil {
		return nil, err
	}

	var persistedAt time.Time
	if node != nil && node.LastHeartbeatAt != nil {
		persistedAt = node.LastHeartbeatAt.UTC().Truncate(time.Microsecond)
	}

	if upd.Status == EdgeNodeStatusOffline || upd.Status == EdgeNodeStatusSuspended {
		s.measuredMu.Lock()
		if s.measuredByNode == nil {
			s.measuredByNode = make(map[int64]nodeMeasuredReport)
		}
		prev := s.measuredByNode[nodeID]
		staleConcurrent := (!persistedAt.IsZero() && at.Before(persistedAt)) ||
			(!prev.reportedAt.IsZero() && at.Before(prev.reportedAt))
		if !staleConcurrent {
			// Retain a timestamped empty tombstone instead of deleting so a paused older
			// active heartbeat cannot resurrect stale tunnel state after offline withdrawal.
			s.measuredByNode[nodeID] = nodeMeasuredReport{reportedAt: at}
		}
		s.measuredMu.Unlock()
	} else if !isSnapshotOnly && (upd.MeasuredLinks != nil || upd.LiveReverseTunnels != nil) {
		s.measuredMu.Lock()
		if s.measuredByNode == nil {
			s.measuredByNode = make(map[int64]nodeMeasuredReport)
		}
		prev := s.measuredByNode[nodeID]
		staleConcurrent := (!persistedAt.IsZero() && at.Before(persistedAt)) ||
			(!prev.reportedAt.IsZero() && at.Before(prev.reportedAt))
		if !staleConcurrent {
			nextLinks := prev.links
			if upd.MeasuredLinks != nil {
				nextLinks = append([]MeasuredPeerLink(nil), upd.MeasuredLinks...)
			}
			nextRev := prev.liveReverseTunnels
			if upd.LiveReverseTunnels != nil {
				// Preserve non-nil empty slice semantics (make+copy instead of append(nil, ...)).
				nextRev = make([]int64, len(upd.LiveReverseTunnels))
				copy(nextRev, upd.LiveReverseTunnels)
				if len(nextLinks) > 0 {
					// Prune stale reverse-tunnel measurements whenever a hub supplies an
					// authoritative liveReverseTunnels snapshot (even when MeasuredLinks also arrives).
					liveSet := make(map[int64]struct{}, len(nextRev))
					for _, id := range nextRev {
						liveSet[id] = struct{}{}
					}
					filtered := make([]MeasuredPeerLink, 0, len(nextLinks))
					for _, m := range nextLinks {
						if m.LinkClass == LinkClassReverseTunnel {
							if _, ok := liveSet[m.TargetNodeID]; !ok {
								continue
							}
						}
						filtered = append(filtered, m)
					}
					nextLinks = filtered
				}
			}
			s.measuredByNode[nodeID] = nodeMeasuredReport{
				reportedAt:         at,
				links:              nextLinks,
				liveReverseTunnels: nextRev,
			}
		}
		s.measuredMu.Unlock()
	}
	return node, nil
}

var edgeHeartbeatCapabilityKeys = [...]string{
	"oauth_h1_isolated",
	"siwc_auth_mode",
	"zstd_request",
}

func hasEdgeHeartbeatMetaObject(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null"
}

func normalizeEdgeHeartbeatCapabilities(metaMap map[string]any) {
	if metaMap == nil {
		return
	}
	for _, key := range edgeHeartbeatCapabilityKeys {
		v, ok := metaMap[key].(bool)
		metaMap[key] = ok && v
	}
}

func mergeEdgeHeartbeatMeta(existing, incoming json.RawMessage) json.RawMessage {
	merged := map[string]any{}
	if trimmed := strings.TrimSpace(string(existing)); trimmed != "" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &merged)
	}
	hasExistingCap := false
	for _, key := range edgeHeartbeatCapabilityKeys {
		if _, exists := merged[key]; exists {
			hasExistingCap = true
			break
		}
	}
	hasIncoming := hasEdgeHeartbeatMetaObject(incoming)
	if !hasIncoming && !hasExistingCap {
		return existing
	}
	inMap := map[string]any{}
	if hasIncoming {
		_ = json.Unmarshal([]byte(strings.TrimSpace(string(incoming))), &inMap)
	}
	for _, key := range edgeHeartbeatCapabilityKeys {
		v, ok := inMap[key].(bool)
		merged[key] = ok && v
	}
	for k, v := range inMap {
		isCap := false
		for _, capKey := range edgeHeartbeatCapabilityKeys {
			if k == capKey {
				isCap = true
				break
			}
		}
		if !isCap {
			merged[k] = v
		}
	}
	b, err := json.Marshal(merged)
	if err != nil {
		return existing
	}
	return b
}

// ProbeTargetsForNode returns an empty list because inter-node reachability and
// RTT measurement are owned exclusively by HarborFabric (`fabricd`), never by
// raw cross-node HTTP `/healthz` probes.
func (s *BerthZoneService) ProbeTargetsForNode(_ context.Context, _ int64) ([]EdgeProbeTarget, error) {
	return []EdgeProbeTarget{}, nil
}

// LiveReverseTunnelsSnapshot returns the set of landing node IDs currently connected
// to any active reverse-tunnel hub (based on fresh heartbeats within measuredTopologyFreshTTL).
func (s *BerthZoneService) LiveReverseTunnelsSnapshot(now time.Time) map[int64]bool {
	if s == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.measuredMu.RLock()
	defer s.measuredMu.RUnlock()
	if len(s.measuredByNode) == 0 {
		return nil
	}
	out := make(map[int64]bool)
	for _, rep := range s.measuredByNode {
		if now.Sub(rep.reportedAt) > measuredTopologyFreshTTL {
			continue
		}
		for _, id := range rep.liveReverseTunnels {
			if id > 0 {
				out[id] = true
			}
		}
		for _, m := range rep.links {
			if m.Reachable && m.LinkClass == LinkClassReverseTunnel && m.TargetNodeID > 0 {
				out[m.TargetNodeID] = true
			}
		}
	}
	return out
}

func (s *BerthZoneService) snapshotFreshMeasured(now time.Time) map[int64]nodeMeasuredReport {
	if s == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	s.measuredMu.RLock()
	defer s.measuredMu.RUnlock()
	if len(s.measuredByNode) == 0 {
		return nil
	}
	cp := make(map[int64]nodeMeasuredReport, len(s.measuredByNode))
	for nodeID, rep := range s.measuredByNode {
		if len(rep.links) == 0 && rep.liveReverseTunnels == nil {
			// Offline/suspended tombstone retaining only the monotonic timestamp watermark.
			continue
		}
		if now.Sub(rep.reportedAt) <= measuredTopologyFreshTTL {
			var revCopy []int64
			if rep.liveReverseTunnels != nil {
				revCopy = make([]int64, len(rep.liveReverseTunnels))
				copy(revCopy, rep.liveReverseTunnels)
			}
			cp[nodeID] = nodeMeasuredReport{
				reportedAt:         rep.reportedAt,
				links:              append([]MeasuredPeerLink(nil), rep.links...),
				liveReverseTunnels: revCopy,
			}
		}
	}
	return cp
}

// ListMeasuredTopology returns fresh reverse-tunnel telemetry edges reported by active nodes.
// Static berth_server_links overrides are retired; HarborFabric owns physical topology.
func (s *BerthZoneService) ListMeasuredTopology(ctx context.Context) ([]LiveTopologyEdge, error) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	nodeMap := make(map[int64]*EdgeNode, len(nodes))
	for i := range nodes {
		nodeMap[nodes[i].ID] = &nodes[i]
	}
	fresh := s.snapshotFreshMeasured(time.Now())

	out := make([]LiveTopologyEdge, 0, 16)
	seen := make(map[[2]int64]struct{})
	for srcID, rep := range fresh {
		srcNode := nodeMap[srcID]
		if srcNode == nil || srcNode.Status != EdgeNodeStatusActive {
			continue
		}
		for _, m := range rep.links {
			if !m.Reachable || m.TargetNodeID <= 0 {
				continue
			}
			dstNode := nodeMap[m.TargetNodeID]
			if dstNode == nil || dstNode.Status != EdgeNodeStatusActive {
				continue
			}
			pair := [2]int64{srcID, m.TargetNodeID}
			rtt := m.RTTMs
			if rtt < 1 {
				rtt = 1
			}
			lc := m.LinkClass
			if lc == "" {
				lc = LinkClassDirect
			}
			srcTag := "measured"
			if lc == LinkClassReverseTunnel {
				srcTag = "reverse_tunnel"
			}
			seen[pair] = struct{}{}
			out = append(out, LiveTopologyEdge{
				SrcNodeID:      srcID,
				SrcNodeName:    srcNode.Name,
				DstNodeID:      dstNode.ID,
				DstNodeName:    dstNode.Name,
				LinkClass:      lc,
				RTTMs:          rtt,
				WeightBias:     0,
				EffectiveCost:  rtt,
				MeasuredAtUnix: m.MeasuredAtUnix,
				Source:         srcTag,
			})
		}
		for _, dstID := range rep.liveReverseTunnels {
			pair := [2]int64{srcID, dstID}
			if _, ok := seen[pair]; ok {
				continue
			}
			dstNode := nodeMap[dstID]
			if dstNode == nil || dstNode.Status != EdgeNodeStatusActive {
				continue
			}
			out = append(out, LiveTopologyEdge{
				SrcNodeID:      srcID,
				SrcNodeName:    srcNode.Name,
				DstNodeID:      dstNode.ID,
				DstNodeName:    dstNode.Name,
				LinkClass:      LinkClassReverseTunnel,
				RTTMs:          defaultReverseTunnelCostMs,
				WeightBias:     0,
				EffectiveCost:  defaultReverseTunnelCostMs,
				MeasuredAtUnix: rep.reportedAt.Unix(),
				Source:         "reverse_tunnel",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SrcNodeID != out[j].SrcNodeID {
			return out[i].SrcNodeID < out[j].SrcNodeID
		}
		return out[i].EffectiveCost < out[j].EffectiveCost
	})
	return out, nil
}

func (s *BerthZoneService) ListLinks(ctx context.Context) ([]ServerLink, error) {
	return s.store.ListLinks(ctx)
}

func (s *BerthZoneService) CreateLink(ctx context.Context, l ServerLink) (*ServerLink, error) {
	if err := validateServerLink(&l); err != nil {
		return nil, err
	}
	return s.store.CreateLink(ctx, l)
}

func (s *BerthZoneService) DeleteLink(ctx context.Context, id int64) error {
	if id <= 0 {
		return ErrEdgeZoneInvalid
	}
	return s.store.DeleteLink(ctx, id)
}

// ParseEd25519PublicKey parses base64url, standard base64, or hex encoded 32-byte Ed25519 keys.
func ParseEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ErrEdgeNodeUnauthorized
	}
	for _, dec := range []func(string) ([]byte, error){
		base64.RawURLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		hex.DecodeString,
	} {
		if b, err := dec(raw); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, ErrEdgeNodeUnauthorized
}

// LookupNodePubKey resolves and parses the registered Ed25519 public key for an active/non-suspended node.
func (s *BerthZoneService) LookupNodePubKey(ctx context.Context, nodeID int64) (ed25519.PublicKey, error) {
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		return nil, ErrEdgeNodeUnauthorized
	}
	if node.Status == EdgeNodeStatusSuspended {
		return nil, ErrEdgeNodeUnauthorized
	}
	return ParseEd25519PublicKey(node.PubkeyEd25519)
}

// ResolveClientZone implements FR-138 client zone resolution:
//  1. Admin pin (cannot be escaped)
//  2. Explicit client preference (non-centre only)
//  3. Fresh physical probe country (<= 24h)
//  4. BHE1 / peer GeoIP country hint or DNS hint domain (when not behind VPN default route)
//  5. Held last_clean_zone_slug when default route is VPN
//  6. Fallback non-centre zone ('overseas', or first non-centre without country restrictions)
//
// Fails closed with ZoneResolutionUnresolvedStrict on read error or stale pin.
func (s *BerthZoneService) ResolveClientZone(ctx context.Context, in ZoneResolutionInput) (*ZoneResolutionResult, error) {
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return &ZoneResolutionResult{Status: ZoneResolutionUnresolvedStrict, Source: "store_error"}, ErrEdgeZoneUnresolved
	}
	if len(zones) == 0 {
		return &ZoneResolutionResult{Status: ZoneResolutionUnconfigured, Source: "unconfigured"}, nil
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}

	bySlug := make(map[string]*NetworkZone, len(zones))
	byCountry := make(map[string]*NetworkZone)
	var fallback *NetworkZone
	for i := range zones {
		z := &zones[i]
		bySlug[z.Slug] = z
		for _, cc := range z.GeoCountryCodes {
			byCountry[normalizeCountryCode(cc)] = z
		}
		if !z.IsCentre && z.Slug == "overseas" {
			fallback = z
		}
	}
	if fallback == nil {
		for i := range zones {
			z := &zones[i]
			if !z.IsCentre && len(z.GeoCountryCodes) == 0 {
				fallback = z
				break
			}
		}
	}

	// 1. Admin pinned zone takes strict precedence; stale pin fails closed!
	if slug := strings.ToLower(strings.TrimSpace(in.PinnedZoneSlug)); slug != "" {
		z, ok := bySlug[slug]
		if !ok {
			return &ZoneResolutionResult{Status: ZoneResolutionUnresolvedStrict, Source: "stale_pin"}, ErrEdgeZoneUnresolved
		}
		return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: z, Source: "pinned"}, nil
	}

	// 2. Explicit client preference (never allowed to target centre zone).
	if slug := strings.ToLower(strings.TrimSpace(in.PreferredZoneSlug)); slug != "" {
		if z, ok := bySlug[slug]; ok && !z.IsCentre {
			return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: z, Source: "explicit_preference"}, nil
		}
	}

	// 3. Fresh physical-interface GeoIP probe (<= 24h) beats VPN-masked egress IP.
	if cc := normalizeCountryCode(in.PhysicalCountryCode); cc != "" {
		fresh := in.PhysicalObservedAt == nil || now.Sub(*in.PhysicalObservedAt) <= 24*time.Hour
		if fresh {
			if z, ok := byCountry[cc]; ok {
				return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: z, Source: "auto_physical"}, nil
			}
		}
	}

	// 4a. BHE1 / socket peer GeoIP country hint (unless default route is a VPN).
	if !in.DefaultRouteVPN {
		if cc := normalizeCountryCode(in.PeerCountryCode); cc != "" {
			if z, ok := byCountry[cc]; ok {
				return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: z, Source: "bhe1_geoip"}, nil
			}
		}
		if dom := strings.ToLower(strings.TrimSpace(in.DNSHintDomain)); dom != "" {
			for i := range zones {
				z := &zones[i]
				if z.IsCentre {
					continue
				}
				for _, hint := range z.DNSHintDomains {
					if hint != "" && (dom == hint || strings.HasSuffix(dom, "."+hint)) {
						return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: z, Source: "dns_hint"}, nil
					}
				}
			}
		}
	}

	// 5. Hold last clean zone while VPN is active (FR-138 anti-flapping).
	if in.DefaultRouteVPN {
		if slug := strings.ToLower(strings.TrimSpace(in.LastCleanZoneSlug)); slug != "" {
			if z, ok := bySlug[slug]; ok && !z.IsCentre {
				return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: z, Source: "auto_vpn_held"}, nil
			}
		}
	}

	// 6. Fallback non-centre zone (e.g. overseas), else fail closed.
	if fallback != nil {
		return &ZoneResolutionResult{Status: ZoneResolutionResolved, Zone: fallback, Source: "fallback"}, nil
	}
	return &ZoneResolutionResult{Status: ZoneResolutionUnresolvedStrict, Source: "no_fallback"}, ErrEdgeZoneUnresolved
}

func (s *BerthZoneService) centreZoneIDs(ctx context.Context) (map[int64]bool, error) {
	zones, err := s.store.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]bool, 2)
	for _, z := range zones {
		if z.IsCentre {
			out[z.ID] = true
		}
	}
	return out, nil
}

// ResolveLogicalRoute builds a direct 1- or 2-hop logical route intent
// `(ingress_node_id, landing_node_id, service_tag="berth.h2c", traffic_class="interactive")`
// without synthesizing intermediate Berth transit hops. HarborFabric (`fabricd`) owns
// physical multi-hop path computation, carrier redlines, and failover.
//
// Preserves fail-closed reverse-tunnel liveness withdrawal: when `dstNode` uses
// `connect_mode=reverse_tunnel` and `liveReverseTunnels` reports it offline, returns
// `ErrNoRouteAvailable`.
func (s *BerthZoneService) ResolveLogicalRoute(
	ctx context.Context,
	srcNodeID, dstNodeID int64,
	liveReverseTunnels map[int64]bool,
) ([]edgeproto.RouteHop, int, error) {
	if srcNodeID <= 0 || dstNodeID <= 0 {
		return nil, 0, ErrEdgeZoneInvalid
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, 0, err
	}
	centreIDs, err := s.centreZoneIDs(ctx)
	if err != nil {
		return nil, 0, err
	}
	now := s.now()
	return buildLogicalRouteHops(nodes, s.snapshotFreshMeasured(now), srcNodeID, dstNodeID, liveReverseTunnels, false, now, s.HeartbeatFreshTTL(), centreIDs)
}

// FindShortestPath is retained as a compatibility alias for ResolveLogicalRoute.
// Physical multi-hop Dijkstra and intermediate transit chains are retired in favor of
// HarborFabric (`fabricd`) logical egress routing.
func (s *BerthZoneService) FindShortestPath(
	ctx context.Context,
	srcNodeID, dstNodeID int64,
	liveReverseTunnels map[int64]bool,
) ([]edgeproto.RouteHop, int, error) {
	return s.ResolveLogicalRoute(ctx, srcNodeID, dstNodeID, liveReverseTunnels)
}

func nodePrimaryRole(n *EdgeNode) string {
	for _, preferred := range []string{EdgeRoleLanding, EdgeRoleCompat, EdgeRoleIngressRelay, EdgeRoleMgmtEntry, EdgeRoleTransit} {
		if n.HasRole(preferred) {
			return preferred
		}
	}
	if len(n.Roles) > 0 {
		return n.Roles[0]
	}
	return ""
}

func landingHopRole(n *EdgeNode) string {
	if n.HasRole(EdgeRoleCompat) && !n.HasRole(EdgeRoleLanding) {
		return EdgeRoleCompat
	}
	return EdgeRoleLanding
}

func cleanDialAddr(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	return strings.TrimRight(s, "/")
}

func nodeDialAddr(n *EdgeNode) string {
	if n.TunnelAddr != "" {
		return cleanDialAddr(n.TunnelAddr)
	}
	return cleanDialAddr(n.PublicAddr)
}

const (
	defaultFabricLogicalCostMs = 50
	defaultReverseTunnelCostMs = 25
)

func measuredReverseTunnelRTT(measured map[int64]nodeMeasuredReport, srcNodeID, dstNodeID int64) (int, bool) {
	rep, ok := measured[srcNodeID]
	if !ok {
		return 0, false
	}
	// When the hub reports an authoritative liveReverseTunnels slice, require dstNodeID to be live.
	if rep.liveReverseTunnels != nil {
		hosted := false
		for _, id := range rep.liveReverseTunnels {
			if id == dstNodeID {
				hosted = true
				break
			}
		}
		if !hosted {
			return 0, false
		}
	}
	for _, m := range rep.links {
		if m.Reachable && m.TargetNodeID == dstNodeID && m.LinkClass == LinkClassReverseTunnel {
			rtt := m.RTTMs
			if rtt < 1 {
				rtt = 1
			}
			return rtt, true
		}
	}
	if rep.liveReverseTunnels != nil {
		return defaultReverseTunnelCostMs, true
	}
	return 0, false
}

func anyMeasuredNodeHostsReverseTunnel(measured map[int64]nodeMeasuredReport, dstNodeID int64) bool {
	for srcID := range measured {
		if _, ok := measuredReverseTunnelRTT(measured, srcID, dstNodeID); ok {
			return true
		}
	}
	return false
}

// isSignedBRT2HubHandoffChain reports whether chain is the tightly-scoped 3-hop
// Reverse-Tunnel Hub handoff: [ingress (direct) -> brt2_hub (direct) -> landing (reverse_tunnel)].
func isSignedBRT2HubHandoffChain(chain []edgeproto.RouteHop) bool {
	return len(chain) == 3 &&
		chain[1].LinkClass != LinkClassReverseTunnel &&
		chain[2].LinkClass == LinkClassReverseTunnel
}

// isAllowedLogicalRouteChain permits 1-hop self-landing, 2-hop logical intents, and the
// tightly-scoped 3-hop signed BRT2 hub handoff, while rejecting retired multi-hop transit chains.
func isAllowedLogicalRouteChain(chain []edgeproto.RouteHop) bool {
	return len(chain) <= 2 || isSignedBRT2HubHandoffChain(chain)
}

// buildLogicalRouteHops constructs a declarative 1-hop (same-node) or 2-hop (`[ingress, landing]`)
// route intent (plus live-telemetry-only BRT2 hub handoff for legacy NAT reverse-tunnel nodes).
//
// Legacy `berth_server_links` manual hops, weights, and RTT overrides are retired: HarborFabric
// (`fabricd`) exclusively owns physical multi-hop convergence, carrier redlines, and failover.
func buildLogicalRouteHops(
	nodes []EdgeNode,
	measured map[int64]nodeMeasuredReport,
	srcNodeID, dstNodeID int64,
	liveReverseTunnels map[int64]bool,
	allowDrainingDst bool,
	now time.Time,
	heartbeatFreshTTL time.Duration,
	centreZoneIDs map[int64]bool,
) ([]edgeproto.RouteHop, int, error) {
	var srcNode, dstNode *EdgeNode
	for i := range nodes {
		if nodes[i].ID == srcNodeID {
			srcNode = &nodes[i]
		}
		if nodes[i].ID == dstNodeID {
			dstNode = &nodes[i]
		}
	}
	if srcNode == nil || srcNode.Status != EdgeNodeStatusActive || centreZoneIDs[srcNode.ZoneID] {
		return nil, 0, ErrNoRouteAvailable
	}
	if !IsEdgeNodeHeartbeatFresh(srcNode, now, heartbeatFreshTTL) {
		return nil, 0, staleEdgeNodeError(srcNode, now, heartbeatFreshTTL)
	}
	if dstNode == nil || (dstNode.Status != EdgeNodeStatusActive && !(allowDrainingDst && dstNode.Status == EdgeNodeStatusDraining)) {
		return nil, 0, ErrNoRouteAvailable
	}
	if !IsEdgeNodeHeartbeatFresh(dstNode, now, heartbeatFreshTTL) {
		return nil, 0, staleEdgeNodeError(dstNode, now, heartbeatFreshTTL)
	}

	// Same-node self-landing (1 hop).
	if srcNodeID == dstNodeID {
		return []edgeproto.RouteHop{{
			NodeID:    srcNode.ID,
			NodeName:  srcNode.Name,
			Role:      nodePrimaryRole(srcNode),
			Addr:      nodeDialAddr(srcNode),
			LinkClass: LinkClassDirect,
		}}, 0, nil
	}

	isReverseLanding := dstNode.ConnectMode == ConnectModeReverseTunnel
	linkClass := LinkClassDirect
	cost := defaultFabricLogicalCostMs

	if isReverseLanding {
		if liveReverseTunnels != nil && !liveReverseTunnels[dstNodeID] {
			return nil, 0, ErrNoRouteAvailable
		}
		linkClass = LinkClassReverseTunnel
		if anyMeasuredNodeHostsReverseTunnel(measured, dstNodeID) {
			// 1. Direct 2-hop if srcNode itself hosts dstNode's live BRT2 tunnel.
			if rtt, hostedHere := measuredReverseTunnelRTT(measured, srcNodeID, dstNodeID); hostedHere {
				cost = rtt
			} else {
				// 2. Signed 3-hop BRT2 hub handoff from live hub telemetry only (no static server_links).
				var bestHub *EdgeNode
				var staleHubSample *EdgeNode
				bestCost := math.MaxInt
				for i := range nodes {
					hub := &nodes[i]
					if hub.ID == srcNodeID || hub.ID == dstNodeID || hub.Status != EdgeNodeStatusActive || hub.ConnectMode == ConnectModeReverseTunnel || centreZoneIDs[hub.ZoneID] {
						continue
					}
					rtt, ok := measuredReverseTunnelRTT(measured, hub.ID, dstNodeID)
					if !ok {
						continue
					}
					if !IsEdgeNodeHeartbeatFresh(hub, now, heartbeatFreshTTL) {
						if staleHubSample == nil {
							staleHubSample = hub
						}
						continue
					}
					totalCost := defaultFabricLogicalCostMs + rtt
					if bestHub == nil || totalCost < bestCost || (totalCost == bestCost && hub.ID < bestHub.ID) {
						bestHub = hub
						bestCost = totalCost
					}
				}
				if bestHub == nil {
					if staleHubSample != nil {
						return nil, 0, staleEdgeNodeError(staleHubSample, now, heartbeatFreshTTL)
					}
					return nil, 0, ErrNoRouteAvailable
				}
				return []edgeproto.RouteHop{
					{
						NodeID:    srcNode.ID,
						NodeName:  srcNode.Name,
						Role:      EdgeRoleIngressRelay,
						Addr:      nodeDialAddr(srcNode),
						LinkClass: LinkClassDirect,
					},
					{
						NodeID:    bestHub.ID,
						NodeName:  bestHub.Name,
						Role:      EdgeRoleIngressRelay,
						Addr:      nodeDialAddr(bestHub),
						LinkClass: LinkClassDirect,
					},
					{
						NodeID:    dstNode.ID,
						NodeName:  dstNode.Name,
						Role:      landingHopRole(dstNode),
						Addr:      nodeDialAddr(dstNode),
						LinkClass: LinkClassReverseTunnel,
					},
				}, bestCost, nil
			}
		} else {
			// No active hub reports a live reverse-tunnel session for dstNodeID:
			// fail closed instead of synthesizing an unroutable 2-hop route.
			return nil, 0, ErrNoRouteAvailable
		}
	}

	hops := []edgeproto.RouteHop{
		{
			NodeID:    srcNode.ID,
			NodeName:  srcNode.Name,
			Role:      EdgeRoleIngressRelay,
			Addr:      nodeDialAddr(srcNode),
			LinkClass: LinkClassDirect,
		},
		{
			NodeID:    dstNode.ID,
			NodeName:  dstNode.Name,
			Role:      landingHopRole(dstNode),
			Addr:      nodeDialAddr(dstNode),
			LinkClass: linkClass,
		},
	}
	return hops, cost, nil
}

// isZoneClientEntry reports whether an active node in a logical zone can directly
// accept client connections: any direct-mode node with a configured public_addr
// (or legacy ingress_relay role) serves as a zone entry without needing a separate role flag.
func isZoneClientEntry(n EdgeNode) bool {
	if n.Status != EdgeNodeStatusActive || n.ConnectMode == ConnectModeReverseTunnel {
		return false
	}
	if strings.TrimSpace(n.PublicAddr) != "" {
		return true
	}
	return n.HasRole(EdgeRoleIngressRelay)
}

// SelectBestIngressAndRoute picks the lowest-cost active zone entry node in clientZoneID
// and emits a signed logical 1- or 2-hop intent to landingNodeID (ZERO intermediate transit hops).
func (s *BerthZoneService) SelectBestIngressAndRoute(
	ctx context.Context,
	clientZoneID, landingNodeID int64,
	liveReverseTunnels map[int64]bool,
) (*EdgeNode, []edgeproto.RouteHop, int, error) {
	return s.SelectBestIngressAndRouteWithRTT(ctx, clientZoneID, landingNodeID, liveReverseTunnels, nil)
}

// SelectBestIngressAndRouteWithRTT picks the best active public zone entry node E in clientZoneID
// minimizing clientEntryRTTMs[E.ID] + logical_cost(E -> landingNodeID).
//
// Preserves public-node ingress eligibility (`isZoneClientEntry`) and reverse-tunnel liveness,
// while delegating all physical multi-hop forwarding and redlines to HarborFabric (`fabricd`).
func (s *BerthZoneService) SelectBestIngressAndRouteWithRTT(
	ctx context.Context,
	clientZoneID, landingNodeID int64,
	liveReverseTunnels map[int64]bool,
	clientEntryRTTMs map[int64]int,
) (*EdgeNode, []edgeproto.RouteHop, int, error) {
	return s.selectBestIngressAndRouteWithRTT(ctx, clientZoneID, landingNodeID, liveReverseTunnels, clientEntryRTTMs, false, nil, false)
}

// SelectBestIngressAndRouteExcluding picks the best active public zone entry node in clientZoneID
// with a usable client PublicAddr while skipping any ingress node IDs in excludedNodeIDs.
func (s *BerthZoneService) SelectBestIngressAndRouteExcluding(
	ctx context.Context,
	clientZoneID, landingNodeID int64,
	liveReverseTunnels map[int64]bool,
	clientEntryRTTMs map[int64]int,
	excludedNodeIDs map[int64]bool,
) (*EdgeNode, []edgeproto.RouteHop, int, error) {
	return s.selectBestIngressAndRouteWithRTT(ctx, clientZoneID, landingNodeID, liveReverseTunnels, clientEntryRTTMs, false, excludedNodeIDs, true)
}

// SelectBestNonCentreIngressAndRouteWithRTT selects the best fresh public ingress node
// across non-centre zones only (used for unpinned cross-zone fallback so centre_isvoro
// never serves tenant ingress traffic).
func (s *BerthZoneService) SelectBestNonCentreIngressAndRouteWithRTT(
	ctx context.Context,
	landingNodeID int64,
	liveReverseTunnels map[int64]bool,
	clientEntryRTTMs map[int64]int,
) (*EdgeNode, []edgeproto.RouteHop, int, error) {
	return s.selectBestIngressAndRouteWithRTT(ctx, 0, landingNodeID, liveReverseTunnels, clientEntryRTTMs, true, nil, false)
}

// SelectBestNonCentreIngressAndRouteExcluding selects the best fresh public ingress node
// with a usable client PublicAddr across non-centre zones while skipping excludedNodeIDs.
func (s *BerthZoneService) SelectBestNonCentreIngressAndRouteExcluding(
	ctx context.Context,
	landingNodeID int64,
	liveReverseTunnels map[int64]bool,
	clientEntryRTTMs map[int64]int,
	excludedNodeIDs map[int64]bool,
) (*EdgeNode, []edgeproto.RouteHop, int, error) {
	return s.selectBestIngressAndRouteWithRTT(ctx, 0, landingNodeID, liveReverseTunnels, clientEntryRTTMs, true, excludedNodeIDs, true)
}

func (s *BerthZoneService) selectBestIngressAndRouteWithRTT(
	ctx context.Context,
	clientZoneID, landingNodeID int64,
	liveReverseTunnels map[int64]bool,
	clientEntryRTTMs map[int64]int,
	excludeCentre bool,
	excludedNodeIDs map[int64]bool,
	requirePublicAddr bool,
) (*EdgeNode, []edgeproto.RouteHop, int, error) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, nil, 0, err
	}

	// Always load centre zone IDs so centre_isvoro can NEVER serve as tenant ingress
	// or intermediate BRT2 hub, regardless of whether clientZoneID is specified.
	centreZoneIDs, zErr := s.centreZoneIDs(ctx)
	if zErr != nil {
		return nil, nil, 0, zErr
	}
	_ = excludeCentre

	now := s.now()
	freshTTL := s.HeartbeatFreshTTL()

	var dstNode *EdgeNode
	for i := range nodes {
		if nodes[i].ID == landingNodeID {
			dstNode = &nodes[i]
			break
		}
	}
	if dstNode == nil || dstNode.Status != EdgeNodeStatusActive {
		return nil, nil, 0, ErrNoRouteAvailable
	}
	if !IsEdgeNodeHeartbeatFresh(dstNode, now, freshTTL) {
		return nil, nil, 0, staleEdgeNodeError(dstNode, now, freshTTL)
	}

	candidates := make([]EdgeNode, 0, 8)
	var staleIngressSample *EdgeNode
	for i := range nodes {
		n := nodes[i]
		if !isZoneClientEntry(n) {
			continue
		}
		if requirePublicAddr && strings.TrimSpace(n.PublicAddr) == "" {
			continue
		}
		if len(excludedNodeIDs) > 0 && excludedNodeIDs[n.ID] {
			continue
		}
		if centreZoneIDs[n.ZoneID] {
			continue
		}
		if clientZoneID > 0 && n.ZoneID != clientZoneID {
			continue
		}
		if !IsEdgeNodeHeartbeatFresh(&n, now, freshTTL) {
			if staleIngressSample == nil {
				cp := n
				staleIngressSample = &cp
			}
			continue
		}
		candidates = append(candidates, n)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })

	freshMeasured := s.snapshotFreshMeasured(now)

	var firstStaleErr error
	selectPass := func(allowBackupOnly bool) (*EdgeNode, []edgeproto.RouteHop, int) {
		var bestIngress *EdgeNode
		var bestHops []edgeproto.RouteHop
		bestCost := math.MaxInt

		for i := range candidates {
			c := &candidates[i]
			if !allowBackupOnly && c.ID != landingNodeID && parseEdgeNodeRoutingMeta(c).BackupOnly {
				continue
			}
			hops, pathCost, err := buildLogicalRouteHops(
				nodes, freshMeasured, c.ID, landingNodeID, liveReverseTunnels, false, now, freshTTL, centreZoneIDs,
			)
			if err != nil {
				if firstStaleErr == nil && errors.Is(err, ErrEdgeNodeStale) {
					firstStaleErr = err
				}
				continue
			}
			totalCost := pathCost
			if rtt, ok := clientEntryRTTMs[c.ID]; ok && rtt > 0 {
				totalCost += rtt
			}
			if totalCost < bestCost {
				bestCost = totalCost
				bestIngress = c
				bestHops = hops
			}
		}
		return bestIngress, bestHops, bestCost
	}

	// Pass 1 prefers normal fresh public ingress nodes; Pass 2 falls back to fresh backup_only
	// ingress nodes only if zero normal fresh public ingress nodes can reach landingNodeID.
	if bestIngress, bestHops, bestCost := selectPass(false); bestIngress != nil {
		return bestIngress, bestHops, bestCost, nil
	}
	if bestIngress, bestHops, bestCost := selectPass(true); bestIngress != nil {
		return bestIngress, bestHops, bestCost, nil
	}
	if firstStaleErr != nil {
		return nil, nil, 0, firstStaleErr
	}
	if staleIngressSample != nil {
		return nil, nil, 0, staleEdgeNodeError(staleIngressSample, now, freshTTL)
	}
	return nil, nil, 0, ErrNoRouteAvailable
}

// ---------- PostgreSQL BerthZoneStore ----------

type sqlZoneStore struct {
	db *sql.DB
}

func (s *sqlZoneStore) ListZones(ctx context.Context) ([]NetworkZone, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, slug, display_name, is_centre, default_mgmt_policy,
		       dns_hint_domains, geo_country_codes, created_at, updated_at
		FROM berth_network_zones
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]NetworkZone, 0, 8)
	for rows.Next() {
		var z NetworkZone
		if err := rows.Scan(
			&z.ID, &z.Slug, &z.DisplayName, &z.IsCentre, &z.DefaultMgmtPolicy,
			pq.Array(&z.DNSHintDomains), pq.Array(&z.GeoCountryCodes),
			&z.CreatedAt, &z.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if z.DNSHintDomains == nil {
			z.DNSHintDomains = []string{}
		}
		if z.GeoCountryCodes == nil {
			z.GeoCountryCodes = []string{}
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

func (s *sqlZoneStore) CreateZone(ctx context.Context, z NetworkZone) (*NetworkZone, error) {
	var created NetworkZone
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO berth_network_zones
			(slug, display_name, is_centre, default_mgmt_policy, dns_hint_domains, geo_country_codes)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, slug, display_name, is_centre, default_mgmt_policy,
		          dns_hint_domains, geo_country_codes, created_at, updated_at`,
		z.Slug, z.DisplayName, z.IsCentre, z.DefaultMgmtPolicy,
		pq.Array(z.DNSHintDomains), pq.Array(z.GeoCountryCodes),
	).Scan(
		&created.ID, &created.Slug, &created.DisplayName, &created.IsCentre, &created.DefaultMgmtPolicy,
		pq.Array(&created.DNSHintDomains), pq.Array(&created.GeoCountryCodes),
		&created.CreatedAt, &created.UpdatedAt,
	)
	if err != nil {
		return nil, mapZoneSQLError(err)
	}
	return &created, nil
}

const edgeNodeSelectCols = `
	id, name, zone_id, roles, public_addr, tunnel_addr, mgmt_entry_addr, connect_mode,
	provider_region, exit_ip, exit_country_code, exit_timezone, exit_locale, exit_asn_class,
	pubkey_ed25519, agent_cert_fingerprint, status, max_bytes_month, used_bytes_month,
	reserved_bytes_month, last_heartbeat_at, meta, created_at, updated_at`

func scanEdgeNode(sc interface{ Scan(...any) error }) (*EdgeNode, error) {
	var n EdgeNode
	var hb sql.NullTime
	var metaBytes []byte
	err := sc.Scan(
		&n.ID, &n.Name, &n.ZoneID, pq.Array(&n.Roles), &n.PublicAddr, &n.TunnelAddr, &n.MgmtEntryAddr, &n.ConnectMode,
		&n.ProviderRegion, &n.ExitIP, &n.ExitCountryCode, &n.ExitTimezone, &n.ExitLocale, &n.ExitASNClass,
		&n.PubkeyEd25519, &n.AgentCertFingerprint, &n.Status, &n.MaxBytesMonth, &n.UsedBytesMonth,
		&n.ReservedBytesMonth, &hb, &metaBytes, &n.CreatedAt, &n.UpdatedAt,
	)
	if err != nil {
		return nil, mapZoneSQLError(err)
	}
	if hb.Valid {
		t := hb.Time
		n.LastHeartbeatAt = &t
	}
	if len(metaBytes) > 0 {
		n.Meta = json.RawMessage(metaBytes)
	} else {
		n.Meta = json.RawMessage(`{}`)
	}
	if n.Roles == nil {
		n.Roles = []string{}
	}
	return &n, nil
}

func (s *sqlZoneStore) ListNodes(ctx context.Context) ([]EdgeNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+edgeNodeSelectCols+` FROM berth_edge_nodes ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]EdgeNode, 0, 16)
	for rows.Next() {
		n, err := scanEdgeNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (s *sqlZoneStore) GetNode(ctx context.Context, id int64) (*EdgeNode, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+edgeNodeSelectCols+` FROM berth_edge_nodes WHERE id = $1`, id)
	return scanEdgeNode(row)
}

func (s *sqlZoneStore) CreateNode(ctx context.Context, n EdgeNode) (*EdgeNode, error) {
	row := s.db.QueryRowContext(ctx, `
		INSERT INTO berth_edge_nodes (
			name, zone_id, roles, public_addr, tunnel_addr, mgmt_entry_addr, connect_mode,
			provider_region, exit_ip, exit_country_code, exit_timezone, exit_locale, exit_asn_class,
			pubkey_ed25519, agent_cert_fingerprint, status, max_bytes_month, meta
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		RETURNING `+edgeNodeSelectCols,
		n.Name, n.ZoneID, pq.Array(n.Roles), n.PublicAddr, n.TunnelAddr, n.MgmtEntryAddr, n.ConnectMode,
		n.ProviderRegion, n.ExitIP, n.ExitCountryCode, n.ExitTimezone, n.ExitLocale, n.ExitASNClass,
		n.PubkeyEd25519, n.AgentCertFingerprint, n.Status, n.MaxBytesMonth, string(n.Meta),
	)
	return scanEdgeNode(row)
}

func (s *sqlZoneStore) UpdateNode(ctx context.Context, n EdgeNode) (*EdgeNode, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var oldName string
	var oldMeta []byte
	if err := tx.QueryRowContext(ctx, `SELECT name, meta FROM berth_edge_nodes WHERE id = $1 FOR UPDATE`, n.ID).Scan(&oldName, &oldMeta); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	metaStr := strings.TrimSpace(string(n.Meta))
	if (metaStr == "" || metaStr == "{}" || metaStr == "null") && len(oldMeta) > 0 && string(oldMeta) != "{}" {
		metaStr = string(oldMeta)
	}
	if metaStr == "" {
		metaStr = "{}"
	}

	row := tx.QueryRowContext(ctx, `
		UPDATE berth_edge_nodes SET
			name = $2, zone_id = $3, roles = $4, public_addr = $5, tunnel_addr = $6,
			mgmt_entry_addr = $7, connect_mode = $8, provider_region = $9,
			exit_ip = $10, exit_country_code = $11, exit_timezone = $12, exit_locale = $13, exit_asn_class = $14,
			pubkey_ed25519 = $15, agent_cert_fingerprint = $16, status = $17,
			max_bytes_month = $18, meta = $19::jsonb, updated_at = NOW()
		WHERE id = $1
		RETURNING `+edgeNodeSelectCols,
		n.ID, n.Name, n.ZoneID, pq.Array(n.Roles), n.PublicAddr, n.TunnelAddr,
		n.MgmtEntryAddr, n.ConnectMode, n.ProviderRegion,
		n.ExitIP, n.ExitCountryCode, n.ExitTimezone, n.ExitLocale, n.ExitASNClass,
		n.PubkeyEd25519, n.AgentCertFingerprint, n.Status, n.MaxBytesMonth, metaStr,
	)
	updated, err := scanEdgeNode(row)
	if err != nil {
		return nil, err
	}

	if err := syncEdgeLandingProxiesOnNodeUpdate(ctx, tx, updated.ID, oldName, updated.Name); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

func syncEdgeLandingProxiesOnNodeUpdate(ctx context.Context, tx *sql.Tx, nodeID int64, oldName, newName string) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT p.id, p.name, p.host, COALESCE(g.grantee_user_id, 0)
		FROM proxies p
		LEFT JOIN berth_landing_node_grants g ON g.id = p.grant_id
		WHERE p.edge_node_id = $1
		  AND p.source_type = $2
		  AND p.deleted_at IS NULL
		ORDER BY p.id ASC
		FOR UPDATE OF p`,
		nodeID, ProxySourceTypeEdgeLandingGrant,
	)
	if err != nil {
		return err
	}
	type proxyRow struct {
		id            int64
		name          string
		host          string
		granteeUserID int64
	}
	var toInspect []proxyRow
	for rows.Next() {
		var r proxyRow
		if err := rows.Scan(&r.id, &r.name, &r.host, &r.granteeUserID); err != nil {
			_ = rows.Close()
			return err
		}
		toInspect = append(toInspect, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	canonicalHost := EdgeInternalProxyHost(nodeID)
	oldTrim := strings.TrimSpace(oldName)
	newTrim := strings.TrimSpace(newName)

	for _, r := range toInspect {
		nextName := r.name
		if oldTrim != "" && newTrim != "" && oldTrim != newTrim && r.granteeUserID > 0 {
			// Only rewrite when the proxy still carries the exact system-generated label;
			// preserve any custom alias the operator set in the Proxies view.
			if r.name == formatEdgeLandingProxyName(oldTrim, r.granteeUserID) {
				nextName = formatEdgeLandingProxyName(newTrim, r.granteeUserID)
			}
		}
		if nextName != r.name || r.host != canonicalHost {
			if _, err := tx.ExecContext(ctx, `
				UPDATE proxies
				SET name = $2, host = $3, updated_at = NOW()
				WHERE id = $1`,
				r.id, nextName, canonicalHost,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *sqlZoneStore) RecordHeartbeat(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error) {
	at = at.UTC().Truncate(time.Microsecond)
	if upd.SnapshotOnly {
		// Snapshot-only refresh preserves status, exit metadata, and all advertised
		// capability flags while monotonically advancing liveness timestamps.
		row := s.db.QueryRowContext(ctx, `
			UPDATE berth_edge_nodes SET
				last_heartbeat_at = CASE WHEN last_heartbeat_at IS NULL OR $2 >= last_heartbeat_at THEN $2 ELSE last_heartbeat_at END,
				updated_at = CASE WHEN last_heartbeat_at IS NULL OR $2 >= last_heartbeat_at THEN NOW() ELSE updated_at END
			WHERE id = $1
			RETURNING `+edgeNodeSelectCols,
			nodeID, at,
		)
		return scanEdgeNode(row)
	}
	var metaParam sql.NullString
	if trimmed := strings.TrimSpace(string(upd.Meta)); trimmed != "" && trimmed != "null" {
		metaParam = sql.NullString{String: trimmed, Valid: true}
	}
	row := s.db.QueryRowContext(ctx, `
		UPDATE berth_edge_nodes SET
			status = CASE
				WHEN last_heartbeat_at IS NOT NULL AND $9 < last_heartbeat_at THEN status
				WHEN status IN ('suspended', 'draining') OR $2 = '' THEN status
				ELSE $2
			END,
			exit_ip = CASE WHEN (last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at) AND $3 <> '' THEN $3 ELSE exit_ip END,
			exit_country_code = CASE WHEN (last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at) AND $4 <> '' THEN $4 ELSE exit_country_code END,
			exit_timezone = CASE WHEN (last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at) AND $5 <> '' THEN $5 ELSE exit_timezone END,
			exit_locale = CASE WHEN (last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at) AND $6 <> '' THEN $6 ELSE exit_locale END,
			exit_asn_class = CASE WHEN (last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at) AND $7 <> '' THEN $7 ELSE exit_asn_class END,
			meta = CASE
				WHEN last_heartbeat_at IS NOT NULL AND $9 < last_heartbeat_at THEN COALESCE(meta, '{}'::jsonb)
				WHEN $8::jsonb IS NOT NULL AND jsonb_typeof($8::jsonb) = 'object' THEN
					(CASE WHEN jsonb_typeof(meta) = 'object' THEN meta ELSE '{}'::jsonb END)
					|| jsonb_build_object(
						'oauth_h1_isolated', COALESCE(($8::jsonb->'oauth_h1_isolated') = 'true'::jsonb, false),
						'siwc_auth_mode', COALESCE(($8::jsonb->'siwc_auth_mode') = 'true'::jsonb, false),
						'zstd_request', COALESCE(($8::jsonb->'zstd_request') = 'true'::jsonb, false)
					)
					|| ($8::jsonb - 'oauth_h1_isolated' - 'siwc_auth_mode' - 'zstd_request')
				WHEN jsonb_typeof(meta) = 'object' AND (
					meta->'oauth_h1_isolated' IS NOT NULL
					OR meta->'siwc_auth_mode' IS NOT NULL
					OR meta->'zstd_request' IS NOT NULL
				) THEN
					meta || '{"oauth_h1_isolated":false,"siwc_auth_mode":false,"zstd_request":false}'::jsonb
				ELSE
					COALESCE(meta, '{}'::jsonb)
			END,
			last_heartbeat_at = CASE WHEN last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at THEN $9 ELSE last_heartbeat_at END,
			updated_at = CASE WHEN last_heartbeat_at IS NULL OR $9 >= last_heartbeat_at THEN NOW() ELSE updated_at END
		WHERE id = $1
		RETURNING `+edgeNodeSelectCols,
		nodeID, upd.Status, upd.ExitIP, upd.ExitCountryCode, upd.ExitTimezone,
		upd.ExitLocale, upd.ExitASNClass, metaParam, at,
	)
	return scanEdgeNode(row)
}

func (s *sqlZoneStore) ListLinks(ctx context.Context) ([]ServerLink, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, src_node_id, dst_node_id, direction, link_class, weight, rtt_ms, enabled, created_at, updated_at
		FROM berth_server_links
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]ServerLink, 0, 16)
	for rows.Next() {
		var l ServerLink
		if err := rows.Scan(
			&l.ID, &l.SrcNodeID, &l.DstNodeID, &l.Direction, &l.LinkClass,
			&l.Weight, &l.RTTMs, &l.Enabled, &l.CreatedAt, &l.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *sqlZoneStore) CreateLink(ctx context.Context, l ServerLink) (*ServerLink, error) {
	var created ServerLink
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO berth_server_links (src_node_id, dst_node_id, direction, link_class, weight, rtt_ms, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, src_node_id, dst_node_id, direction, link_class, weight, rtt_ms, enabled, created_at, updated_at`,
		l.SrcNodeID, l.DstNodeID, l.Direction, l.LinkClass, l.Weight, l.RTTMs, l.Enabled,
	).Scan(
		&created.ID, &created.SrcNodeID, &created.DstNodeID, &created.Direction, &created.LinkClass,
		&created.Weight, &created.RTTMs, &created.Enabled, &created.CreatedAt, &created.UpdatedAt,
	)
	if err != nil {
		return nil, mapZoneSQLError(err)
	}
	return &created, nil
}

func (s *sqlZoneStore) DeleteLink(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM berth_server_links WHERE id = $1`, id)
	if err != nil {
		return mapZoneSQLError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrEdgeZoneNotFound
	}
	return nil
}

func mapZoneSQLError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrEdgeZoneNotFound
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return fmt.Errorf("%w: %s", ErrEdgeZoneConflict, pqErr.Detail)
		case "23503", "23514":
			return fmt.Errorf("%w: %s", ErrEdgeZoneInvalid, pqErr.Message)
		}
	}
	return err
}

// ---------- In-Memory BerthZoneStore (for unit/E2E tests & standalone harnesses) ----------

type MemoryZoneStore struct {
	mu         sync.RWMutex
	nextZoneID int64
	nextNodeID int64
	nextLinkID int64
	zones      map[int64]NetworkZone
	nodes      map[int64]EdgeNode
	links      map[int64]ServerLink
}

// NewMemoryZoneStore creates an in-memory zone store pre-seeded with default Berth v2 zones.
func NewMemoryZoneStore(seedDefaults bool) *MemoryZoneStore {
	st := &MemoryZoneStore{
		zones: make(map[int64]NetworkZone),
		nodes: make(map[int64]EdgeNode),
		links: make(map[int64]ServerLink),
	}
	if seedDefaults {
		defaults := []NetworkZone{
			{Slug: "centre_isvoro", DisplayName: "Centre (Isvoro)", IsCentre: true, DefaultMgmtPolicy: "direct_allowed"},
			{Slug: "cn_mainland", DisplayName: "China Mainland", IsCentre: false, DefaultMgmtPolicy: "entry_required", GeoCountryCodes: []string{"CN"}},
			{Slug: "overseas", DisplayName: "Overseas", IsCentre: false, DefaultMgmtPolicy: "direct_preferred"},
			{Slug: "home_direct", DisplayName: "Home Direct", IsCentre: false, DefaultMgmtPolicy: "direct_preferred"},
		}
		for _, z := range defaults {
			_, _ = st.CreateZone(context.Background(), z)
		}
	}
	return st
}

func (m *MemoryZoneStore) ListZones(context.Context) ([]NetworkZone, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]NetworkZone, 0, len(m.zones))
	for _, z := range m.zones {
		out = append(out, z)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryZoneStore) CreateZone(_ context.Context, z NetworkZone) (*NetworkZone, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.zones {
		if existing.Slug == z.Slug {
			return nil, ErrEdgeZoneConflict
		}
		if z.IsCentre && existing.IsCentre {
			return nil, ErrEdgeZoneConflict
		}
	}
	m.nextZoneID++
	now := time.Now()
	z.ID = m.nextZoneID
	z.CreatedAt = now
	z.UpdatedAt = now
	m.zones[z.ID] = z
	cp := z
	return &cp, nil
}

func (m *MemoryZoneStore) ListNodes(context.Context) ([]EdgeNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]EdgeNode, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryZoneStore) GetNode(_ context.Context, id int64) (*EdgeNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[id]
	if !ok {
		return nil, ErrEdgeZoneNotFound
	}
	cp := n
	return &cp, nil
}

func (m *MemoryZoneStore) CreateNode(_ context.Context, n EdgeNode) (*EdgeNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.zones[n.ZoneID]; !ok {
		return nil, ErrEdgeZoneInvalid
	}
	for _, existing := range m.nodes {
		if existing.Name == n.Name {
			return nil, ErrEdgeZoneConflict
		}
	}
	m.nextNodeID++
	now := time.Now()
	n.ID = m.nextNodeID
	n.CreatedAt = now
	n.UpdatedAt = now
	m.nodes[n.ID] = n
	cp := n
	return &cp, nil
}

func (m *MemoryZoneStore) UpdateNode(_ context.Context, n EdgeNode) (*EdgeNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.nodes[n.ID]
	if !ok {
		return nil, ErrEdgeZoneNotFound
	}
	for id, existing := range m.nodes {
		if id != n.ID && existing.Name == n.Name {
			return nil, ErrEdgeZoneConflict
		}
	}
	metaStr := strings.TrimSpace(string(n.Meta))
	if (metaStr == "" || metaStr == "{}" || metaStr == "null") && len(cur.Meta) > 0 && string(cur.Meta) != "{}" {
		n.Meta = cur.Meta
	}
	n.CreatedAt = cur.CreatedAt
	n.UsedBytesMonth = cur.UsedBytesMonth
	n.ReservedBytesMonth = cur.ReservedBytesMonth
	n.LastHeartbeatAt = cur.LastHeartbeatAt
	n.UpdatedAt = time.Now()
	m.nodes[n.ID] = n
	cp := n
	return &cp, nil
}

func (m *MemoryZoneStore) RecordHeartbeat(_ context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error) {
	at = at.UTC().Truncate(time.Microsecond)
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.nodes[nodeID]
	if !ok {
		return nil, ErrEdgeZoneNotFound
	}
	if cur.LastHeartbeatAt != nil && at.Before(cur.LastHeartbeatAt.UTC().Truncate(time.Microsecond)) {
		cp := cur
		return &cp, nil
	}
	if !upd.SnapshotOnly {
		if cur.Status != EdgeNodeStatusSuspended && cur.Status != EdgeNodeStatusDraining && upd.Status != "" {
			cur.Status = upd.Status
		}
		if upd.ExitIP != "" {
			cur.ExitIP = upd.ExitIP
		}
		if upd.ExitCountryCode != "" {
			cur.ExitCountryCode = upd.ExitCountryCode
		}
		if upd.ExitTimezone != "" {
			cur.ExitTimezone = upd.ExitTimezone
		}
		if upd.ExitLocale != "" {
			cur.ExitLocale = upd.ExitLocale
		}
		if upd.ExitASNClass != "" {
			cur.ExitASNClass = upd.ExitASNClass
		}
		cur.Meta = mergeEdgeHeartbeatMeta(cur.Meta, upd.Meta)
	}
	t := at
	cur.LastHeartbeatAt = &t
	cur.UpdatedAt = at
	m.nodes[nodeID] = cur
	cp := cur
	return &cp, nil
}

func (m *MemoryZoneStore) ListLinks(context.Context) ([]ServerLink, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ServerLink, 0, len(m.links))
	for _, l := range m.links {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryZoneStore) CreateLink(_ context.Context, l ServerLink) (*ServerLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[l.SrcNodeID]; !ok {
		return nil, ErrEdgeZoneInvalid
	}
	if _, ok := m.nodes[l.DstNodeID]; !ok {
		return nil, ErrEdgeZoneInvalid
	}
	for _, ex := range m.links {
		if ex.SrcNodeID == l.SrcNodeID && ex.DstNodeID == l.DstNodeID {
			return nil, ErrEdgeZoneConflict
		}
	}
	m.nextLinkID++
	now := time.Now()
	l.ID = m.nextLinkID
	l.CreatedAt = now
	l.UpdatedAt = now
	m.links[l.ID] = l
	cp := l
	return &cp, nil
}

func (m *MemoryZoneStore) DeleteLink(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.links[id]; !ok {
		return ErrEdgeZoneNotFound
	}
	delete(m.links, id)
	return nil
}
