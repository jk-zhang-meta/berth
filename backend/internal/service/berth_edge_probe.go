package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
)

const defaultEdgeProbeTokenTTL = 60 * time.Second

// EdgeProbeEntry describes one reachable Ingress hop and its short-lived
// Central-signed `berth-probe+jwt` ticket to probe `gstatic/generate_204`
// through a specific Landing node from the user's real browser or `bh` CLI.
type EdgeProbeEntry struct {
	IngressNodeID    int64    `json:"ingress_node_id"`
	IngressNodeName  string   `json:"ingress_node_name"`
	ZoneSlug         string   `json:"zone_slug"`
	BrowserProbeBase string   `json:"browser_probe_base,omitempty"`
	CLIProbeBase     string   `json:"cli_probe_base,omitempty"`
	ServiceTag       string   `json:"service_tag,omitempty"`
	TrafficClass     string   `json:"traffic_class,omitempty"`
	RouteHops        []string `json:"route_hops"`
	EstimatedRTTMs   int      `json:"estimated_rtt_ms"`
	ProbeToken       string   `json:"probe_token"`
	ExpiresAt        int64    `json:"expires_at"`
}

// EdgeProbeTargetPlan returns the direct-probe plan for a proxy or landing node.
// For ordinary external HTTP/SOCKS5 proxies, Mode is `central_fallback` so the
// frontend safely falls back to the existing Central proxy test endpoint without
// ever exposing external proxy credentials to the browser.
type EdgeProbeTargetPlan struct {
	Mode            string           `json:"mode"` // "edge_direct" | "central_fallback"
	ProxyID         int64            `json:"proxy_id,omitempty"`
	LandingNodeID   int64            `json:"landing_node_id,omitempty"`
	LandingNodeName string           `json:"landing_node_name,omitempty"`
	ExitIP          string           `json:"exit_ip,omitempty"`
	ExitCountryCode string           `json:"exit_country_code,omitempty"`
	ExitTimezone    string           `json:"exit_timezone,omitempty"`
	Status          string           `json:"status,omitempty"`
	Entries         []EdgeProbeEntry `json:"entries"`
}

func extractBrowserProbeBase(meta json.RawMessage) string {
	if len(meta) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(meta, &m); err != nil {
		return ""
	}
	raw, _ := m["probe_https_base"].(string)
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if !strings.HasPrefix(trimmed, "https://") {
		return ""
	}
	return trimmed
}

// BuildProbePlanForLandingNode plans routes from every active Ingress node to
// landingNodeID and mints 60-second `berth-probe+jwt` tickets for each entry.
func (s *BerthEdgeLeaseService) BuildProbePlanForLandingNode(
	ctx context.Context,
	userID, proxyID, landingNodeID int64,
) (*EdgeProbeTargetPlan, error) {
	if s == nil || s.zones == nil {
		return nil, fmt.Errorf("berth edge service unavailable")
	}
	if len(s.privKey) == 0 {
		return nil, fmt.Errorf("berth edge signing key unavailable")
	}
	zones, err := s.zones.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	zoneSlugByID := make(map[int64]string, len(zones))
	centreZoneIDs := make(map[int64]bool, 2)
	for _, z := range zones {
		zoneSlugByID[z.ID] = z.Slug
		if z.IsCentre {
			centreZoneIDs[z.ID] = true
		}
	}
	nodes, err := s.zones.ListNodes(ctx)
	if err != nil {
		return nil, err
	}

	var landing *EdgeNode
	for i := range nodes {
		if nodes[i].ID == landingNodeID {
			landing = &nodes[i]
			break
		}
	}
	if landing == nil {
		return nil, fmt.Errorf("landing node %d not found", landingNodeID)
	}

	plan := &EdgeProbeTargetPlan{
		Mode:            "edge_direct",
		ProxyID:         proxyID,
		LandingNodeID:   landing.ID,
		LandingNodeName: landing.Name,
		ExitIP:          strings.TrimSpace(landing.ExitIP),
		ExitCountryCode: strings.ToUpper(strings.TrimSpace(landing.ExitCountryCode)),
		ExitTimezone:    strings.TrimSpace(landing.ExitTimezone),
		Status:          landing.Status,
		Entries:         make([]EdgeProbeEntry, 0, 8),
	}

	if landing.Status != EdgeNodeStatusActive && landing.Status != EdgeNodeStatusDraining {
		return plan, nil
	}
	if !landing.HasRole(EdgeRoleLanding) && !landing.HasRole(EdgeRoleCompat) {
		return plan, nil
	}

	now := s.now().UTC()
	exp := now.Add(defaultEdgeProbeTokenTTL)
	freshTTL := s.zones.HeartbeatFreshTTL()
	if !IsEdgeNodeHeartbeatFresh(landing, now, freshTTL) {
		return plan, nil
	}
	freshMeasured := s.zones.snapshotFreshMeasured(now)
	liveRev := s.liveTunnelsSnapshot(nil)

	for i := range nodes {
		ing := &nodes[i]
		if !isZoneClientEntry(*ing) || centreZoneIDs[ing.ZoneID] || !IsEdgeNodeHeartbeatFresh(ing, now, freshTTL) {
			continue
		}
		// Use the exact same logical (ingress -> landing) intent builder as production routing;
		// HarborFabric (`fabricd`) converges optimal multi-hop physical paths under redlines.
		hops, pathCost, rErr := buildLogicalRouteHops(nodes, freshMeasured, ing.ID, landing.ID, liveRev, true, now, freshTTL, centreZoneIDs)
		if rErr != nil || len(hops) == 0 {
			continue
		}
		claims := edgeproto.ProbeTokenClaims{
			JTI:           "probe_" + uuid.NewString(),
			UserID:        userID,
			ProxyID:       proxyID,
			IngressNodeID: ing.ID,
			LandingNodeID: landing.ID,
			ServiceTag:    edgeproto.DefaultFabricServiceTag,
			TrafficClass:  edgeproto.DefaultFabricTrafficClass,
			RouteChain:    hops,
			ProbeTarget:   edgeproto.ProbeTargetGstatic204,
			IssuedAt:      now.Unix(),
			ExpiresAt:     exp.Unix(),
		}
		tok, sErr := edgeproto.SignProbeToken(s.privKey, s.keyID, claims)
		if sErr != nil {
			continue
		}
		hopNames := make([]string, 0, len(hops))
		for _, h := range hops {
			if strings.TrimSpace(h.NodeName) != "" {
				hopNames = append(hopNames, h.NodeName)
			} else {
				hopNames = append(hopNames, fmt.Sprintf("node-%d", h.NodeID))
			}
		}
		plan.Entries = append(plan.Entries, EdgeProbeEntry{
			IngressNodeID:    ing.ID,
			IngressNodeName:  ing.Name,
			ZoneSlug:         zoneSlugByID[ing.ZoneID],
			BrowserProbeBase: extractBrowserProbeBase(ing.Meta),
			CLIProbeBase:     strings.TrimRight(strings.TrimSpace(ing.PublicAddr), "/"),
			ServiceTag:       edgeproto.DefaultFabricServiceTag,
			TrafficClass:     edgeproto.DefaultFabricTrafficClass,
			RouteHops:        hopNames,
			EstimatedRTTMs:   pathCost,
			ProbeToken:       tok,
			ExpiresAt:        exp.Unix(),
		})
	}

	sort.Slice(plan.Entries, func(i, j int) bool {
		if plan.Entries[i].EstimatedRTTMs != plan.Entries[j].EstimatedRTTMs {
			return plan.Entries[i].EstimatedRTTMs < plan.Entries[j].EstimatedRTTMs
		}
		return plan.Entries[i].IngressNodeID < plan.Entries[j].IngressNodeID
	})
	return plan, nil
}

// BuildProbePlanForProxy resolves a proxy ID to its backing Edge Landing node
// (when `proxies.host` is `*.edge.internal`) or returns `central_fallback` for
// ordinary external HTTP/SOCKS5 proxies.
func (s *BerthEdgeLeaseService) BuildProbePlanForProxy(
	ctx context.Context,
	userID, proxyID int64,
) (*EdgeProbeTargetPlan, error) {
	if s == nil || s.zones == nil {
		return nil, fmt.Errorf("berth edge service unavailable")
	}
	if proxyID <= 0 {
		return nil, fmt.Errorf("invalid proxy_id")
	}
	db := s.telemetryDB
	if db == nil {
		if sqlStore, ok := s.store.(*sqlEdgeLeaseStore); ok {
			db = sqlStore.db
		}
	}
	if db == nil {
		return &EdgeProbeTargetPlan{
			Mode:    "central_fallback",
			ProxyID: proxyID,
			Entries: []EdgeProbeEntry{},
		}, nil
	}

	var host, exitIP, exitCC, exitTZ string
	err := db.QueryRowContext(
		ctx,
		`SELECT COALESCE(host, ''), COALESCE(exit_ip, ''), COALESCE(exit_country_code, ''), COALESCE(exit_timezone, '') FROM proxies WHERE id = $1`,
		proxyID,
	).Scan(&host, &exitIP, &exitCC, &exitTZ)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("proxy %d not found", proxyID)
		}
		return nil, err
	}

	nodeName, isEdge := ParseEdgeInternalNodeName("https://" + strings.TrimSpace(host))
	if !isEdge {
		return &EdgeProbeTargetPlan{
			Mode:            "central_fallback",
			ProxyID:         proxyID,
			ExitIP:          strings.TrimSpace(exitIP),
			ExitCountryCode: strings.ToUpper(strings.TrimSpace(exitCC)),
			ExitTimezone:    strings.TrimSpace(exitTZ),
			Entries:         []EdgeProbeEntry{},
		}, nil
	}

	nodes, err := s.zones.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	landing := findEdgeLandingNode(nodes, nodeName)
	if landing == nil {
		return &EdgeProbeTargetPlan{
			Mode:            "central_fallback",
			ProxyID:         proxyID,
			ExitIP:          strings.TrimSpace(exitIP),
			ExitCountryCode: strings.ToUpper(strings.TrimSpace(exitCC)),
			ExitTimezone:    strings.TrimSpace(exitTZ),
			Entries:         []EdgeProbeEntry{},
		}, nil
	}
	return s.BuildProbePlanForLandingNode(ctx, userID, proxyID, landing.ID)
}

// BuildUserProbePlans returns signed probe plans for every active landing node
// authorized for userID (all active landing nodes for admins; active granted
// landing nodes for standard users). Optionally filters to requestedLandingNodeID.
func (s *BerthEdgeLeaseService) BuildUserProbePlans(
	ctx context.Context,
	userID int64,
	isAdmin bool,
	requestedLandingNodeID int64,
) ([]EdgeProbeTargetPlan, error) {
	return s.BuildUserProbePlansForTarget(ctx, userID, isAdmin, requestedLandingNodeID, 0)
}

// BuildUserProbePlansForTarget resolves signed probe plans for userID filtered by
// optional requestedLandingNodeID and/or requestedProxyID, redacting admin landing
// node exit IPs whenever !isAdmin.
func (s *BerthEdgeLeaseService) BuildUserProbePlansForTarget(
	ctx context.Context,
	userID int64,
	isAdmin bool,
	requestedLandingNodeID int64,
	requestedProxyID int64,
) ([]EdgeProbeTargetPlan, error) {
	if s == nil || s.zones == nil {
		return nil, fmt.Errorf("berth edge service unavailable")
	}

	if requestedProxyID > 0 && requestedLandingNodeID <= 0 {
		if isAdmin {
			plan, err := s.BuildProbePlanForProxy(ctx, userID, requestedProxyID)
			if err != nil {
				return nil, err
			}
			return []EdgeProbeTargetPlan{*plan}, nil
		}
		if s.grants == nil {
			return []EdgeProbeTargetPlan{{
				Mode:    "central_fallback",
				ProxyID: requestedProxyID,
				Entries: []EdgeProbeEntry{},
			}}, nil
		}
		grants, err := s.grants.ListUserGrants(ctx, userID)
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		for _, g := range grants {
			if g.Status != GrantStatusActive || (g.ExpiresAt != nil && !g.ExpiresAt.After(now)) {
				continue
			}
			if g.ProxyID != nil && *g.ProxyID == requestedProxyID {
				plan, pErr := s.BuildProbePlanForLandingNode(ctx, userID, requestedProxyID, g.NodeID)
				if pErr != nil {
					return nil, pErr
				}
				plan.ExitIP = ""
				return []EdgeProbeTargetPlan{*plan}, nil
			}
		}
		return []EdgeProbeTargetPlan{{
			Mode:    "central_fallback",
			ProxyID: requestedProxyID,
			Entries: []EdgeProbeEntry{},
		}}, nil
	}

	allowedIDs := make(map[int64]bool)
	proxyIDByNode := make(map[int64]int64)
	if !isAdmin {
		if s.grants == nil {
			return []EdgeProbeTargetPlan{}, nil
		}
		grants, err := s.grants.ListUserGrants(ctx, userID)
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		for _, g := range grants {
			if g.Status == GrantStatusActive && (g.ExpiresAt == nil || g.ExpiresAt.After(now)) {
				allowedIDs[g.NodeID] = true
				if g.ProxyID != nil && *g.ProxyID > 0 && proxyIDByNode[g.NodeID] == 0 {
					proxyIDByNode[g.NodeID] = *g.ProxyID
				}
			}
		}
		if len(allowedIDs) == 0 {
			return []EdgeProbeTargetPlan{}, nil
		}
	}

	nodes, err := s.zones.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	plans := make([]EdgeProbeTargetPlan, 0, 8)
	for _, n := range nodes {
		if n.Status != EdgeNodeStatusActive && n.Status != EdgeNodeStatusDraining {
			continue
		}
		if !n.HasRole(EdgeRoleLanding) && !n.HasRole(EdgeRoleCompat) {
			continue
		}
		if !isAdmin && !allowedIDs[n.ID] {
			continue
		}
		if requestedLandingNodeID > 0 && n.ID != requestedLandingNodeID {
			continue
		}
		proxyID := requestedProxyID
		if proxyID <= 0 {
			proxyID = proxyIDByNode[n.ID]
		}
		plan, pErr := s.BuildProbePlanForLandingNode(ctx, userID, proxyID, n.ID)
		if pErr != nil {
			continue
		}
		if !isAdmin {
			plan.ExitIP = ""
		}
		plans = append(plans, *plan)
	}
	return plans, nil
}
