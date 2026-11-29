package service

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
)

func TestBuildProbePlanForLandingNode_SignsValidMultiIngressProbeTokens(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	memZones := NewMemoryZoneStore(false)
	zoneSvc := NewBerthZoneServiceWithStore(memZones)
	ctx := context.Background()

	zCN, err := zoneSvc.CreateZone(ctx, NetworkZone{Slug: "cn_mainland", DisplayName: "CN"})
	if err != nil {
		t.Fatalf("CreateZone CN: %v", err)
	}
	zOS, err := zoneSvc.CreateZone(ctx, NetworkZone{Slug: "overseas", DisplayName: "Overseas"})
	if err != nil {
		t.Fatalf("CreateZone OS: %v", err)
	}

	hb := time.Now().UTC()
	nCN, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "po0-gz",
		ZoneID:          zCN.ID,
		Roles:           []string{EdgeRoleIngressRelay},
		PublicAddr:      "http://81.71.126.162:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	if err != nil {
		t.Fatalf("CreateNode po0-gz: %v", err)
	}
	nHK, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "hyonix-hk",
		ZoneID:          zOS.ID,
		Roles:           []string{EdgeRoleIngressRelay, EdgeRoleTransit},
		PublicAddr:      "http://103.131.130.148:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
		Meta:            json.RawMessage(`{"probe_https_base":"https://hyonix-hk.itachi.fans"}`),
	})
	if err != nil {
		t.Fatalf("CreateNode hyonix-hk: %v", err)
	}
	nLanding, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "houston(zongze)",
		ZoneID:          zOS.ID,
		Roles:           []string{EdgeRoleLanding},
		ConnectMode:     ConnectModeReverseTunnel,
		ExitIP:          "68.77.201.112",
		ExitCountryCode: "US",
		ExitTimezone:    "America/Chicago",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}

	if _, err := zoneSvc.CreateLink(ctx, ServerLink{
		SrcNodeID: nCN.ID, DstNodeID: nHK.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 5, RTTMs: 10, Enabled: true,
	}); err != nil {
		t.Fatalf("CreateLink CN->HK: %v", err)
	}
	if _, err := zoneSvc.CreateLink(ctx, ServerLink{
		SrcNodeID: nHK.ID, DstNodeID: nLanding.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassReverseTunnel, Weight: 5, RTTMs: 180, Enabled: true,
	}); err != nil {
		t.Fatalf("CreateLink HK->Landing: %v", err)
	}

	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(nil), zoneSvc, nil, pub, priv, "k1")
	leaseSvc.SetReverseTunnelLive(nLanding.ID, true)

	plan, err := leaseSvc.BuildProbePlanForLandingNode(ctx, 1, 53, nLanding.ID)
	if err != nil {
		t.Fatalf("BuildProbePlanForLandingNode: %v", err)
	}
	if plan.Mode != "edge_direct" || plan.LandingNodeID != nLanding.ID || plan.ExitIP != "68.77.201.112" {
		t.Fatalf("unexpected plan header: %+v", plan)
	}
	if len(plan.Entries) != 2 {
		t.Fatalf("expected 2 reachable ingress entries (HK + CN), got %d: %+v", len(plan.Entries), plan.Entries)
	}
	// Lowest estimated RTT (HK: 180ms) must sort first, with browser HTTPS probe base populated.
	hkEntry := plan.Entries[0]
	if hkEntry.IngressNodeName != "hyonix-hk" || hkEntry.BrowserProbeBase != "https://hyonix-hk.itachi.fans" {
		t.Fatalf("unexpected HK entry: %+v", hkEntry)
	}
	claims, err := edgeproto.VerifyProbeToken(pub, hkEntry.ProbeToken, time.Now())
	if err != nil {
		t.Fatalf("VerifyProbeToken(HK): %v", err)
	}
	if claims.IngressNodeID != nHK.ID || claims.LandingNodeID != nLanding.ID || claims.ProbeTarget != edgeproto.ProbeTargetGstatic204 {
		t.Fatalf("unexpected HK claims: %+v", claims)
	}
	// CN entry must have CLI probe base and empty browser probe base (no 443 HTTPS on CN server).
	cnEntry := plan.Entries[1]
	if cnEntry.IngressNodeName != "po0-gz" || cnEntry.BrowserProbeBase != "" || cnEntry.CLIProbeBase != "http://81.71.126.162:19443" {
		t.Fatalf("unexpected CN entry: %+v", cnEntry)
	}
}
