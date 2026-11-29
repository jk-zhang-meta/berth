package edgeproto

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestProbeTokenSignVerifyAndIsolation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()
	claims := ProbeTokenClaims{
		JTI:           "probe-jti-1",
		UserID:        1,
		ProxyID:       53,
		IngressNodeID: 5,
		LandingNodeID: 10,
		RouteChain: []RouteHop{
			{NodeID: 5, NodeName: "hyonix-hk", Role: "ingress_relay", Addr: "103.131.130.148:19443", LinkClass: "direct"},
			{NodeID: 10, NodeName: "houston(zongze)", Role: "landing", LinkClass: "reverse_tunnel"},
		},
		ProbeTarget: ProbeTargetGstatic204,
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(60 * time.Second).Unix(),
	}

	tok, err := SignProbeToken(priv, "k1", claims)
	if err != nil {
		t.Fatalf("SignProbeToken: %v", err)
	}
	got, err := VerifyProbeToken(pub, tok, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("VerifyProbeToken: %v", err)
	}
	if got.LandingNodeID != 10 || got.ProxyID != 53 {
		t.Fatalf("unexpected verified claims: %+v", got)
	}

	// Probe token MUST NOT verify as a SessionLease!
	if _, err := VerifyLease(pub, tok, now.Add(10*time.Second)); err == nil {
		t.Fatalf("probe token must never pass VerifyLease")
	}

	// Expired token must fail.
	if _, err := VerifyProbeToken(pub, tok, now.Add(61*time.Second)); err == nil {
		t.Fatalf("expired probe token must fail")
	}

	// Arbitrary probe target must fail.
	bad := claims
	bad.ProbeTarget = "http://169.254.169.254/latest"
	if _, err := SignProbeToken(priv, "k1", bad); err == nil {
		t.Fatalf("arbitrary probe target must fail")
	}
}
