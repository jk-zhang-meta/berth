package edgeproto

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	probeTypeHeader       = "berth-probe+jwt"
	ProbeTargetGstatic204 = "gstatic_204"
	ProbeMaxTTLSeconds    = 120
)

// ProbeTokenClaims binds a short-lived, single-purpose Central-signed ticket
// authorizing ONLY a fixed `gstatic_204` latency probe along a signed Edge route.
// Distinct JWS `typ` (`berth-probe+jwt`) prevents replay against data-plane leases.
type ProbeTokenClaims struct {
	JTI           string     `json:"jti"`
	UserID        int64      `json:"user_id,omitempty"`
	ProxyID       int64      `json:"proxy_id,omitempty"`
	IngressNodeID int64      `json:"ingress_node_id"`
	LandingNodeID int64      `json:"landing_node_id"`
	ServiceTag    string     `json:"service_tag,omitempty"`
	TrafficClass  string     `json:"traffic_class,omitempty"`
	RouteChain    []RouteHop `json:"route_chain"`
	ProbeTarget   string     `json:"probe_target"`
	IssuedAt      int64      `json:"iat"`
	ExpiresAt     int64      `json:"exp"`
}

func (c *ProbeTokenClaims) Validate() error {
	if c == nil {
		return ErrLeaseInvalid
	}
	if strings.TrimSpace(c.JTI) == "" {
		return fmt.Errorf("%w: missing probe jti", ErrLeaseInvalid)
	}
	if c.IngressNodeID <= 0 || c.LandingNodeID <= 0 {
		return fmt.Errorf("%w: missing probe ingress_node_id or landing_node_id", ErrLeaseInvalid)
	}
	if len(c.RouteChain) == 0 || len(c.RouteChain) > 8 {
		return fmt.Errorf("%w: invalid probe route_chain length", ErrLeaseInvalid)
	}
	if c.RouteChain[0].NodeID != c.IngressNodeID || c.RouteChain[len(c.RouteChain)-1].NodeID != c.LandingNodeID {
		return fmt.Errorf("%w: probe route_chain endpoints disagree with ingress/landing ids", ErrLeaseInvalid)
	}
	if c.ProbeTarget != ProbeTargetGstatic204 {
		return fmt.Errorf("%w: unsupported probe_target %q", ErrLeaseInvalid, c.ProbeTarget)
	}
	if c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > ProbeMaxTTLSeconds {
		return fmt.Errorf("%w: invalid probe iat/exp window", ErrLeaseInvalid)
	}
	return nil
}

// SignProbeToken signs a ProbeTokenClaims into a compact EdDSA JWS (`typ: berth-probe+jwt`).
func SignProbeToken(priv ed25519.PrivateKey, kid string, claims ProbeTokenClaims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("%w: invalid ed25519 private key length", ErrLeaseInvalid)
	}
	if err := claims.Validate(); err != nil {
		return "", err
	}
	if kid == "" {
		pub := priv.Public().(ed25519.PublicKey)
		kid = KeyIDFromPublicKey(pub)
	}
	hdrBytes, err := json.Marshal(leaseJWSHeader{
		Alg: leaseAlgHeader,
		Typ: probeTypeHeader,
		Kid: kid,
	})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(hdrBytes) + "." + enc.EncodeToString(payloadBytes)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + enc.EncodeToString(sig), nil
}

// VerifyProbeToken verifies a compact EdDSA `berth-probe+jwt` signature and validity window.
func VerifyProbeToken(pub ed25519.PublicKey, token string, now time.Time) (*ProbeTokenClaims, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 public key length", ErrLeaseInvalid)
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 JWS segments", ErrLeaseInvalid)
	}
	enc := base64.RawURLEncoding
	hdrBytes, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid header encoding", ErrLeaseInvalid)
	}
	var hdr leaseJWSHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: invalid header json", ErrLeaseInvalid)
	}
	if hdr.Alg != leaseAlgHeader || hdr.Typ != probeTypeHeader {
		return nil, fmt.Errorf("%w: unexpected probe alg/typ", ErrLeaseInvalid)
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrLeaseSignatureInvalid
	}
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), sig) {
		return nil, ErrLeaseSignatureInvalid
	}
	payloadBytes, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding", ErrLeaseInvalid)
	}
	var claims ProbeTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid payload json", ErrLeaseInvalid)
	}
	if err := claims.Validate(); err != nil {
		return nil, err
	}
	nowUnix := now.Unix()
	if nowUnix >= claims.ExpiresAt {
		return nil, ErrLeaseExpired
	}
	if nowUnix+leaseClockSkewSeconds < claims.IssuedAt {
		return nil, ErrLeaseNotYetValid
	}
	return &claims, nil
}
