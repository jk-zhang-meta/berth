package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
)

const (
	defaultFabricSocketPath    = "/run/harbor-fabric/fabricd.sock"
	defaultFabricTenantID      = "default"
	defaultFabricBusinessID    = "berth-edge"
	defaultFabricBHE1Tag       = "berth.bhe1"
	defaultFabricBHE1RegAddr   = "127.0.0.1:18444"
	defaultFabricBHE1Upstream  = "172.18.0.1:443"
	defaultFabricMaxConns         = 1024
	defaultFabricRenewInterval    = 20 * time.Second
	defaultFabricServiceTTLSec    = 60
	defaultFabricIdleTimeout      = 180 * time.Second
	defaultFabricHalfCloseTimeout = 30 * time.Second
)

// BerthFabricBHE1Config configures Berth Central's HarborFabric `berth.bhe1`
// terminal registration and BHE1/TLS demux listener.
type BerthFabricBHE1Config struct {
	SocketPath       string
	ListenAddr       string
	RegisterAddr     string
	UpstreamAddr     string
	TenantID         string
	BusinessID       string
	ServiceTag       string
	MaxConns         int
	RenewInterval    time.Duration
	ServiceTTLSecs   uint64
	IdleTimeout      time.Duration
	HalfCloseTimeout time.Duration
	LookupPubKey     func(ctx context.Context, nodeID int64) (ed25519.PublicKey, error)
}

// BerthFabricBHE1ConfigFromEnv loads HarborFabric BHE1 bridge configuration from
// environment variables. Returns (cfg, false) when BERTH_FABRIC_BHE1_LISTEN is empty.
func BerthFabricBHE1ConfigFromEnv(lookup func(ctx context.Context, nodeID int64) (ed25519.PublicKey, error)) (BerthFabricBHE1Config, bool) {
	listenAddr := strings.TrimSpace(os.Getenv("BERTH_FABRIC_BHE1_LISTEN"))
	if listenAddr == "" {
		return BerthFabricBHE1Config{}, false
	}
	cfg := BerthFabricBHE1Config{
		SocketPath:     envOrDefault("BERTH_FABRIC_SOCKET", defaultFabricSocketPath),
		ListenAddr:     listenAddr,
		RegisterAddr:   envOrDefault("BERTH_FABRIC_BHE1_REGISTER_ADDR", defaultFabricBHE1RegAddr),
		UpstreamAddr:   envOrDefault("BERTH_FABRIC_BHE1_UPSTREAM", defaultFabricBHE1Upstream),
		TenantID:       envOrDefault("BERTH_FABRIC_TENANT_ID", defaultFabricTenantID),
		BusinessID:     envOrDefault("BERTH_FABRIC_BUSINESS_ID", defaultFabricBusinessID),
		ServiceTag:     envOrDefault("BERTH_FABRIC_BHE1_SERVICE_TAG", defaultFabricBHE1Tag),
		MaxConns:       defaultFabricMaxConns,
		RenewInterval:  defaultFabricRenewInterval,
		ServiceTTLSecs: defaultFabricServiceTTLSec,
		LookupPubKey:   lookup,
	}
	return cfg, true
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// BerthFabricBHE1Bridge exposes a local TCP listener registered as `berth.bhe1`
// on the host's HarborFabric daemon (`fabricd.sock`). Incoming connections that
// start with the 4-byte `BHE1` magic have their Ed25519 attestation verified and
// stripped (with replay protection) before splicing to the HTTPS upstream; raw
// TLS streams (e.g. Edge `CentralClient` over `berth.bhe1`) are spliced verbatim.
type BerthFabricBHE1Bridge struct {
	cfg        BerthFabricBHE1Config
	authToken  string
	httpClient *http.Client
	nonceGuard *edgeproto.NonceGuard
	ln         net.Listener
	sem        chan struct{}

	mu                       sync.Mutex
	leaseID                  string
	serviceID                string
	serviceMappingGeneration uint64
	activeConns              map[net.Conn]struct{}
	cancel                   context.CancelFunc
	wg                       sync.WaitGroup
}

// NewBerthFabricBHE1Bridge validates cfg and initializes the bridge without starting goroutines.
func NewBerthFabricBHE1Bridge(cfg BerthFabricBHE1Config) (*BerthFabricBHE1Bridge, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, errors.New("berth fabric bhe1: listen_addr is required")
	}
	if strings.TrimSpace(cfg.UpstreamAddr) == "" {
		return nil, errors.New("berth fabric bhe1: upstream_addr is required")
	}
	if strings.TrimSpace(cfg.RegisterAddr) == "" {
		cfg.RegisterAddr = defaultFabricBHE1RegAddr
	}
	host, port, err := net.SplitHostPort(cfg.RegisterAddr)
	if err != nil || port == "" || port == "0" {
		return nil, fmt.Errorf("berth fabric bhe1: invalid register_addr %q", cfg.RegisterAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("berth fabric bhe1: register_addr %q must be loopback", cfg.RegisterAddr)
	}
	if strings.TrimSpace(cfg.SocketPath) == "" {
		cfg.SocketPath = defaultFabricSocketPath
	}
	if strings.TrimSpace(cfg.TenantID) == "" {
		cfg.TenantID = defaultFabricTenantID
	}
	if strings.TrimSpace(cfg.BusinessID) == "" {
		cfg.BusinessID = defaultFabricBusinessID
	}
	if strings.TrimSpace(cfg.ServiceTag) == "" {
		cfg.ServiceTag = defaultFabricBHE1Tag
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultFabricMaxConns
	}
	if cfg.RenewInterval <= 0 {
		cfg.RenewInterval = defaultFabricRenewInterval
	}
	if cfg.ServiceTTLSecs == 0 {
		cfg.ServiceTTLSecs = defaultFabricServiceTTLSec
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultFabricIdleTimeout
	}
	if cfg.HalfCloseTimeout <= 0 {
		cfg.HalfCloseTimeout = defaultFabricHalfCloseTimeout
	}

	var tokBytes [32]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return nil, fmt.Errorf("berth fabric bhe1: generate auth token: %w", err)
	}
	sockPath := strings.TrimPrefix(cfg.SocketPath, "unix://")
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}

	return &BerthFabricBHE1Bridge{
		cfg:         cfg,
		authToken:   hex.EncodeToString(tokBytes[:]),
		httpClient:  &http.Client{Transport: tr, Timeout: 5 * time.Second},
		nonceGuard:  edgeproto.NewNonceGuard(30*time.Second, 90*time.Second, 8192),
		sem:         make(chan struct{}, cfg.MaxConns),
		activeConns: make(map[net.Conn]struct{}),
	}, nil
}

// Start binds the TCP listener, performs an initial best-effort registration with
// `fabricd`, and spawns the accept and periodic lease-renewal loops.
func (b *BerthFabricBHE1Bridge) Start(parentCtx context.Context) error {
	ln, err := net.Listen("tcp", b.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("berth fabric bhe1: listen %s: %w", b.cfg.ListenAddr, err)
	}
	b.ln = ln
	ctx, cancel := context.WithCancel(parentCtx)
	b.cancel = cancel

	if err := b.syncRegistration(ctx); err != nil {
		log.Printf("Berth-v2: initial HarborFabric %s registration deferred (will retry): %v", b.cfg.ServiceTag, err)
	} else {
		log.Printf("Berth-v2: registered HarborFabric %s -> %s (listening on %s -> upstream %s)",
			b.cfg.ServiceTag, b.cfg.RegisterAddr, ln.Addr().String(), b.cfg.UpstreamAddr)
	}

	b.wg.Add(2)
	go func() {
		defer b.wg.Done()
		b.acceptLoop(ctx)
	}()
	go func() {
		defer b.wg.Done()
		b.renewLoop(ctx)
	}()
	return nil
}

// Addr returns the bound listener address after Start succeeds.
func (b *BerthFabricBHE1Bridge) Addr() net.Addr {
	if b.ln == nil {
		return nil
	}
	return b.ln.Addr()
}

// Stop closes the listener and all active connections, waiting for background loops and handlers to exit.
func (b *BerthFabricBHE1Bridge) Stop() {
	if b.cancel != nil {
		b.cancel()
	}
	if b.ln != nil {
		_ = b.ln.Close()
	}
	b.mu.Lock()
	conns := make([]net.Conn, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	b.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	b.wg.Wait()
}

func (b *BerthFabricBHE1Bridge) trackConn(c net.Conn) {
	b.mu.Lock()
	b.activeConns[c] = struct{}{}
	b.mu.Unlock()
}

func (b *BerthFabricBHE1Bridge) untrackConn(c net.Conn) {
	b.mu.Lock()
	delete(b.activeConns, c)
	b.mu.Unlock()
}

func (b *BerthFabricBHE1Bridge) acceptLoop(ctx context.Context) {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case b.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		b.trackConn(conn)
		b.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				b.untrackConn(c)
				_ = c.Close()
				<-b.sem
				b.wg.Done()
			}()
			b.handleConn(ctx, c)
		}(conn)
	}
}

func (b *BerthFabricBHE1Bridge) handleConn(ctx context.Context, client net.Conn) {
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	var peek [4]byte
	if _, err := io.ReadFull(client, peek[:]); err != nil {
		return
	}

	var reader io.Reader = client
	if string(peek[:]) == edgeproto.BHE1Magic {
		if b.cfg.LookupPubKey == nil {
			return
		}
		lookupCtx, lookupCancel := context.WithTimeout(ctx, 5*time.Second)
		prefaced := io.MultiReader(bytes.NewReader(peek[:]), client)
		_, verifyErr := edgeproto.ReadAndVerifyPreface(prefaced, func(nodeID int64) (ed25519.PublicKey, error) {
			return b.cfg.LookupPubKey(lookupCtx, nodeID)
		}, b.nonceGuard, time.Now())
		lookupCancel()
		if verifyErr != nil {
			log.Printf("Berth-v2: rejected BHE1 preface on %s: %v", b.cfg.ServiceTag, verifyErr)
			return
		}
	} else {
		reader = io.MultiReader(bytes.NewReader(peek[:]), client)
	}
	_ = client.SetReadDeadline(time.Time{})

	var dialer net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	upstream, err := dialer.DialContext(dialCtx, "tcp", b.cfg.UpstreamAddr)
	cancel()
	if err != nil {
		return
	}
	b.trackConn(upstream)
	defer func() {
		b.untrackConn(upstream)
		_ = upstream.Close()
	}()
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}

	idle := b.cfg.IdleTimeout
	halfClose := b.cfg.HalfCloseTimeout
	done := make(chan struct{}, 2)
	// Shared activity deadline across both sockets so long-lived one-way transfers
	// (e.g. SSE responses) keep both directions alive while truly idle connections expire.
	touch := func() {
		dl := time.Now().Add(idle)
		_ = client.SetDeadline(dl)
		_ = upstream.SetDeadline(dl)
	}
	touch()
	go func() {
		copyWithSharedIdle(upstream, reader, touch)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		copyWithSharedIdle(client, upstream, touch)
		closeWrite(client)
		done <- struct{}{}
	}()

	select {
	case <-ctx.Done():
		_ = client.Close()
		_ = upstream.Close()
		<-done
		<-done
		return
	case <-done:
	}

	// One half closed: give the reverse direction a bounded drain period so stalled
	// half-closed connections cannot retain semaphore capacity indefinitely.
	drainDeadline := time.Now().Add(halfClose)
	_ = client.SetDeadline(drainDeadline)
	_ = upstream.SetDeadline(drainDeadline)
	select {
	case <-done:
	case <-ctx.Done():
		_ = client.Close()
		_ = upstream.Close()
		<-done
	case <-time.After(halfClose + 50*time.Millisecond):
		_ = client.Close()
		_ = upstream.Close()
		<-done
	}
}

func copyWithSharedIdle(dst net.Conn, src io.Reader, touch func()) {
	buf := make([]byte, 32*1024)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			touch()
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return
			}
			touch()
		}
		if rErr != nil {
			return
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (b *BerthFabricBHE1Bridge) renewLoop(ctx context.Context) {
	ticker := time.NewTicker(b.cfg.RenewInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := b.syncRegistration(ctx); err != nil {
				log.Printf("Berth-v2: HarborFabric %s lease renewal failed (retrying): %v", b.cfg.ServiceTag, err)
			}
		}
	}
}

func (b *BerthFabricBHE1Bridge) syncRegistration(ctx context.Context) error {
	b.mu.Lock()
	leaseID := b.leaseID
	serviceID := b.serviceID
	gen := b.serviceMappingGeneration
	b.mu.Unlock()

	if leaseID != "" {
		if err := b.heartbeatBusiness(ctx, leaseID); err != nil {
			leaseID = ""
			serviceID = ""
			gen = 0
		}
	}
	if leaseID == "" {
		newLease, err := b.registerBusiness(ctx)
		if err != nil {
			return err
		}
		leaseID = newLease
		serviceID = ""
		gen = 0
	}
	if serviceID != "" {
		if err := b.heartbeatService(ctx, serviceID, gen); err != nil {
			serviceID = ""
			gen = 0
		}
	}
	if serviceID == "" {
		newSvc, newGen, err := b.registerService(ctx)
		if err != nil {
			b.mu.Lock()
			b.leaseID = leaseID
			b.serviceID = ""
			b.serviceMappingGeneration = 0
			b.mu.Unlock()
			return err
		}
		serviceID = newSvc
		gen = newGen
	}

	b.mu.Lock()
	b.leaseID = leaseID
	b.serviceID = serviceID
	b.serviceMappingGeneration = gen
	b.mu.Unlock()
	return nil
}

func (b *BerthFabricBHE1Bridge) doFabricJSON(ctx context.Context, path string, payload any, out any) (int, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://fabricd"+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Fabric-Token", b.authToken)

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, body, err
		}
	}
	return resp.StatusCode, body, nil
}

func (b *BerthFabricBHE1Bridge) registerBusiness(ctx context.Context) (string, error) {
	req := struct {
		BusinessID             string   `json:"business_id"`
		DisplayName            string   `json:"display_name"`
		AuthToken              string   `json:"auth_token"`
		AllowedTargets         []string `json:"allowed_targets"`
		AllowedPeers           []string `json:"allowed_peers"`
		DefaultTrafficClass    string   `json:"default_traffic_class"`
		QuotaSharePct          uint8    `json:"quota_share_pct"`
		Persistent             bool     `json:"persistent"`
		CallerRole             string   `json:"caller_role"`
		AllowPhysicalOverrides bool     `json:"allow_physical_overrides"`
	}{
		BusinessID:             b.cfg.BusinessID,
		DisplayName:            "Berth Central",
		AuthToken:              b.authToken,
		AllowedTargets:         []string{},
		AllowedPeers:           []string{},
		DefaultTrafficClass:    "interactive",
		QuotaSharePct:          50,
		Persistent:             false,
		CallerRole:             "app_tenant",
		AllowPhysicalOverrides: false,
	}
	var resp struct {
		LeaseID string `json:"lease_id"`
	}
	code, body, err := b.doFabricJSON(ctx, "/v1/businesses/register", req, &resp)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK || strings.TrimSpace(resp.LeaseID) == "" {
		return "", fmt.Errorf("register business status %d: %s", code, strings.TrimSpace(string(body)))
	}
	return resp.LeaseID, nil
}

func (b *BerthFabricBHE1Bridge) heartbeatBusiness(ctx context.Context, leaseID string) error {
	req := struct {
		BusinessID string `json:"business_id"`
		LeaseID    string `json:"lease_id"`
	}{
		BusinessID: b.cfg.BusinessID,
		LeaseID:    leaseID,
	}
	code, body, err := b.doFabricJSON(ctx, "/v1/businesses/heartbeat", req, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("business heartbeat status %d: %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}

func (b *BerthFabricBHE1Bridge) registerService(ctx context.Context) (string, uint64, error) {
	type localTarget struct {
		Kind string `json:"kind"`
		Addr string `json:"addr"`
	}
	req := struct {
		BusinessID     string      `json:"business_id"`
		TenantID       string      `json:"tenant_id"`
		ServiceTag     string      `json:"service_tag"`
		LocalTarget    localTarget `json:"local_target"`
		PermittedModes []string    `json:"permitted_modes"`
		MaxLanes       uint8       `json:"max_lanes"`
		OneShot        bool        `json:"one_shot"`
		TTLSecs        uint64      `json:"ttl_secs"`
	}{
		BusinessID: b.cfg.BusinessID,
		TenantID:   b.cfg.TenantID,
		ServiceTag: b.cfg.ServiceTag,
		LocalTarget: localTarget{
			Kind: "loopback_tcp",
			Addr: b.cfg.RegisterAddr,
		},
		PermittedModes: []string{"e2e_tls13"},
		MaxLanes:       8,
		OneShot:        false,
		TTLSecs:        b.cfg.ServiceTTLSecs,
	}
	var resp struct {
		ServiceID                string `json:"service_id"`
		ServiceMappingGeneration uint64 `json:"service_mapping_generation"`
	}
	code, body, err := b.doFabricJSON(ctx, "/v1/trunk/services/register", req, &resp)
	if err != nil {
		return "", 0, err
	}
	if code != http.StatusOK || strings.TrimSpace(resp.ServiceID) == "" {
		return "", 0, fmt.Errorf("register trunk service status %d: %s", code, strings.TrimSpace(string(body)))
	}
	return resp.ServiceID, resp.ServiceMappingGeneration, nil
}

func (b *BerthFabricBHE1Bridge) heartbeatService(ctx context.Context, serviceID string, serviceMappingGeneration uint64) error {
	req := struct {
		BusinessID               string `json:"business_id"`
		ServiceID                string `json:"service_id"`
		ServiceTag               string `json:"service_tag"`
		ServiceMappingGeneration uint64 `json:"service_mapping_generation"`
	}{
		BusinessID:               b.cfg.BusinessID,
		ServiceID:                serviceID,
		ServiceTag:               b.cfg.ServiceTag,
		ServiceMappingGeneration: serviceMappingGeneration,
	}
	code, body, err := b.doFabricJSON(ctx, "/v1/trunk/services/heartbeat", req, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("service heartbeat status %d: %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}
