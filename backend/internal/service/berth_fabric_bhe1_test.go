package service

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/stretchr/testify/require"
)

func TestBerthFabricBHE1Bridge_RegistersAndDemuxesBHE1AndRawTLS(t *testing.T) {
	// 1. Mock HarborFabric UDS daemon enforcing X-Fabric-Token.
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "fabricd.sock")
	udsLn, err := net.Listen("unix", sockPath)
	require.NoError(t, err)
	defer func() { _ = udsLn.Close() }()

	var (
		mu              sync.Mutex
		regToken        string
		regServiceTag   string
		regTargetKind   string
		regTargetAddr   string
		bizHeartbeats   int
		svcHeartbeats   int
		lastHeartbeatGn uint64
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/businesses/register", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Equal(t, "app_tenant", body["caller_role"])
		require.Equal(t, false, body["allow_physical_overrides"])
		mu.Lock()
		regToken, _ = body["auth_token"].(string)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": "lease-1", "ttl_secs": 60})
	})
	mux.HandleFunc("/v1/businesses/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tok := regToken
		bizHeartbeats++
		mu.Unlock()
		if r.Header.Get("X-Fabric-Token") != tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": "lease-1", "ttl_secs": 60, "active_routes": 0})
	})
	mux.HandleFunc("/v1/trunk/services/register", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TenantID       string   `json:"tenant_id"`
			BusinessID     string   `json:"business_id"`
			ServiceTag     string   `json:"service_tag"`
			PermittedModes []string `json:"permitted_modes"`
			LocalTarget    struct {
				Kind string `json:"kind"`
				Addr string `json:"addr"`
			} `json:"local_target"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		mu.Lock()
		tok := regToken
		regServiceTag = body.ServiceTag
		regTargetKind = body.LocalTarget.Kind
		regTargetAddr = body.LocalTarget.Addr
		mu.Unlock()
		if r.Header.Get("X-Fabric-Token") != tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		require.Equal(t, "default", body.TenantID)
		require.Equal(t, "berth-edge", body.BusinessID)
		require.Equal(t, []string{"e2e_tls13"}, body.PermittedModes)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"service_id":                 "tsvc-bhe1",
			"service_tag":                body.ServiceTag,
			"service_mapping_generation": 1,
			"one_shot":                   false,
			"ttl_secs":                   60,
			"expires_at_ms":              9999999999000,
		})
	})
	mux.HandleFunc("/v1/trunk/services/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var hb struct {
			ServiceMappingGeneration uint64 `json:"service_mapping_generation"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&hb))
		mu.Lock()
		tok := regToken
		svcHeartbeats++
		lastHeartbeatGn = hb.ServiceMappingGeneration
		mu.Unlock()
		if r.Header.Get("X-Fabric-Token") != tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"service_id": "tsvc-bhe1", "ttl_secs": 60})
	})
	udsSrv := &http.Server{Handler: mux}
	go func() { _ = udsSrv.Serve(udsLn) }()
	defer func() { _ = udsSrv.Close() }()

	// 2. Echo upstream simulating host nginx HTTPS on 172.18.0.1:443.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = upLn.Close() }()
	var upstreamConns atomic.Int32
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			upstreamConns.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 3. Start BerthFabricBHE1Bridge.
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	bridge, err := NewBerthFabricBHE1Bridge(BerthFabricBHE1Config{
		SocketPath:    sockPath,
		ListenAddr:    "127.0.0.1:0",
		RegisterAddr:  "127.0.0.1:18444",
		UpstreamAddr:  upLn.Addr().String(),
		RenewInterval: 50 * time.Millisecond,
		LookupPubKey: func(_ context.Context, nodeID int64) (ed25519.PublicKey, error) {
			if nodeID == 2 {
				return pub, nil
			}
			return nil, ErrEdgeNodeUnauthorized
		},
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, bridge.Start(ctx))
	defer bridge.Stop()

	mu.Lock()
	require.Len(t, regToken, 64)
	require.Equal(t, "berth.bhe1", regServiceTag)
	require.Equal(t, "loopback_tcp", regTargetKind)
	require.Equal(t, "127.0.0.1:18444", regTargetAddr)
	mu.Unlock()

	// 4. Raw TLS/stream path (CentralClient over berth.bhe1) is forwarded verbatim.
	c1, err := net.Dial("tcp", bridge.Addr().String())
	require.NoError(t, err)
	payload1 := []byte{0x16, 0x03, 0x01, 0x00, 'h', 'e', 'l', 'l', 'o'}
	_, err = c1.Write(payload1)
	require.NoError(t, err)
	_ = c1.(*net.TCPConn).CloseWrite()
	got1, err := io.ReadAll(c1)
	require.NoError(t, err)
	_ = c1.Close()
	require.Equal(t, payload1, got1)

	// 5. Valid Ed25519 BHE1-prefaced stream (MgmtEntryProxy) is verified, stripped, and spliced.
	preface, _, err := edgeproto.EncodeBHE1(priv, 2, netip.MustParseAddr("198.51.100.42"), time.Now())
	require.NoError(t, err)
	c2, err := net.Dial("tcp", bridge.Addr().String())
	require.NoError(t, err)
	_, err = c2.Write(append(preface, []byte("tls-client-hello")...))
	require.NoError(t, err)
	_ = c2.(*net.TCPConn).CloseWrite()
	got2, err := io.ReadAll(c2)
	require.NoError(t, err)
	_ = c2.Close()
	require.Equal(t, []byte("tls-client-hello"), got2)

	// 6. Replayed BHE1 preface MUST be rejected fail-closed and NEVER dial upstream!
	c3, err := net.Dial("tcp", bridge.Addr().String())
	require.NoError(t, err)
	_, err = c3.Write(append(preface, []byte("replayed")...))
	require.NoError(t, err)
	_ = c3.(*net.TCPConn).CloseWrite()
	got3, readErr := io.ReadAll(c3)
	_ = c3.Close()
	if readErr != nil {
		require.True(t, errors.Is(readErr, syscall.ECONNRESET), "expected EOF or ECONNRESET, got %v", readErr)
	}
	require.Empty(t, got3)
	require.Equal(t, int32(2), upstreamConns.Load(), "rejected BHE1 preface must never dial upstream")

	// 7. Periodic renewal heartbeats succeed and echo service_mapping_generation.
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return bizHeartbeats > 0 && svcHeartbeats > 0 && lastHeartbeatGn == 1
	}, time.Second, 20*time.Millisecond)
}

func TestBerthFabricBHE1Bridge_BoundedHalfCloseReleasesSlot(t *testing.T) {
	// Stalled upstream that never sends FIN after client half-closes.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = upLn.Close() }()
	releaseUp := make(chan struct{})
	defer close(releaseUp)
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
				<-releaseUp
			}(c)
		}
	}()

	bridge, err := NewBerthFabricBHE1Bridge(BerthFabricBHE1Config{
		SocketPath:       filepath.Join(t.TempDir(), "absent.sock"),
		ListenAddr:       "127.0.0.1:0",
		RegisterAddr:     "127.0.0.1:18444",
		UpstreamAddr:     upLn.Addr().String(),
		MaxConns:         1,
		IdleTimeout:      2 * time.Second,
		HalfCloseTimeout: 100 * time.Millisecond,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, bridge.Start(ctx))
	defer bridge.Stop()

	c1, err := net.Dial("tcp", bridge.Addr().String())
	require.NoError(t, err)
	_, err = c1.Write([]byte{0x16, 0x03, 0x01, 0x00})
	require.NoError(t, err)
	start := time.Now()
	_ = c1.(*net.TCPConn).CloseWrite()
	_, _ = io.ReadAll(c1)
	elapsed := time.Since(start)
	_ = c1.Close()

	// Must abort via HalfCloseTimeout (100ms), NOT IdleTimeout (2s)!
	require.Less(t, elapsed, 800*time.Millisecond, "half-close drain must bound connection well below IdleTimeout")

	// Semaphore slot (MaxConns=1) must be released promptly after HalfCloseTimeout!
	require.Eventually(t, func() bool {
		return len(bridge.sem) == 0
	}, time.Second, 20*time.Millisecond)
}

func TestBerthFabricBHE1Bridge_StopCancelsBlockedPubKeyLookup(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	lookupEntered := make(chan struct{})
	bridge, err := NewBerthFabricBHE1Bridge(BerthFabricBHE1Config{
		SocketPath:   filepath.Join(t.TempDir(), "absent.sock"),
		ListenAddr:   "127.0.0.1:0",
		RegisterAddr: "127.0.0.1:18444",
		UpstreamAddr: "127.0.0.1:1",
		LookupPubKey: func(lookupCtx context.Context, _ int64) (ed25519.PublicKey, error) {
			close(lookupEntered)
			<-lookupCtx.Done()
			return nil, lookupCtx.Err()
		},
	})
	require.NoError(t, err)
	// Deliberately use an uncanceled parent context to prove bridge.Stop() cancels lookupCtx directly.
	require.NoError(t, bridge.Start(context.Background()))

	preface, _, err := edgeproto.EncodeBHE1(priv, 2, netip.MustParseAddr("198.51.100.42"), time.Now())
	require.NoError(t, err)
	c, err := net.Dial("tcp", bridge.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_, err = c.Write(preface)
	require.NoError(t, err)

	select {
	case <-lookupEntered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for LookupPubKey")
	}

	stopDone := make(chan struct{})
	go func() {
		bridge.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(time.Second):
		t.Fatal("bridge.Stop() blocked on LookupPubKey instead of canceling its context")
	}
}

func TestBerthFabricBHE1Bridge_RejectsNonLoopbackRegisterAddr(t *testing.T) {
	_, err := NewBerthFabricBHE1Bridge(BerthFabricBHE1Config{
		ListenAddr:   "127.0.0.1:0",
		RegisterAddr: "0.0.0.0:18444",
		UpstreamAddr: "127.0.0.1:443",
	})
	require.Error(t, err)
}
