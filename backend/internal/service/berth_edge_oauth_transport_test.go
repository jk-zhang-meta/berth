package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/antigravity"
	"github.com/jk-zhang-meta/berth/internal/pkg/httpclient"
)

func TestParseEdgeInternalNodeName(t *testing.T) {
	if name, ok := ParseEdgeInternalNodeName("https://legend-sg.edge.internal:443"); !ok || name != "legend-sg" {
		t.Fatalf("expected legend-sg, got %q (%v)", name, ok)
	}
	if name, ok := ParseEdgeInternalNodeName("http://houston-vm100.edge.internal"); !ok || name != "houston-vm100" {
		t.Fatalf("expected houston-vm100, got %q (%v)", name, ok)
	}
	if name, ok := ParseEdgeInternalNodeName("https://node-9.edge.internal:443"); !ok || name != "node-9" {
		t.Fatalf("expected node-9, got %q (%v)", name, ok)
	}
	if id, ok := ParseEdgeInternalNodeID("node-9"); !ok || id != 9 {
		t.Fatalf("expected node ID 9, got %d (%v)", id, ok)
	}
	if _, ok := ParseEdgeInternalNodeID("houston(host)"); ok {
		t.Fatalf("non-ID node name must not parse as node ID")
	}
	if host := EdgeInternalProxyHost(12); host != "node-12.edge.internal" {
		t.Fatalf("unexpected canonical host %q", host)
	}
	if _, ok := ParseEdgeInternalNodeName("socks5://1.2.3.4:1080"); ok {
		t.Fatalf("external socks5 proxy must not match edge.internal")
	}
	if _, ok := ParseEdgeInternalNodeName(""); ok {
		t.Fatalf("empty proxy must not match")
	}
}

func TestEdgeLandingCanonicalIDSurvivesArbitraryRenames(t *testing.T) {
	zoneStore := NewMemoryZoneStore(false)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	ctx := context.Background()
	z, err := zoneSvc.CreateZone(ctx, NetworkZone{Slug: "us", DisplayName: "US"})
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "houston(host)",
		ZoneID:          z.ID,
		Roles:           []string{EdgeRoleLanding},
		ConnectMode:     ConnectModeReverseTunnel,
		Status:          EdgeNodeStatusActive,
		ExitIP:          "68.77.201.111",
		ExitCountryCode: "US",
		ExitTimezone:    "America/Chicago",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, time.Now()); err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}

	// Rename node to a display name with Chinese characters, spaces, and parentheses!
	node.Name = "Houston (母机 7600X)"
	if _, err := zoneSvc.UpdateNode(ctx, *node); err != nil {
		t.Fatalf("UpdateNode rename: %v", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(nil), zoneSvc, nil, pub, priv, "k1")
	RegisterDefaultEdgeLeaseService(leaseSvc)
	defer RegisterDefaultEdgeLeaseService(nil)

	proxyURL := "https://" + EdgeInternalProxyHost(node.ID) + ":443"
	selector, ok := ParseEdgeInternalNodeName(proxyURL)
	if !ok {
		t.Fatalf("expected canonical proxyURL %q to parse", proxyURL)
	}

	go func() {
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) != 1 || tasks[0].Kind != "health_probe" {
			return
		}
		_, _ = leaseSvc.CompleteOAuthTaskFull(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, "ok", "", nil, "")
	}()
	exitInfo, latencyMs, err := ProbeEdgeLandingNode(ctx, selector)
	if err != nil {
		t.Fatalf("ProbeEdgeLandingNode by canonical ID failed after Unicode rename: %v", err)
	}
	if exitInfo.IP != "68.77.201.111" || !strings.Contains(exitInfo.ISP, "Houston (母机 7600X)") || latencyMs < 1 {
		t.Fatalf("unexpected probe result after rename: %+v latencyMs=%d", exitInfo, latencyMs)
	}

	// Verify OAuth dispatch via httpclient also resolves cleanly after arbitrary rename.
	go func() {
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) != 1 {
			return
		}
		_, _ = leaseSvc.CompleteOAuthTaskFull(
			node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, "",
			base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`)),
			map[string][]string{"Content-Type": {"application/json"}}, "",
		)
	}()
	hc, err := httpclient.GetClient(httpclient.Options{ProxyURL: proxyURL, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("httpclient.GetClient canonical host: %v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://oauth2.googleapis.com/token", nil)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("httpclient Do canonical host failed after rename: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestEdgeLandingRoundTripperAtomicClaimHeadersAndPurge(t *testing.T) {
	zoneStore := NewMemoryZoneStore(false)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	ctx := context.Background()
	z, err := zoneSvc.CreateZone(ctx, NetworkZone{Slug: "sg", DisplayName: "SG"})
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:        "legend-sg",
		ZoneID:      z.ID,
		Roles:       []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel,
		Status:      EdgeNodeStatusActive,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(nil), zoneSvc, nil, pub, priv, "k1")
	RegisterDefaultEdgeLeaseService(leaseSvc)
	defer RegisterDefaultEdgeLeaseService(nil)

	// Simulate legend-sg berth-edge long-polling and completing the OAuth task.
	go func() {
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) != 1 {
			return
		}
		// Second immediate poll MUST return 0 tasks (atomic single-claim prevents duplicate POST!).
		if dup := leaseSvc.ListPendingOAuthTasks(node.ID); len(dup) != 0 {
			t.Errorf("expected atomic single-claim, got %d duplicate tasks", len(dup))
		}
		body := []byte(`{"access_token":"tok_sg_ok","token_type":"Bearer","expires_in":3600}`)
		_, _ = leaseSvc.CompleteOAuthTaskFull(
			node.ID,
			tasks[0].TaskID,
			tasks[0].ClaimID,
			302,
			"",
			base64.StdEncoding.EncodeToString(body),
			map[string][]string{
				"Content-Type": {"application/json"},
				"Location":     {"https://accounts.x.ai/done"},
				"Set-Cookie":   {"sso=abc123; Path=/", "csrf=xyz; Path=/"},
			},
			"",
		)
		// Second completion attempt MUST be idempotent and NOT overwrite first success!
		_, _ = leaseSvc.CompleteOAuthTaskFull(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 500, "", "", nil, "late duplicate error")
	}()

	rt := NewEdgeLandingRoundTripperForAccount("https://legend-sg.edge.internal:443", 42)
	if rt == nil {
		t.Fatalf("expected edge landing RoundTripper")
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://platform.claude.com/v1/oauth/token", strings.NewReader(`{"grant_type":"authorization_code"}`))
	req.Header.Set("Content-Type", "application/json")

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 302 {
		t.Fatalf("expected 302 (no internal redirect following), got %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "https://accounts.x.ai/done" {
		t.Fatalf("expected Location preserved, got %q", loc)
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) != 2 || !strings.HasPrefix(cookies[0], "sso=abc123") {
		t.Fatalf("expected multi-valued Set-Cookie preserved, got %v", cookies)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "tok_sg_ok") {
		t.Fatalf("unexpected body: %s", string(body))
	}

	// Verify secrets/tasks are purged from Central memory after consumption.
	leaseSvc.mu.RLock()
	remainingTasks := len(leaseSvc.oauthTaskIndex)
	leaseSvc.mu.RUnlock()
	if remainingTasks != 0 {
		t.Fatalf("expected consumed OAuth task purged from memory, found %d", remainingTasks)
	}

	// ProbeEdgeLandingNode must fail closed when heartbeat is nil or exit IP is empty.
	if _, _, err := ProbeEdgeLandingNode(ctx, "legend-sg"); err == nil {
		t.Fatalf("expected ProbeEdgeLandingNode to fail when heartbeat/exit IP missing")
	}

	// Populate fresh heartbeat + exit IP and answer live health_probe task.
	node.ExitIP = "217.116.175.208"
	node.ExitCountryCode = "SG"
	node.ExitTimezone = "Asia/Singapore"
	_, _ = zoneSvc.UpdateNode(ctx, *node)
	_, err = zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, time.Now())
	if err != nil {
		t.Fatalf("RecordHeartbeat failed: %v", err)
	}

	go func() {
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) != 1 || tasks[0].Kind != "health_probe" {
			return
		}
		_, _ = leaseSvc.CompleteOAuthTaskFull(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, "ok", "", nil, "")
	}()

	exitInfo, latencyMs, err := ProbeEdgeLandingNode(ctx, "legend-sg")
	if err != nil {
		t.Fatalf("ProbeEdgeLandingNode failed: %v", err)
	}
	if exitInfo.IP != "217.116.175.208" || exitInfo.CountryCode != "SG" || latencyMs < 1 {
		t.Fatalf("unexpected probe exitInfo=%+v latencyMs=%d", exitInfo, latencyMs)
	}

	// Verify httpclient.GetClient routes *.edge.internal via Landing node (skipping Central DNS).
	go func() {
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) != 1 || tasks[0].TargetURL != "https://cloudresourcemanager.googleapis.com/v1/projects" {
			return
		}
		respJSON := `{"projects":[{"projectId":"demo-proj","lifecycleState":"ACTIVE"}]}`
		_, _ = leaseSvc.CompleteOAuthTaskFull(
			node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, "",
			base64.StdEncoding.EncodeToString([]byte(respJSON)),
			map[string][]string{"Content-Type": {"application/json"}}, "",
		)
	}()
	hc, err := httpclient.GetClient(httpclient.Options{
		ProxyURL:           "https://legend-sg.edge.internal:443",
		Timeout:            10 * time.Second,
		ValidateResolvedIP: true,
	})
	if err != nil {
		t.Fatalf("httpclient.GetClient edge.internal failed: %v", err)
	}
	crmReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudresourcemanager.googleapis.com/v1/projects", nil)
	crmResp, err := hc.Do(crmReq)
	if err != nil {
		t.Fatalf("httpclient edge.internal Do failed: %v", err)
	}
	crmBody, _ := io.ReadAll(crmResp.Body)
	_ = crmResp.Body.Close()
	if crmResp.StatusCode != 200 || !strings.Contains(string(crmBody), "demo-proj") {
		t.Fatalf("unexpected crm response status=%d body=%s", crmResp.StatusCode, string(crmBody))
	}

	// Verify antigravity.NewClient routes *.edge.internal via Landing node.
	go func() {
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) != 1 || tasks[0].TargetURL != antigravity.TokenURL {
			return
		}
		tokJSON := `{"access_token":"ag_tok","refresh_token":"ag_rt","expires_in":3600,"token_type":"Bearer"}`
		_, _ = leaseSvc.CompleteOAuthTaskFull(
			node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, "",
			base64.StdEncoding.EncodeToString([]byte(tokJSON)),
			map[string][]string{"Content-Type": {"application/json"}}, "",
		)
	}()
	agClient, err := antigravity.NewClient("https://legend-sg.edge.internal:443")
	if err != nil {
		t.Fatalf("antigravity.NewClient edge.internal failed: %v", err)
	}
	tokResp, err := agClient.ExchangeCode(ctx, "auth-code", "pkce-verifier")
	if err != nil {
		t.Fatalf("antigravity.ExchangeCode via edge.internal failed: %v", err)
	}
	if tokResp.AccessToken != "ag_tok" || tokResp.RefreshToken != "ag_rt" {
		t.Fatalf("unexpected antigravity token resp: %+v", tokResp)
	}
}

func TestEdgeOAuthTaskTimeoutMsPropagationAndInferenceH2Headers(t *testing.T) {
	// 1. Unit-check deriveEdgeOAuthTaskTimeoutMs bounds and safety margin.
	if got := deriveEdgeOAuthTaskTimeoutMs(context.Background()); got != 25_000 {
		t.Fatalf("expected default 25000ms without deadline, got %d", got)
	}
	ctx15, cancel15 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel15()
	if got := deriveEdgeOAuthTaskTimeoutMs(ctx15); got < 12_500 || got > 13_200 {
		t.Fatalf("expected ~13000ms for 15s deadline (2s safety margin), got %d", got)
	}
	ctx90, cancel90 := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel90()
	if got := deriveEdgeOAuthTaskTimeoutMs(ctx90); got < 87_500 || got > 88_200 {
		t.Fatalf("expected ~88000ms for 90s diagnostic probe deadline, got %d", got)
	}
	ctx300, cancel300 := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel300()
	if got := deriveEdgeOAuthTaskTimeoutMs(ctx300); got != 115_000 {
		t.Fatalf("expected clamp to 115000ms for 300s deadline, got %d", got)
	}
	ctxShort, cancelShort := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelShort()
	if got := deriveEdgeOAuthTaskTimeoutMs(ctxShort); got != 2_000 {
		t.Fatalf("expected clamp to 2000ms floor for 500ms deadline, got %d", got)
	}

	// 2. Verify end-to-end propagation on EdgeOAuthTask + InferenceH2 preserves caller headers.
	zoneStore := NewMemoryZoneStore(false)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	ctx := context.Background()
	z, err := zoneSvc.CreateZone(ctx, NetworkZone{Slug: "us", DisplayName: "US"})
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:        "probe-land",
		ZoneID:      z.ID,
		Roles:       []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel,
		Status:      EdgeNodeStatusActive,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(nil), zoneSvc, nil, pub, priv, "k-t19")

	var captured EdgeOAuthTask
	done := make(chan struct{})
	go func() {
		defer close(done)
		tasks := leaseSvc.WaitPendingOAuthTasks(ctx, node.ID, 5*time.Second)
		if len(tasks) == 1 {
			captured = tasks[0]
			_, _ = leaseSvc.CompleteOAuthTaskFull(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, `{"ok":true}`, "", nil, "")
		}
	}()

	probeCtx, cancelProbe := context.WithTimeout(ctx, 90*time.Second)
	defer cancelProbe()
	probeCtx = WithEdgeOAuthRequestProfile(probeCtx, EdgeOAuthTLSProfileInferenceH2, nil)
	req, _ := http.NewRequestWithContext(probeCtx, http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("Accept-Language", "fr-FR,fr;q=0.9")
	req.Header.Set("User-Agent", "claude-cli/2.1.355 (external, cli)")

	resp, err := leaseSvc.ExecuteOAuthTaskSyncForAccount(probeCtx, "probe-land", 0, req)
	if err != nil {
		t.Fatalf("ExecuteOAuthTaskSyncForAccount failed: %v", err)
	}
	_ = resp.Body.Close()
	<-done

	if captured.TimeoutMs < 87_000 || captured.TimeoutMs > 88_500 {
		t.Fatalf("expected propagated TimeoutMs ~88000, got %d", captured.TimeoutMs)
	}
	if captured.TLSProfile != EdgeOAuthTLSProfileInferenceH2 {
		t.Fatalf("expected tls_profile=%q, got %q", EdgeOAuthTLSProfileInferenceH2, captured.TLSProfile)
	}
	if captured.Headers["Accept-Language"] != "fr-FR,fr;q=0.9" {
		t.Fatalf("expected caller Accept-Language preserved, got %q", captured.Headers["Accept-Language"])
	}
	if captured.AcceptLanguage != "" {
		t.Fatalf("expected wire AcceptLanguage empty when caller explicitly supplied Accept-Language, got %q", captured.AcceptLanguage)
	}
	if captured.Headers["User-Agent"] != "claude-cli/2.1.355 (external, cli)" {
		t.Fatalf("expected caller User-Agent preserved, got %q", captured.Headers["User-Agent"])
	}
}
