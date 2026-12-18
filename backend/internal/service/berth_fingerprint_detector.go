package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lmfpd "github.com/Ikaleio/dubias/sdk/go"
	"github.com/klauspost/compress/zstd"
)

const (
	fpBundleSchemaExpected   = "lmfpd-data-v1"
	fpDetectorSchemaExpected = "shared-detector-v2"
	fpDetectorFilename       = "shared_detector.bin"
	fpBankFilename           = "unified_bank.json"

	fpMaxBundleBytes       = 4 << 20  // 4 MiB max for remote bundle.json
	fpMaxLocalBankBytes    = 32 << 20 // 32 MiB max for local offline unified_bank.json
	fpMaxCompressedBytes   = 16 << 20 // 16 MiB max for compressed detector chunks
	fpMaxDecompressedBytes = 32 << 20 // 32 MiB max for decompressed shared_detector.bin
	fpDefaultRefreshTTL    = 24 * time.Hour
	fpMaxRedirects         = 3
)

var (
	fpSafeChunkPartRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	fpHexSHA256Re     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// fingerprintScorer abstracts *lmfpd.Detector.Analyze so lifecycle unit tests can run
// deterministically in clean CI environments without external reference binaries.
type fingerprintScorer interface {
	Analyze(outputs []lmfpd.Output, strict bool) (*lmfpd.Analysis, error)
}

// FingerprintDetectorSnapshot is an immutable, validated detector + reference model metadata pair.
// Concurrent runs safely share a snapshot pointer while refreshes build and validate a replacement
// before atomically swapping it in.
type FingerprintDetectorSnapshot struct {
	Detector       fingerprintScorer
	BankBuiltAt    string
	DetectorSHA256 string
	BankSHA256     string
	SDKVersion     string
	Source         string
	Models         []FingerprintReferenceModel
	ModelMap       map[string]FingerprintReferenceModel
	LoadedAt       time.Time
}

// FingerprintBankStatus is the API-safe summary of the loaded reference bank.
type FingerprintBankStatus struct {
	Ready          bool                        `json:"ready"`
	SDKVersion     string                      `json:"sdk_version"`
	BankBuiltAt    string                      `json:"bank_built_at,omitempty"`
	DetectorSHA256 string                      `json:"detector_sha256,omitempty"`
	BankSHA256     string                      `json:"bank_sha256,omitempty"`
	ModelCount     int                         `json:"model_count"`
	Models         []FingerprintReferenceModel `json:"models,omitempty"`
	Source         string                      `json:"source,omitempty"`
	LoadedAt       *time.Time                  `json:"loaded_at,omitempty"`
	LastError      string                      `json:"last_error,omitempty"`
}

// FingerprintDetectorOptions configures Berth's controlled Dubias detector update manager.
type FingerprintDetectorOptions struct {
	CacheDir      string
	LocalDir      string // Optional operator-configured offline directory (BERTH_FINGERPRINT_DATA_DIR).
	Sources       []string
	PinnedSHA256  string // Optional operator-pinned SHA-256 of shared_detector.bin (BERTH_FINGERPRINT_PINNED_SHA256).
	TTL           time.Duration
	HTTPClient    *http.Client // Optional test client override.
	AllowHTTPTest bool         // Test-only toggle to permit loopback HTTP mock servers.
}

type dubiasBundleManifest struct {
	Schema         string                      `json:"schema"`
	DetectorSchema string                      `json:"detector_schema"`
	BuiltAt        string                      `json:"built_at"`
	Models         []FingerprintReferenceModel `json:"models"`
	Files          map[string]struct {
		Parts  []string `json:"parts"`
		SHA256 string   `json:"sha256"`
	} `json:"files"`
}

type dubiasLocalBank struct {
	BuiltAt string                      `json:"built_at"`
	Models  []FingerprintReferenceModel `json:"models"`
}

// FingerprintDetectorManager owns loading, integrity verification, caching, and atomic snapshot rotation
// of Dubias reference data. It uses lmfpd's offline local-directory loader exclusively so the upstream
// SDK can never silently overwrite verified files in the background.
type FingerprintDetectorManager struct {
	opts         FingerprintDetectorOptions
	active       atomic.Pointer[FingerprintDetectorSnapshot]
	bgRefreshing atomic.Bool
	refreshMu    sync.Mutex
	errMu        sync.RWMutex
	lastError    string
	httpClient   *http.Client
}

func NewFingerprintDetectorManager(opts FingerprintDetectorOptions) *FingerprintDetectorManager {
	if opts.TTL <= 0 {
		opts.TTL = fpDefaultRefreshTTL
	}
	if opts.LocalDir == "" {
		opts.LocalDir = strings.TrimSpace(os.Getenv("BERTH_FINGERPRINT_DATA_DIR"))
	}
	if opts.PinnedSHA256 == "" {
		opts.PinnedSHA256 = strings.ToLower(strings.TrimSpace(os.Getenv("BERTH_FINGERPRINT_PINNED_SHA256")))
	}
	if len(opts.Sources) == 0 {
		if raw := strings.TrimSpace(os.Getenv("BERTH_FINGERPRINT_DATA_URLS")); raw != "" {
			for _, part := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					opts.Sources = append(opts.Sources, ensureTrailingSlash(trimmed))
				}
			}
		}
	}
	if len(opts.Sources) == 0 {
		opts.Sources = append([]string(nil), lmfpd.DefaultDataURLs...)
	}
	if opts.CacheDir == "" {
		opts.CacheDir = filepath.Join(os.TempDir(), "berth-lmfpd")
	}

	m := &FingerprintDetectorManager{opts: opts}
	if opts.HTTPClient != nil {
		m.httpClient = opts.HTTPClient
	} else {
		m.httpClient = m.newHardenedHTTPClient()
	}
	return m
}

func (m *FingerprintDetectorManager) newHardenedHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !m.opts.AllowHTTPTest {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if err := validatePublicHostIPs(ctx, host); err != nil {
					return nil, err
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= fpMaxRedirects {
				return errors.New("too many redirects downloading fingerprint data")
			}
			return m.validateSourceURL(req.URL.String())
		},
	}
}

func validatePublicHostIPs(ctx context.Context, host string) error {
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedDownloadIP(ip) {
			return fmt.Errorf("blocked download target IP: %s", ip.String())
		}
		return nil
	}
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return fmt.Errorf("blocked download target host: %s", host)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IP resolved for host %s", host)
	}
	for _, ipAddr := range ips {
		if isBlockedDownloadIP(ipAddr.IP) {
			return fmt.Errorf("blocked private/loopback IP %s for host %s", ipAddr.IP.String(), host)
		}
	}
	return nil
}

func isBlockedDownloadIP(ip net.IP) bool {
	return ip == nil ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

func (m *FingerprintDetectorManager) validateSourceURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid fingerprint data URL: %q", raw)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("fingerprint data URL must not contain credentials or fragment")
	}
	if m.opts.AllowHTTPTest {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
		}
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("fingerprint data source must use HTTPS: %q", raw)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && isBlockedDownloadIP(ip) {
		return fmt.Errorf("fingerprint data source host is blocked: %q", host)
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return fmt.Errorf("fingerprint data source host is blocked: %q", host)
	}
	return nil
}

func ensureTrailingSlash(s string) string {
	if strings.HasSuffix(s, "/") {
		return s
	}
	return s + "/"
}

// Status returns the current bank status without forcing a network download.
func (m *FingerprintDetectorManager) Status() FingerprintBankStatus {
	snap := m.active.Load()
	m.errMu.RLock()
	lastErr := m.lastError
	m.errMu.RUnlock()

	st := FingerprintBankStatus{
		SDKVersion: FingerprintSDKVersion,
		LastError:  lastErr,
	}
	if snap == nil {
		return st
	}
	loadedAt := snap.LoadedAt
	st.Ready = true
	st.BankBuiltAt = snap.BankBuiltAt
	st.DetectorSHA256 = snap.DetectorSHA256
	st.BankSHA256 = snap.BankSHA256
	st.ModelCount = len(snap.Models)
	st.Models = snap.Models
	st.Source = snap.Source
	st.LoadedAt = &loadedAt
	return st
}

// GetSnapshot returns the active validated snapshot, loading from local dir, verified disk cache,
// or trusted remote HTTPS mirrors as needed.
func (m *FingerprintDetectorManager) GetSnapshot(ctx context.Context) (*FingerprintDetectorSnapshot, error) {
	if snap := m.active.Load(); snap != nil {
		if m.opts.LocalDir != "" || time.Since(snap.LoadedAt) < m.opts.TTL {
			return snap, nil
		}
		// Coalesce concurrent background refreshes via atomic.Bool so expired lookups never pile up.
		if m.bgRefreshing.CompareAndSwap(false, true) {
			go func() {
				defer m.bgRefreshing.Store(false)
				bgCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				_, _ = m.Refresh(bgCtx)
			}()
		}
		return snap, nil
	}
	return m.loadInitial(ctx)
}

func (m *FingerprintDetectorManager) loadInitial(ctx context.Context) (*FingerprintDetectorSnapshot, error) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	if snap := m.active.Load(); snap != nil {
		return snap, nil
	}

	if m.opts.LocalDir != "" {
		snap, err := m.loadVerifiedDirectory(ctx, m.opts.LocalDir, "local:"+m.opts.LocalDir, m.opts.PinnedSHA256)
		if err != nil {
			m.setLastError(err.Error())
			return nil, err
		}
		m.active.Store(snap)
		m.setLastError("")
		return snap, nil
	}

	// Try previously verified on-disk snapshot directory first.
	currentDir := filepath.Join(m.opts.CacheDir, "current")
	if snap, err := m.loadVerifiedDirectory(ctx, currentDir, "cache:"+currentDir, m.opts.PinnedSHA256); err == nil {
		m.active.Store(snap)
		m.setLastError("")
		return snap, nil
	}

	snap, err := m.refreshRemoteLocked(ctx)
	if err != nil {
		m.setLastError(err.Error())
		return nil, err
	}
	m.active.Store(snap)
	m.setLastError("")
	return snap, nil
}

// Refresh forces a validated reload from the configured local directory or remote HTTPS mirrors.
// If refresh fails, any previously active validated snapshot remains untouched.
func (m *FingerprintDetectorManager) Refresh(ctx context.Context) (*FingerprintDetectorSnapshot, error) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	var snap *FingerprintDetectorSnapshot
	var err error
	if m.opts.LocalDir != "" {
		snap, err = m.loadVerifiedDirectory(ctx, m.opts.LocalDir, "local:"+m.opts.LocalDir, m.opts.PinnedSHA256)
	} else {
		snap, err = m.refreshRemoteLocked(ctx)
	}
	if err != nil {
		m.setLastError(err.Error())
		return m.active.Load(), err
	}
	m.active.Store(snap)
	m.setLastError("")
	return snap, nil
}

func (m *FingerprintDetectorManager) setLastError(msg string) {
	m.errMu.Lock()
	m.lastError = msg
	m.errMu.Unlock()
}

func (m *FingerprintDetectorManager) loadVerifiedDirectory(ctx context.Context, dir, source, pinnedSHA256 string) (*FingerprintDetectorSnapshot, error) {
	bankPath := filepath.Join(dir, fpBankFilename)
	detectorPath := filepath.Join(dir, fpDetectorFilename)

	bankBytes, err := readBoundedFile(bankPath, fpMaxLocalBankBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", fpBankFilename, err)
	}
	detectorBytes, err := readBoundedFile(detectorPath, fpMaxDecompressedBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", fpDetectorFilename, err)
	}

	detHash := sha256Hex(detectorBytes)
	if pinnedSHA256 != "" && !strings.EqualFold(detHash, pinnedSHA256) {
		return nil, fmt.Errorf("detector sha256 mismatch: got %s, pinned %s", detHash, pinnedSHA256)
	}
	bankHash := sha256Hex(bankBytes)

	var bank dubiasLocalBank
	if err := json.Unmarshal(bankBytes, &bank); err != nil {
		return nil, fmt.Errorf("parse %s: %w", fpBankFilename, err)
	}
	if bank.BuiltAt == "" || len(bank.Models) == 0 {
		return nil, errors.New("reference bank metadata is empty")
	}

	// Load via Dubias SDK's offline directory mode (never touches network or SDK cache).
	det, err := lmfpd.Load(ctx, lmfpd.LoadOptions{Sources: []string{dir}})
	if err != nil {
		return nil, fmt.Errorf("lmfpd load directory: %w", err)
	}

	models := make([]FingerprintReferenceModel, len(bank.Models))
	modelMap := make(map[string]FingerprintReferenceModel, len(bank.Models))
	for i, item := range bank.Models {
		models[i] = item
		modelMap[item.ID] = item
	}

	return &FingerprintDetectorSnapshot{
		Detector:       det,
		BankBuiltAt:    bank.BuiltAt,
		DetectorSHA256: detHash,
		BankSHA256:     bankHash,
		SDKVersion:     FingerprintSDKVersion,
		Source:         source,
		Models:         models,
		ModelMap:       modelMap,
		LoadedAt:       time.Now().UTC(),
	}, nil
}

func (m *FingerprintDetectorManager) refreshRemoteLocked(ctx context.Context) (*FingerprintDetectorSnapshot, error) {
	var failures []string
	for _, rawSource := range m.opts.Sources {
		source := ensureTrailingSlash(strings.TrimSpace(rawSource))
		if err := m.validateSourceURL(source); err != nil {
			failures = append(failures, fmt.Sprintf("%s (%v)", source, err))
			continue
		}
		snap, err := m.downloadAndVerifyFromSource(ctx, source)
		if err == nil {
			return snap, nil
		}
		failures = append(failures, fmt.Sprintf("%s (%v)", source, err))
	}
	return nil, fmt.Errorf("failed to load verified Dubias reference data: %s", strings.Join(failures, "; "))
}

func (m *FingerprintDetectorManager) downloadAndVerifyFromSource(ctx context.Context, source string) (*FingerprintDetectorSnapshot, error) {
	bundleBytes, err := m.httpGetBounded(ctx, source+"bundle.json", fpMaxBundleBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch bundle.json: %w", err)
	}

	var manifest dubiasBundleManifest
	if err := json.Unmarshal(bundleBytes, &manifest); err != nil {
		return nil, fmt.Errorf("decode bundle.json: %w", err)
	}
	if manifest.Schema != fpBundleSchemaExpected || manifest.DetectorSchema != fpDetectorSchemaExpected {
		return nil, fmt.Errorf("unsupported Dubias bundle schema %q/%q", manifest.Schema, manifest.DetectorSchema)
	}
	if manifest.BuiltAt == "" || len(manifest.Models) == 0 {
		return nil, errors.New("bundle.json missing built_at or models")
	}

	fileMeta, ok := manifest.Files[fpDetectorFilename]
	if !ok || len(fileMeta.Parts) == 0 {
		return nil, errors.New("bundle.json missing shared_detector.bin parts")
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(fileMeta.SHA256))
	if !fpHexSHA256Re.MatchString(expectedSHA) {
		return nil, errors.New("bundle.json missing valid sha256 for shared_detector.bin")
	}
	if m.opts.PinnedSHA256 != "" && !strings.EqualFold(expectedSHA, m.opts.PinnedSHA256) {
		return nil, fmt.Errorf("manifest detector sha256 %s does not match pinned %s", expectedSHA, m.opts.PinnedSHA256)
	}
	// Validate every chunk path up front before any cache short-circuit.
	for _, part := range fileMeta.Parts {
		if !fpSafeChunkPartRe.MatchString(part) || strings.Contains(part, "..") {
			return nil, fmt.Errorf("unsafe chunk path %q", part)
		}
	}

	// If active snapshot already matches exact detector + bank digest, just bump loaded timestamp.
	bankCanonicalBytes, err := json.Marshal(dubiasLocalBank{
		BuiltAt: manifest.BuiltAt,
		Models:  manifest.Models,
	})
	if err != nil {
		return nil, err
	}
	bankHash := sha256Hex(bankCanonicalBytes)
	if cur := m.active.Load(); cur != nil && cur.DetectorSHA256 == expectedSHA && cur.BankSHA256 == bankHash {
		cloned := *cur
		cloned.LoadedAt = time.Now().UTC()
		return &cloned, nil
	}

	// Download compressed chunks with aggregate size ceiling.
	compressed := make([]byte, 0, 8<<20)
	for _, part := range fileMeta.Parts {
		remaining := int64(fpMaxCompressedBytes - len(compressed))
		if remaining <= 0 {
			return nil, errors.New("compressed detector exceeds maximum size")
		}
		chunk, err := m.httpGetBounded(ctx, source+"chunks/"+part, remaining)
		if err != nil {
			return nil, fmt.Errorf("fetch chunk %s: %w", part, err)
		}
		compressed = append(compressed, chunk...)
	}

	// Bounded zstd decompression.
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(fpMaxDecompressedBytes))
	if err != nil {
		return nil, fmt.Errorf("init zstd decoder: %w", err)
	}
	defer decoder.Close()
	detectorBytes, err := decoder.DecodeAll(compressed, nil)
	if err != nil {
		return nil, fmt.Errorf("decompress detector: %w", err)
	}
	if len(detectorBytes) > fpMaxDecompressedBytes {
		return nil, errors.New("decompressed detector exceeds maximum size")
	}

	actualSHA := sha256Hex(detectorBytes)
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return nil, fmt.Errorf("detector sha256 verification failed: got %s, want %s", actualSHA, expectedSHA)
	}

	// Stage into an isolated temp dir, validate via lmfpd.Load, then atomically rotate into CacheDir/current.
	if err := os.MkdirAll(m.opts.CacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir: %w", err)
	}
	stageDir, err := os.MkdirTemp(m.opts.CacheDir, "stage-*")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := os.WriteFile(filepath.Join(stageDir, fpBankFilename), bankCanonicalBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write staged bank: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, fpDetectorFilename), detectorBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write staged detector: %w", err)
	}

	snap, err := m.loadVerifiedDirectory(ctx, stageDir, source, expectedSHA)
	if err != nil {
		return nil, fmt.Errorf("validate staged detector: %w", err)
	}

	currentDir := filepath.Join(m.opts.CacheDir, "current")
	backupDir := filepath.Join(m.opts.CacheDir, "previous-"+fmt.Sprintf("%d", time.Now().UnixNano()))
	hasOld := false
	if _, statErr := os.Stat(currentDir); statErr == nil {
		if err := os.Rename(currentDir, backupDir); err == nil {
			hasOld = true
		}
	}
	if err := os.Rename(stageDir, currentDir); err != nil {
		if hasOld {
			_ = os.Rename(backupDir, currentDir)
		}
		return nil, fmt.Errorf("activate verified detector snapshot: %w", err)
	}
	cleanupStage = false
	if hasOld {
		_ = os.RemoveAll(backupDir)
	}
	return snap, nil
}

func (m *FingerprintDetectorManager) httpGetBounded(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if err := m.validateSourceURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Berth-Fingerprint-Client/1.0")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeded %d byte limit", maxBytes)
	}
	return data, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", path, maxBytes)
	}
	return os.ReadFile(path)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
