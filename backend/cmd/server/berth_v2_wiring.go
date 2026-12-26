package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/jk-zhang-meta/berth/internal/config"
	"github.com/jk-zhang-meta/berth/internal/handler"
	"github.com/jk-zhang-meta/berth/internal/handler/admin"
	"github.com/jk-zhang-meta/berth/internal/pkg/cage"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/redis/go-redis/v9"
)

type berthV2Deps struct {
	db                       *sql.DB
	redis                    *redis.Client
	cfg                      *config.Config
	adminService             service.AdminService
	oAuthRefreshAPI          *service.OAuthRefreshAPI
	claudeTokenProvider      *service.ClaudeTokenProvider
	openAITokenProvider      *service.OpenAITokenProvider
	antigravityTokenProvider *service.AntigravityTokenProvider
	geminiTokenProvider      *service.GeminiTokenProvider
	grokTokenProvider        *service.GrokTokenProvider
	accountUsageService      *service.AccountUsageService
	claudeResetCreditService *service.ClaudeResetCreditService
	openAIQuotaService       *service.OpenAIQuotaService
	marketplace              *service.MarketplaceService
	paymentService           *service.PaymentService
	paymentConfigService     *service.PaymentConfigService
	stewardStore             *service.StewardStore
	billingService           *service.BillingService
	concurrencyService       *service.ConcurrencyService
	concurrencyCache         service.EdgeAccountPermitCache
	cnProviderHandler        *admin.CNProviderHandler
	handlers                 *handler.Handlers
}

func validateBerthV2Deps(deps berthV2Deps) error {
	var missing []string
	if deps.db == nil {
		missing = append(missing, "db")
	}
	if deps.adminService == nil {
		missing = append(missing, "adminService")
	}
	if deps.oAuthRefreshAPI == nil {
		missing = append(missing, "oAuthRefreshAPI")
	}
	if deps.marketplace == nil {
		missing = append(missing, "marketplace")
	}
	if deps.paymentService == nil {
		missing = append(missing, "paymentService")
	}
	if deps.paymentConfigService == nil {
		missing = append(missing, "paymentConfigService")
	}
	if deps.stewardStore == nil {
		missing = append(missing, "stewardStore")
	}
	if deps.concurrencyService == nil {
		missing = append(missing, "concurrencyService")
	}
	if deps.concurrencyCache == nil {
		missing = append(missing, "concurrencyCache")
	}
	if deps.accountUsageService == nil {
		missing = append(missing, "accountUsageService")
	}
	if deps.claudeResetCreditService == nil {
		missing = append(missing, "claudeResetCreditService")
	}
	if deps.openAIQuotaService == nil {
		missing = append(missing, "openAIQuotaService")
	}
	if deps.cnProviderHandler == nil {
		missing = append(missing, "cnProviderHandler")
	}
	if deps.handlers == nil {
		missing = append(missing, "handlers")
	} else if deps.handlers.Marketplace == nil {
		missing = append(missing, "handlers.Marketplace")
	}
	if len(missing) > 0 {
		return fmt.Errorf("berth-v2 wiring failed: missing required dependencies: %s", strings.Join(missing, ", "))
	}
	return nil
}

// wireBerthV2 initializes all Berth v2 subsystems (Account Cage + WAL Refresh,
// Adaptive Concurrency Advisor, Marketplace Online Payment Closure, and
// MeshHarbor-style Zones / Admin Landing Grants / Edge Session Leases) via a
// single clean bootstrap outside wire_gen.go so future Sub2API merges stay thin.
// Fails closed at startup if any required production dependency is missing.
func wireBerthV2(deps berthV2Deps) (func(), error) {
	if err := validateBerthV2Deps(deps); err != nil {
		return nil, err
	}

	var cleanups []func()
	runCleanup := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	// Track A: Account Cage + OAuth Refresh WAL journal.
	cagePool := cage.NewCageTransportPool()
	cageService := service.NewBerthAccountCageService(deps.db, cagePool)
	walStore := service.NewPostgresOAuthRefreshWALStore(deps.db)
	refreshWAL := service.NewBerthOAuthRefreshWAL(walStore, cageService)
	deps.oAuthRefreshAPI.SetRefreshWAL(refreshWAL)
	if deps.handlers.Admin != nil {
		if deps.handlers.Admin.Group != nil {
			deps.handlers.Admin.Group.SetStewards(deps.stewardStore)
		}
		if deps.handlers.Admin.Account != nil {
			deps.handlers.Admin.Account.SetOAuthRefreshAPI(deps.oAuthRefreshAPI)
		}
		if deps.handlers.Admin.OpenAIOAuth != nil {
			deps.handlers.Admin.OpenAIOAuth.SetOAuthRefreshAPI(deps.oAuthRefreshAPI)
		}
		if deps.handlers.Admin.GrokOAuth != nil {
			deps.handlers.Admin.GrokOAuth.SetOAuthRefreshAPI(deps.oAuthRefreshAPI)
		}
	}

	// Track B: Adaptive Concurrency Advisor + CNProvider Steward RBAC + universal child+parent cap validator.
	deps.concurrencyService.SetAccountCapValidator(func(ctx context.Context, accountID int64) (service.AccountCapSnapshot, error) {
		var status string
		var schedulable bool
		var concurrency int
		var parentID sql.NullInt64
		err := deps.db.QueryRowContext(
			ctx,
			`SELECT status, schedulable, concurrency, parent_account_id FROM accounts WHERE id = $1 AND deleted_at IS NULL`,
			accountID,
		).Scan(&status, &schedulable, &concurrency, &parentID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return service.AccountCapSnapshot{}, nil
			}
			return service.AccountCapSnapshot{}, err
		}
		snap := service.AccountCapSnapshot{
			MaxConcurrency: concurrency,
			Active:         status == service.StatusActive && schedulable,
		}
		if parentID.Valid && parentID.Int64 > 0 && parentID.Int64 != accountID {
			snap.ParentAccountID = parentID.Int64
			var pStatus string
			var pConcurrency int
			pErr := deps.db.QueryRowContext(
				ctx,
				`SELECT status, concurrency FROM accounts WHERE id = $1 AND deleted_at IS NULL`,
				parentID.Int64,
			).Scan(&pStatus, &pConcurrency)
			if pErr != nil {
				if errors.Is(pErr, sql.ErrNoRows) {
					snap.ParentActive = false
					return snap, nil
				}
				return service.AccountCapSnapshot{}, pErr
			}
			snap.ParentActive = pStatus == service.StatusActive
			snap.ParentMaxConcurrency = pConcurrency
		}
		return snap, nil
	})
	concurrencyAdvisor := service.NewBerthConcurrencyAdvisor(deps.db)
	managedAdmin, ok := deps.adminService.(interface {
		SetConcurrencyAdvisor(*service.BerthConcurrencyAdvisor)
		SetAccountCageService(*service.BerthAccountCageService)
	})
	if !ok {
		runCleanup()
		return nil, errors.New("berth-v2 wiring failed: adminService does not implement SetConcurrencyAdvisor/SetAccountCageService")
	}
	managedAdmin.SetConcurrencyAdvisor(concurrencyAdvisor)
	managedAdmin.SetAccountCageService(cageService)
	deps.cnProviderHandler.SetStewards(deps.stewardStore)
	deps.handlers.BerthConcurrency = handler.NewBerthConcurrencyHandler(concurrencyAdvisor, deps.stewardStore)

	ctx, cancel := context.WithCancel(context.Background())
	concurrencyAdvisor.Start(ctx)
	cleanups = append(cleanups, func() {
		cancel()
		concurrencyAdvisor.Stop()
	})

	// Track C: Marketplace crash-safe online payment closure & 15s reconciler.
	marketplacePayment := service.NewMarketplacePaymentService(
		deps.db,
		deps.marketplace,
		deps.paymentService,
		deps.paymentConfigService,
	)
	deps.handlers.Marketplace.SetMarketplacePayment(marketplacePayment)

	// Track D: MeshHarbor Logical Zones, Admin Landing Node Grants & Edge Lease Hub.
	pub, priv, err := loadOrGenerateBerthEdgeSigningKey(deps.cfg)
	if err != nil {
		runCleanup()
		return nil, fmt.Errorf("berth-v2 edge signing key: %w", err)
	}
	keyID := edgeproto.KeyIDFromPublicKey(pub)
	zoneService := service.NewBerthZoneService(deps.db)
	grantService := service.NewBerthLandingGrantService(deps.db)
	edgeLeaseService := service.NewBerthEdgeLeaseService(deps.db, zoneService, grantService, pub, priv, keyID)
	cageService.SetEdgeLeaseService(edgeLeaseService)
	if backfilled, bfErr := cageService.BackfillMissingCages(ctx); bfErr != nil {
		log.Printf("Warning: berth-v2 account cage backfill failed: %v", bfErr)
	} else if backfilled > 0 {
		log.Printf("Berth-v2: backfilled %d missing account_cages", backfilled)
	}
	edgeLeaseService.SetEdgeUsageTelemetry(deps.db, deps.billingService, admin.InvalidateAccountTodayStatsCache)
	service.RegisterDefaultEdgeLeaseService(edgeLeaseService)
	deps.handlers.BerthEdge = handler.NewBerthEdgeHandler(zoneService, grantService, edgeLeaseService)
	deps.handlers.BerthEdge.SetAccountLookup(deps.adminService)
	deps.handlers.BerthEdge.SetCageLookup(cageService)
	deps.handlers.BerthEdge.SetAccountPermitCache(deps.concurrencyCache)
	deps.handlers.BerthEdge.SetTokenRefresher(&service.MultiPlatformEdgeTokenRefresher{
		Claude:      deps.claudeTokenProvider,
		OpenAI:      deps.openAITokenProvider,
		Antigravity: deps.antigravityTokenProvider,
		Gemini:      deps.geminiTokenProvider,
		Grok:        deps.grokTokenProvider,
		Accounts:    deps.adminService,
	})
	leaseStatusService := service.NewBerthLeaseStatusService(
		edgeLeaseService,
		deps.adminService,
		deps.accountUsageService,
		deps.claudeResetCreditService,
		deps.openAIQuotaService,
	)
	deps.handlers.BerthEdge.SetLeaseStatusService(leaseStatusService)

	if fabricBHE1Cfg, ok := service.BerthFabricBHE1ConfigFromEnv(func(lookupCtx context.Context, nodeID int64) (ed25519.PublicKey, error) {
		return zoneService.LookupNodePubKey(lookupCtx, nodeID)
	}); ok {
		fabricBHE1, fbErr := service.NewBerthFabricBHE1Bridge(fabricBHE1Cfg)
		if fbErr != nil {
			runCleanup()
			return nil, fmt.Errorf("berth-v2 harbor-fabric bhe1 init: %w", fbErr)
		}
		if fbErr := fabricBHE1.Start(ctx); fbErr != nil {
			runCleanup()
			return nil, fmt.Errorf("berth-v2 harbor-fabric bhe1 start: %w", fbErr)
		}
		cleanups = append(cleanups, fabricBHE1.Stop)
	}

	// Track E: Per-account Dubias (lmfpd) model fingerprint diagnostics.
	if deps.handlers.Admin != nil && deps.handlers.Admin.Account != nil {
		if ats := deps.handlers.Admin.Account.AccountTestService(); ats != nil {
			ats.SetOpenAITokenProvider(deps.openAITokenProvider)
			fpCacheDir := filepath.Join(os.TempDir(), "berth-lmfpd")
			if deps.cfg != nil && strings.TrimSpace(deps.cfg.Pricing.DataDir) != "" {
				fpCacheDir = filepath.Join(deps.cfg.Pricing.DataDir, "lmfpd")
			}
			fpRepo := service.NewBerthFingerprintRepository(deps.db)
			fpDetectorMgr := service.NewFingerprintDetectorManager(service.FingerprintDetectorOptions{
				CacheDir: fpCacheDir,
			})
			fpProbe := service.NewBerthAccountTextProbe(ats, deps.concurrencyService, cageService)
			fpService := service.NewBerthFingerprintService(fpRepo, fpDetectorMgr, fpProbe, deps.redis)
			if recovered, recErr := fpService.RecoverStaleRuns(ctx); recErr != nil {
				log.Printf("Warning: berth-v2 fingerprint stale-run recovery failed: %v", recErr)
			} else if recovered > 0 {
				log.Printf("Berth-v2: recovered %d stale running fingerprint tests", recovered)
			}
			fpService.StartStaleReconciler(ctx)
			deps.handlers.Admin.Account.SetFingerprintService(fpService)
			deps.handlers.BerthFingerprint = handler.NewBerthFingerprintHandler(fpService, deps.stewardStore)
		}
	}

	return runCleanup, nil
}

func parseEd25519KeyBytes(raw []byte) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	switch len(raw) {
	case ed25519.SeedSize:
		priv := ed25519.NewKeyFromSeed(raw)
		return priv.Public().(ed25519.PublicKey), priv, nil
	case ed25519.PrivateKeySize:
		// Reconstruct from seed and reject mismatched public halves (Codex Review Medium).
		reconstructed := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(reconstructed[ed25519.SeedSize:], raw[ed25519.SeedSize:]) {
			return nil, nil, errors.New("inconsistent 64-byte Ed25519 private key: embedded public key does not match seed")
		}
		return reconstructed.Public().(ed25519.PublicKey), reconstructed, nil
	default:
		return nil, nil, fmt.Errorf("unexpected Ed25519 key length %d", len(raw))
	}
}

func loadOrGenerateBerthEdgeSigningKey(cfg *config.Config) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if rawEnv := strings.TrimSpace(os.Getenv("BERTH_EDGE_SIGNING_PRIVATE_KEY")); rawEnv != "" {
		raw, err := base64.RawURLEncoding.DecodeString(rawEnv)
		if err != nil {
			raw, err = base64.StdEncoding.DecodeString(rawEnv)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("decode BERTH_EDGE_SIGNING_PRIVATE_KEY: %w", err)
		}
		return parseEd25519KeyBytes(raw)
	}

	keyPath := strings.TrimSpace(os.Getenv("BERTH_EDGE_SIGNING_KEY_FILE"))
	if keyPath == "" && cfg != nil && strings.TrimSpace(cfg.Pricing.DataDir) != "" {
		keyPath = filepath.Join(cfg.Pricing.DataDir, "berth-edge-signing.key")
	}
	if keyPath != "" {
		if data, err := os.ReadFile(keyPath); err == nil {
			trimmed := strings.TrimSpace(string(data))
			raw, decErr := base64.RawURLEncoding.DecodeString(trimmed)
			if decErr != nil {
				raw, decErr = base64.StdEncoding.DecodeString(trimmed)
			}
			if decErr != nil {
				return nil, nil, fmt.Errorf("decode key file %s: %w", keyPath, decErr)
			}
			return parseEd25519KeyBytes(raw)
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if keyPath != "" {
		if mkErr := os.MkdirAll(filepath.Dir(keyPath), 0o700); mkErr == nil {
			encoded := base64.RawURLEncoding.EncodeToString(priv.Seed())
			if wrErr := os.WriteFile(keyPath, []byte(encoded+"\n"), 0o600); wrErr != nil {
				log.Printf("Warning: unable to persist Berth Edge signing key to %s: %v", keyPath, wrErr)
			}
		}
	}
	return pub, priv, nil
}
