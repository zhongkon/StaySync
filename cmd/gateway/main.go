package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/visioncyberport/staysync/internal/admin"
	"github.com/visioncyberport/staysync/internal/gateway"
	"github.com/visioncyberport/staysync/internal/ibsg"
	"github.com/visioncyberport/staysync/internal/license"
	"github.com/visioncyberport/staysync/internal/pg"
	"github.com/visioncyberport/staysync/internal/poller"
	"github.com/visioncyberport/staysync/internal/reporter"
	"github.com/visioncyberport/staysync/internal/rezlynx"
	"github.com/visioncyberport/staysync/internal/state"
)

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)

	endpoint := env("REZLYNX_ENDPOINT", "https://pmsws.eu.guestline.net/RLXSoapRouter/rlxsoap.asmx")
	creds := rezlynx.Credentials{
		SiteID:       must("REZLYNX_SITE_ID"),
		InterfaceID:  must("REZLYNX_INTERFACE_ID"),
		OperatorCode: must("REZLYNX_OPERATOR_CODE"),
		Password:     must("REZLYNX_PASSWORD"),
	}
	interval := durEnv("POLL_INTERVAL", 10*time.Second)
	cursorFile := env("CURSOR_FILE", "cursor.txt")

	client := rezlynx.NewClient(endpoint, creds)
	client.Logger = logger

	// Use PostgreSQL when POSTGRES_URL is set; otherwise fall back to memory + file cursor.
	var (
		store         state.Store
		cursor        poller.CursorStore
		userStore     admin.UserStore
		settingsStore admin.SettingsStore
		auditStore    admin.AuditStore
	)
	if pgURL := os.Getenv("POSTGRES_URL"); pgURL != "" {
		pgStore, err := pg.New(context.Background(), pgURL, creds.SiteID, logger)
		if err != nil {
			logger.Fatalf("postgres: %v", err)
		}
		defer pgStore.Close()
		store = pgStore
		cursor = pgStore
		us, err := admin.NewPGUserStore(pgStore.DB())
		if err != nil {
			logger.Fatalf("admin user store: %v", err)
		}
		userStore = us
		ss, err := admin.NewPGSettingsStore(pgStore.DB())
		if err != nil {
			logger.Fatalf("settings store: %v", err)
		}
		settingsStore = ss
		as, err := admin.NewPGAuditStore(pgStore.DB())
		if err != nil {
			logger.Fatalf("audit store: %v", err)
		}
		auditStore = as
		logger.Printf("using PostgreSQL store")
	} else {
		store = state.NewMemStore()
		cursor = &poller.FileCursor{Path: cursorFile}
		userStore = admin.NewMemUserStore()
		settingsStore = admin.NewMemSettingsStore()
		auditStore = admin.NewMemAuditStore()
		logger.Printf("using in-memory store | cursor=%s", cursorFile)
	}

	// Seed a default IT user if no users exist yet.
	if users, _ := userStore.ListUsers(); len(users) == 0 {
		defaultUser := env("ADMIN_USER", "admin")
		defaultPass := env("ADMIN_PASS", "changeme")
		if err := userStore.CreateUser(defaultUser, defaultPass, admin.RoleIT); err != nil {
			logger.Printf("seed default user: %v", err)
		} else {
			logger.Printf("created default IT user=%q (change the password!)", defaultUser)
		}
	}

	// Load iBSG settings from DB; fall back to env vars on first run.
	ibsgCfg, err := settingsStore.LoadIBSG()
	if err != nil {
		ibsgCfg = admin.IBSGSettings{
			BaseURL:    os.Getenv("IBSG_BASE_URL"),
			Policy:     env("IBSG_POLICY", "guest"),
			Concurrent: intEnv("IBSG_CONCURRENT", 4),
		}
		if saveErr := settingsStore.SaveIBSG(ibsgCfg); saveErr != nil {
			logger.Printf("save initial ibsg settings: %v", saveErr)
		}
	}

	// Build and wrap the adapter in a HotSwap so the admin UI can reconfigure it live.
	hotswap := gateway.NewHotSwap(buildAdapter(ibsgCfg, logger))
	if ibsgCfg.BaseURL != "" {
		if err := hotswap.Ping(context.Background()); err != nil {
			logger.Printf("WARNING: iBSG not reachable yet (continuing): %v", err)
		} else {
			logger.Printf("iBSG reachable | base=%s policy=%s", ibsgCfg.BaseURL, ibsgCfg.Policy)
		}
	} else {
		logger.Printf("iBSG BaseURL not set — dry run with LogAdapter")
	}

	registry := admin.NewRegistry()

	adminAddr := env("ADMIN_ADDR", ":8080")
	adminSrv := &admin.Server{
		Registry:        registry,
		Setter:          hotswap,
		Logger:          logger,
		UserStore:       userStore,
		Sessions:        admin.NewSessionStore(),
		SettingsStore:   settingsStore,
		AuditStore:      auditStore,
		LicenseVerifier: license.VerifyStaySyncKey,
		PingIBSG: func(baseURL string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tmp := gateway.NewHotSwap(buildAdapter(admin.IBSGSettings{BaseURL: baseURL, Policy: "guest"}, logger))
			return tmp.Ping(ctx)
		},
		ApplyIBSG: func(cfg admin.IBSGSettings) error {
			hotswap.Swap(buildAdapter(cfg, logger))
			logger.Printf("iBSG adapter hot-swapped | base=%q policy=%q concurrent=%d", cfg.BaseURL, cfg.Policy, cfg.Concurrent)
			return nil
		},
	}
	httpSrv := &http.Server{Addr: adminAddr, Handler: adminSrv.Handler()}
	go func() {
		logger.Printf("admin UI listening on %s", adminAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Printf("admin HTTP: %v", err)
		}
	}()

	reconcileNow := make(chan struct{}, 1)
	p := &poller.Poller{
		Client:            client,
		Adapter:           hotswap,
		Store:             store,
		Cursor:            cursor,
		Registry:          registry,
		Interval:          interval,
		ReconcileInterval: durEnv("RECONCILE_INTERVAL", 5*time.Minute),
		ReconcileNow:      reconcileNow,
		Logger:            logger,
	}
	adminSrv.TriggerResync = p.TriggerReconcile

	// Build license monitor reporter — optional; nil when env vars are absent.
	var rep *reporter.Reporter
	if monURL := os.Getenv("MONITOR_URL"); monURL != "" {
		licenseKey := os.Getenv("LICENSE_KEY")
		if licenseKey == "" {
			logger.Printf("WARNING: MONITOR_URL set but LICENSE_KEY missing — reporter disabled")
		} else {
			stateDir := env("MONITOR_STATE_DIR", "/data/monitor")
			if err := os.MkdirAll(stateDir, 0700); err != nil {
				logger.Printf("WARNING: cannot create monitor state dir %s: %v — reporter disabled", stateDir, err)
			} else {
				rep = reporter.New(reporter.Config{
					BaseURL:    monURL,
					LicenseKey: licenseKey,
					AppVersion: "1.0.0",
					InstanceID: reporter.Fingerprint("staysync", filepath.Join(stateDir, "machine_id")),
					Hostname:   hostname(),
					OS:         runtime.GOOS + "/" + runtime.GOARCH,
					Interval:   durEnv("MONITOR_INTERVAL", 5*time.Minute),
					TokenPath:  filepath.Join(stateDir, "monitor_token"),
					Logf:       logger.Printf,
					Metrics: func() map[string]any {
						return map[string]any{
							"rooms_active":    len(registry.Rooms()),
							"checkins_total":  atomic.LoadInt64(&p.CheckinsTotal),
							"checkouts_total": atomic.LoadInt64(&p.CheckoutsTotal),
							"movements_total": atomic.LoadInt64(&p.MovementsTotal),
							"reconcile_runs":  atomic.LoadInt64(&p.ReconcileRuns),
							"ibsg_configured": ibsgCfg.BaseURL != "",
						}
					},
				})
				logger.Printf("license monitor reporter configured | url=%s", monURL)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if rep != nil {
		rep.Start(ctx) // runs in its own goroutine; fail-open
	}

	logger.Printf("starting StaySync | endpoint=%s interval=%s", endpoint, interval)
	if err := p.Run(ctx); err != nil && err != context.Canceled {
		logger.Fatalf("poller stopped: %v", err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	logger.Printf("shutdown complete")
}

// buildAdapter creates an ibsg.Adapter for the given config, or a LogAdapter for dry-run.
func buildAdapter(cfg admin.IBSGSettings, logger *log.Logger) gateway.Adapter {
	if cfg.BaseURL == "" {
		return gateway.LogAdapter{Logger: logger}
	}
	concurrent := cfg.Concurrent
	if concurrent <= 0 {
		concurrent = 4
	}
	return ibsg.New(ibsg.Config{
		BaseURL:    cfg.BaseURL,
		Policy:     cfg.Policy,
		Concurrent: concurrent,
		Logger:     logger,
	})
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func must(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatalf("missing required env %s", key)
	}
	return v
}

func durEnv(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func intEnv(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}
