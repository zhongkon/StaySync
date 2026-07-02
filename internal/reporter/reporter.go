// Package reporter provides a drop-in, fail-open monitor reporter for client products.
// All heartbeat/enroll operations run in a separate goroutine and never block the caller.
//
// Safety rules implemented:
//  1. Fail-open: all errors are logged and swallowed.
//  2. Load shedding: if Busy() returns true, the tick is skipped.
//  3. No unbounded queue: only the latest snapshot is kept; missed ticks are dropped.
//  4. Single-flight: if a send is in progress, the next tick is skipped (atomic.Bool).
//  5. Circuit breaker: after FailThreshold consecutive failures, backs off exponentially.
//  6. Jitter: ±20% added to the interval to prevent thundering herd.
//  7. Token persistence: instance token is read/written at TokenPath (mode 0600).
//  8. Panic recovery: panics inside the reporter goroutine are caught and logged.
package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Config holds the reporter configuration.
type Config struct {
	BaseURL       string        // https://monitor.yourdomain.com
	LicenseKey    string        // Ed25519 key (existing format)
	AppVersion    string
	InstanceID    string        // stable machine fingerprint
	Hostname      string
	OS            string        // runtime.GOOS + "/" + runtime.GOARCH
	Interval      time.Duration // default 5 minutes
	HTTPTimeout   time.Duration // default 5 seconds
	TokenPath     string        // path to persist instance token (0600)
	MaxBackoff    time.Duration // default 30 minutes
	FailThreshold int           // consecutive failures before circuit opens; default 3
	Logf          func(string, ...any)

	// Hooks provided by the product
	Busy    func() bool           // load shedding: true = skip this tick
	Metrics func() map[string]any // snapshot of atomic counters; must be fast, no blocking
}

// Reporter manages enroll/heartbeat lifecycle in a background goroutine.
type Reporter struct {
	cfg       Config
	hc        *http.Client
	token     atomic.Pointer[string] // nil = not enrolled
	sending   atomic.Bool            // single-flight guard
	fails     int                    // consecutive failures (accessed only in loop goroutine)
	openUntil time.Time              // circuit open until this time
}

// New creates a new Reporter with defaults applied.
func New(cfg Config) *Reporter {
	if cfg.Interval == 0 {
		cfg.Interval = 5 * time.Minute
	}
	if cfg.HTTPTimeout == 0 {
		cfg.HTTPTimeout = 5 * time.Second
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = 30 * time.Minute
	}
	if cfg.FailThreshold == 0 {
		cfg.FailThreshold = 3
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Reporter{
		cfg: cfg,
		hc:  &http.Client{Timeout: cfg.HTTPTimeout},
	}
}

// Start launches the reporter background goroutine. It does not block.
func (r *Reporter) Start(ctx context.Context) {
	go func() {
		defer recoverLog(r.cfg.Logf)
		r.loadToken()
		for {
			d := jitter(r.cfg.Interval)
			select {
			case <-ctx.Done():
				r.sendStopping()
				return
			case <-time.After(d):
				r.tick(ctx)
			}
		}
	}()
}

func (r *Reporter) tick(ctx context.Context) {
	defer recoverLog(r.cfg.Logf)

	// Circuit breaker: skip if open
	if time.Now().Before(r.openUntil) {
		return
	}

	// Load shedding
	if r.cfg.Busy != nil && r.cfg.Busy() {
		r.cfg.Logf("monitor: busy, skipping heartbeat")
		return
	}

	// Single-flight: skip if already sending
	if !r.sending.CompareAndSwap(false, true) {
		return
	}
	defer r.sending.Store(false)

	// Enroll if we don't have a token
	if r.token.Load() == nil {
		if !r.enroll(ctx) {
			r.trip()
			return
		}
	}

	if err := r.heartbeat(ctx); err != nil {
		r.cfg.Logf("monitor: heartbeat failed: %v", err)
		r.trip()
		return
	}

	// Success — reset circuit
	r.fails = 0
	r.openUntil = time.Time{}
}

// trip increments the failure count and opens the circuit with exponential backoff.
func (r *Reporter) trip() {
	r.fails++
	if r.fails >= r.cfg.FailThreshold {
		shift := r.fails - r.cfg.FailThreshold
		if shift > 5 {
			shift = 5
		}
		backoff := r.cfg.Interval << uint(shift)
		if backoff > r.cfg.MaxBackoff {
			backoff = r.cfg.MaxBackoff
		}
		r.openUntil = time.Now().Add(backoff)
		r.cfg.Logf("monitor: circuit open for %s (fails=%d)", backoff, r.fails)
	}
}

// enroll calls POST /api/v1/enroll and stores the returned token.
func (r *Reporter) enroll(ctx context.Context) bool {
	body, _ := json.Marshal(map[string]any{
		"license_key": r.cfg.LicenseKey,
		"instance_id": r.cfg.InstanceID,
		"hostname":    r.cfg.Hostname,
		"os":          r.cfg.OS,
		"app_version": r.cfg.AppVersion,
	})
	req, err := http.NewRequestWithContext(ctx, "POST", r.cfg.BaseURL+"/api/v1/enroll", bytes.NewReader(body))
	if err != nil {
		r.cfg.Logf("monitor: enroll request error: %v", err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.hc.Do(req)
	if err != nil {
		r.cfg.Logf("monitor: enroll failed: %v", err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		r.cfg.Logf("monitor: enroll returned %d", resp.StatusCode)
		return false
	}

	var result struct {
		InstanceToken string `json:"instance_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		r.cfg.Logf("monitor: enroll decode error: %v", err)
		return false
	}
	if result.InstanceToken == "" {
		r.cfg.Logf("monitor: enroll: empty token")
		return false
	}

	r.token.Store(&result.InstanceToken)
	r.saveToken(result.InstanceToken)
	r.cfg.Logf("monitor: enrolled successfully")
	return true
}

// heartbeat calls POST /api/v1/heartbeat.
func (r *Reporter) heartbeat(ctx context.Context) error {
	body, _ := json.Marshal(map[string]any{
		"app_version": r.cfg.AppVersion,
		"status":      "running",
		"metrics":     r.snapshot(),
	})

	tok := r.token.Load()
	if tok == nil {
		return errors.New("no token")
	}

	req, err := http.NewRequestWithContext(ctx, "POST", r.cfg.BaseURL+"/api/v1/heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+*tok)

	resp, err := r.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		// Token revoked — clear and re-enroll on next tick
		r.token.Store(nil)
		r.clearToken()
		return fmt.Errorf("token revoked (401), will re-enroll")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("heartbeat status %d", resp.StatusCode)
	}
	return nil
}

// sendStopping sends a best-effort "stopping" heartbeat on graceful shutdown.
func (r *Reporter) sendStopping() {
	tok := r.token.Load()
	if tok == nil {
		return
	}
	body, _ := json.Marshal(map[string]any{
		"app_version": r.cfg.AppVersion,
		"status":      "stopping",
		"metrics":     r.snapshot(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", r.cfg.BaseURL+"/api/v1/heartbeat", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+*tok)
	resp, err := r.hc.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

// snapshot calls the Metrics hook and returns its result (or empty map if nil).
func (r *Reporter) snapshot() map[string]any {
	if r.cfg.Metrics == nil {
		return map[string]any{}
	}
	m := r.cfg.Metrics()
	if m == nil {
		return map[string]any{}
	}
	return m
}

// loadToken reads the token from TokenPath if present.
func (r *Reporter) loadToken() {
	if r.cfg.TokenPath == "" {
		return
	}
	data, err := os.ReadFile(r.cfg.TokenPath)
	if err != nil {
		return
	}
	tok := strings.TrimSpace(string(data))
	if tok != "" {
		r.token.Store(&tok)
		r.cfg.Logf("monitor: loaded token from %s", r.cfg.TokenPath)
	}
}

// saveToken persists the token to TokenPath with mode 0600.
func (r *Reporter) saveToken(tok string) {
	if r.cfg.TokenPath == "" {
		return
	}
	if err := os.WriteFile(r.cfg.TokenPath, []byte(tok), 0600); err != nil {
		r.cfg.Logf("monitor: failed to save token: %v", err)
	}
}

// clearToken removes the token file.
func (r *Reporter) clearToken() {
	if r.cfg.TokenPath == "" {
		return
	}
	_ = os.Remove(r.cfg.TokenPath)
}

// jitter adds ±20% random variation to d.
// For very small d (< 5ns), returns d unchanged to avoid a zero-range panic.
func jitter(d time.Duration) time.Duration {
	window := int64(d) / 5
	if window <= 0 {
		return d
	}
	j := time.Duration(rand.Int63n(window))
	return d - j/2 + time.Duration(rand.Int63n(int64(j)+1))
}

// recoverLog recovers from a panic in a goroutine, logging if a logf func is provided.
func recoverLog(logf func(string, ...any)) {
	if v := recover(); v != nil {
		logf("monitor: panic recovered: %v", v)
	}
}
