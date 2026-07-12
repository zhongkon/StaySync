package ibsg

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/visioncyberport/staysync/internal/state"
)

// Config for the iBSG 3.5 REST API.
//
// Auth note: the iBSG API authorises by source-IP allowlist (a 401 means the
// requesting host is not permitted), NOT by token. The host running this
// service must be added to the iBSG API access list.
//
// Firmware behaviour (proven on production 2026-07-11, Royal Phuket City):
//   - PUT /manager/account/ does NOT work — returns 404 INVALID RESOURCE OR
//     ACTION even when the account exists. All state changes use PATCH.
//   - PATCH is a state-CHANGE command: if the requested state equals the
//     current state it returns 409 "already in specify state" and the passwd
//     in that request is NOT applied.
//   - Therefore a password is set reliably only via a two-step toggle:
//     PATCH {state:false, passwd} then PATCH {state:true, passwd} — the second
//     step is always a real state change, so the password is guaranteed applied.
//   - Max devices per user is configured in the policy on the iBSG admin page,
//     not via the account API (Concurrent below is kept for the admin UI but
//     is not sent to iBSG).
//   - expire is a "YYYY-MM-DD" date string.
type Config struct {
	BaseURL    string // e.g. http://10.x.x.x/api  (trailing slash trimmed)
	Policy     string // iBSG policy name assigned to new room accounts
	Concurrent int    // informational only — device limit lives in the iBSG policy
	Logger     *log.Logger
}

type Adapter struct {
	cfg  Config
	http *http.Client
}

func New(cfg Config) *Adapter {
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return &Adapter{
		cfg:  cfg,
		http: &http.Client{Timeout: 15 * time.Second},
	}
}

// Authorize creates (or re-enables) an iBSG account for the room.
//
//	login  = room number
//	passwd = guest surname  (the "room number + surname" captive-portal pattern)
//	expire = DepartDate (safety net; checkout movement also revokes)
func (a *Adapter) Authorize(ctx context.Context, g state.Guest) error {
	login := sanitize(g.RoomID, 24)
	if len(login) < 3 {
		a.cfg.Logger.Printf("ibsg: skip room=%q (login must be 3-24 chars)", g.RoomID)
		return nil
	}
	passwd := sanitize(g.Surname, 24)
	if passwd == "" {
		passwd = sanitize(g.BookRef, 24)
	}

	status, body, err := a.create(ctx, login, passwd, expireDate(g.DepartDate))
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK, http.StatusCreated: // new account — passwd set by POST
		// Default state after create varies by firmware; make sure it is active.
		// 409 here means "already active" which is exactly what we want.
		st, b, err := a.patchState(ctx, login, true, passwd)
		if err != nil {
			return err
		}
		if !patchOK(st) {
			return fmt.Errorf("ibsg activate room=%s: http %d: %s", login, st, b)
		}
		return nil
	case http.StatusConflict: // account exists (room turnover) — set passwd via toggle
		return a.togglePassword(ctx, login, passwd)
	default:
		return fmt.Errorf("ibsg create room=%s: http %d: %s", login, status, body)
	}
}

// Revoke deactivates the room account (scrambling the password so the old
// credentials are useless) and best-effort kicks any live sessions.
// A 409 "already in specify state" means the account is already disabled —
// treated as success so checkout can be retried safely.
func (a *Adapter) Revoke(ctx context.Context, roomID string) error {
	login := sanitize(roomID, 24)
	if len(login) < 3 {
		return nil
	}
	status, body, err := a.patchState(ctx, login, false, scramblePasswd())
	if err != nil {
		return err
	}
	if status == http.StatusNotFound { // no such account — nothing to revoke
		a.cfg.Logger.Printf("ibsg: revoke room=%s: no account (404), skipping", login)
		return nil
	}
	if !patchOK(status) {
		return fmt.Errorf("ibsg revoke room=%s: http %d: %s", login, status, body)
	}
	// Best-effort: drop currently connected devices so internet stops immediately.
	sessions, err := a.onlineByLogin(ctx, login)
	if err != nil {
		a.cfg.Logger.Printf("ibsg: list sessions room=%s: %v", login, err)
		return nil
	}
	for _, s := range sessions {
		if s.IP == "" || s.MAC == "" {
			continue
		}
		if err := a.logoutSession(ctx, s.IP, s.MAC); err != nil {
			a.cfg.Logger.Printf("ibsg: logout room=%s ip=%s: %v", login, s.IP, err)
		}
	}
	return nil
}

// SetPassword updates the password for an existing room account — used by the
// admin UI when a different guest name is selected or an override is set.
// The firmware only applies a password on an accepted state change, so this
// always runs the disable→enable toggle and the account ends up active.
func (a *Adapter) SetPassword(ctx context.Context, roomID, password string) error {
	login := sanitize(roomID, 24)
	if len(login) < 3 {
		return nil
	}
	return a.togglePassword(ctx, login, sanitize(password, 24))
}

// Ping verifies reachability + host allowlisting via GET /manager/policy/.
func (a *Adapter) Ping(ctx context.Context) error {
	status, body, err := a.do(ctx, http.MethodGet, "/manager/policy/", nil)
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized {
		return fmt.Errorf("401 — this host is not on the iBSG API access list")
	}
	if status != http.StatusOK {
		return fmt.Errorf("ping: http %d: %s", status, body)
	}
	return nil
}

// togglePassword sets a password via the proven two-step toggle:
// PATCH {state:false, passwd} then PATCH {state:true, passwd}.
// Step 1 may return 409 if the account is already inactive (passwd not applied
// there — fine, step 2 applies it). Step 2 is then always a real state change.
func (a *Adapter) togglePassword(ctx context.Context, login, passwd string) error {
	st, body, err := a.patchState(ctx, login, false, passwd)
	if err != nil {
		return err
	}
	if !patchOK(st) {
		return fmt.Errorf("ibsg toggle(step1 disable) login=%s: http %d: %s", login, st, body)
	}
	st, body, err = a.patchState(ctx, login, true, passwd)
	if err != nil {
		return err
	}
	if st == http.StatusOK || st == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("ibsg toggle(step2 enable) login=%s: http %d: %s", login, st, body)
}

func (a *Adapter) create(ctx context.Context, login, passwd, expire string) (int, string, error) {
	payload := map[string]any{
		"policy": a.cfg.Policy,
		"login":  login,
		"passwd": passwd,
		"mac":    "",
	}
	if expire != "" {
		payload["expire"] = expire
	}
	return a.do(ctx, http.MethodPost, "/manager/account/", payload)
}

func (a *Adapter) patchState(ctx context.Context, login string, active bool, passwd string) (int, string, error) {
	payload := map[string]any{
		"login": login,
		"state": active,
	}
	if passwd != "" {
		payload["passwd"] = passwd
	}
	return a.do(ctx, http.MethodPatch, "/manager/account/", payload)
}

// patchOK reports whether a PATCH result achieved the desired state:
// 200/204 = changed, 409 = already in that state (goal already met).
func patchOK(status int) bool {
	return status == http.StatusOK || status == http.StatusNoContent || status == http.StatusConflict
}

type onlineUser struct {
	Login string `json:"login"`
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
}

func (a *Adapter) onlineByLogin(ctx context.Context, login string) ([]onlineUser, error) {
	path := "/authentication/login/?login=" + url.QueryEscape(login)
	status, body, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("http %d: %s", status, body)
	}
	var nested [][]onlineUser
	if err := json.Unmarshal([]byte(body), &nested); err != nil {
		return nil, fmt.Errorf("decode online users: %w", err)
	}
	var out []onlineUser
	for _, grp := range nested {
		out = append(out, grp...)
	}
	return out, nil
}

func (a *Adapter) logoutSession(ctx context.Context, ip, mac string) error {
	path := fmt.Sprintf("/authentication/logout/?ip=%s&mac=%s", url.QueryEscape(ip), url.QueryEscape(mac))
	status, body, err := a.do(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("http %d: %s", status, body)
}

func (a *Adapter) do(ctx context.Context, method, path string, payload any) (int, string, error) {
	var rdr io.Reader
	if payload != nil {
		buf, err := json.Marshal(payload)
		if err != nil {
			return 0, "", err
		}
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.cfg.BaseURL+path, rdr)
	if err != nil {
		return 0, "", err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := a.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b)), nil
}

// expireDate validates a YYYY-MM-DD checkout date used as the iBSG account
// expiry safety net; returns "" (omit) when absent or malformed.
func expireDate(date string) string {
	if date == "" {
		return ""
	}
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return ""
	}
	return date
}

// scramblePasswd returns a random password used when disabling an account at
// checkout, so the departed guest's surname no longer works if the account is
// ever re-enabled without a fresh check-in.
func scramblePasswd() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "x-" + fmt.Sprint(time.Now().UnixNano()%1e8)
	}
	return "x-" + hex.EncodeToString(b)
}

// sanitize trims and rune-safely caps a string at max characters.
func sanitize(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > max {
		r = r[:max]
	}
	return string(r)
}
