package ibsg

import (
	"bytes"
	"context"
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
type Config struct {
	BaseURL    string // e.g. http://10.x.x.x/api  (trailing slash trimmed)
	Policy     string // iBSG policy name assigned to new room accounts
	Concurrent int    // max simultaneous devices per room (0 = omit / use policy default)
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

// Authorize creates (or reactivates) an iBSG account for the room.
//
//	login  = room number
//	passwd = guest surname  (the "room number + surname" captive-portal pattern)
//	expire = end-of-DepartDate Unix timestamp (safety net; checkout movement also revokes)
//
// Adjust the credential scheme to match how your iBSG portal collects login fields.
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
	expire := departExpire(g.DepartDate)

	status, body, err := a.create(ctx, login, passwd, expire)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusCreated: // 201 — new account
		return nil
	case http.StatusConflict: // 409 — account exists (room turnover): reactivate + refresh passwd
		return a.setState(ctx, login, true, passwd, expire)
	default:
		return fmt.Errorf("ibsg create room=%s: http %d: %s", login, status, body)
	}
}

// Revoke deactivates the room account and best-effort kicks any live sessions.
func (a *Adapter) Revoke(ctx context.Context, roomID string) error {
	login := sanitize(roomID, 24)
	if len(login) < 3 {
		return nil
	}
	if err := a.setState(ctx, login, false, "", 0); err != nil {
		return err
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

// SetPassword updates the password for an existing room account without revoking
// the session — used by the admin UI when a different guest name is selected.
func (a *Adapter) SetPassword(ctx context.Context, roomID, password string) error {
	login := sanitize(roomID, 24)
	if len(login) < 3 {
		return nil
	}
	passwd := sanitize(password, 24)
	return a.setState(ctx, login, true, passwd, 0)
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

func (a *Adapter) create(ctx context.Context, login, passwd string, expire int64) (int, string, error) {
	payload := map[string]any{
		"policy": a.cfg.Policy,
		"login":  login,
		"passwd": passwd,
	}
	if a.cfg.Concurrent > 0 {
		payload["concurrent"] = a.cfg.Concurrent
	}
	if expire > 0 {
		payload["expire"] = expire
	}
	return a.do(ctx, http.MethodPost, "/manager/account/", payload)
}

func (a *Adapter) setState(ctx context.Context, login string, active bool, passwd string, expire int64) error {
	payload := map[string]any{
		"login": login,
		"state": active,
	}
	if passwd != "" {
		payload["passwd"] = passwd
	}
	if expire > 0 {
		payload["expire"] = expire
	}
	status, body, err := a.do(ctx, http.MethodPut, "/manager/account/", payload)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("ibsg setState login=%s active=%v: http %d: %s", login, active, status, body)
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

// departExpire converts a YYYY-MM-DD checkout date to a Unix timestamp at
// end-of-day UTC, used as the iBSG account expiry safety net.
func departExpire(date string) int64 {
	if date == "" {
		return 0
	}
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		return 0
	}
	return t.UTC().Add(24*time.Hour - time.Second).Unix()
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
