package admin

import (
	"context"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/visioncyberport/staysync/internal/license"
)

// PasswordSetter is satisfied by ibsg.Adapter and gateway.LogAdapter.
type PasswordSetter interface {
	SetPassword(ctx context.Context, roomID, password string) error
}

// Server is the admin HTTP server.
type Server struct {
	Registry      *Registry
	Setter        PasswordSetter
	Logger        *log.Logger
	UserStore     UserStore
	Sessions      *SessionStore
	SettingsStore SettingsStore
	AuditStore    AuditStore
	// ApplyIBSG is called when the admin saves iBSG settings; it hot-swaps the adapter.
	ApplyIBSG func(cfg IBSGSettings) error
	// PingIBSG tests reachability of the given base URL without changing the live adapter.
	PingIBSG func(baseURL string) error
	// TriggerResync requests an immediate PMS reconciliation; returns false if already queued.
	TriggerResync func() bool
	// LicenseVerifier verifies a license key; nil = verification disabled (dev mode).
	LicenseVerifier func(key string) (*license.Payload, error)
}

var (
	loginTmpl = template.Must(template.New("login").Parse(loginHTML))
	appTmpl   = template.Must(template.New("app").Parse(appHTML))
)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)

	// Authenticated — any role
	mux.HandleFunc("/", s.auth("", s.handleApp))
	mux.HandleFunc("/api/me", s.auth("", s.handleMe))
	mux.HandleFunc("/api/rooms", s.auth("", s.handleRooms))
	mux.HandleFunc("/api/rooms/", s.auth("", s.handleRoom))

	// IT only
	mux.HandleFunc("/api/users", s.auth(RoleIT, s.handleUsers))
	mux.HandleFunc("/api/users/", s.auth(RoleIT, s.handleUsersAction))
	mux.HandleFunc("/api/logs", s.auth(RoleIT, s.handleLogs))
	mux.HandleFunc("/api/settings/ibsg/ping", s.auth(RoleIT, s.handleIBSGPing))
	mux.HandleFunc("/api/settings/ibsg", s.auth(RoleIT, s.handleIBSGSettings))
	mux.HandleFunc("/api/settings/license", s.auth(RoleIT, s.handleLicenseSettings))
	mux.HandleFunc("/api/resync", s.auth("", s.handleResync))

	return mux
}

// ── auth middleware ───────────────────────────────────────────────────────────

type ctxKey struct{}

func (s *Server) auth(requiredRole string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.getSession(r)
		if !ok {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				jsonErr(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if requiredRole == RoleIT && sess.Role != RoleIT {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				jsonErr(w, "forbidden", http.StatusForbidden)
				return
			}
			http.Error(w, "403 Forbidden", http.StatusForbidden)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	}
}

func (s *Server) getSession(r *http.Request) (sessionData, bool) {
	c, err := r.Cookie("staysync_sid")
	if err != nil {
		return sessionData{}, false
	}
	return s.Sessions.Get(c.Value)
}

func sess(r *http.Request) sessionData {
	d, _ := r.Context().Value(ctxKey{}).(sessionData)
	return d
}

// ── login / logout ────────────────────────────────────────────────────────────

type loginData struct{ Error string }

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = loginTmpl.Execute(w, loginData{})
	case http.MethodPost:
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		user, err := s.UserStore.CheckPassword(username, password)
		if err != nil {
			errMsg := "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"
			detail := ""
			if err == ErrUserDisabled {
				errMsg = "บัญชีนี้ถูกปิดใช้งาน กรุณาติดต่อผู้ดูแลระบบ"
				detail = "account disabled"
			}
			s.audit(r, username, "login_failed", username, detail, false)
			w.WriteHeader(http.StatusUnauthorized)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = loginTmpl.Execute(w, loginData{Error: errMsg})
			return
		}
		token, err := s.Sessions.Create(user.Username, user.Role)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.audit(r, user.Username, "login", "", "", true)
		_ = s.UserStore.TouchLastLogin(user.Username)
		http.SetCookie(w, &http.Cookie{
			Name:     "staysync_sid",
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("staysync_sid"); err == nil {
		if sd, ok := s.Sessions.Get(c.Value); ok {
			s.audit(r, sd.Username, "logout", "", "", true)
		}
		s.Sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "staysync_sid", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ── app shell ─────────────────────────────────────────────────────────────────

type appData struct{ UserJSON template.JS }

func (s *Server) handleApp(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	sd := sess(r)
	b, _ := json.Marshal(map[string]string{"username": sd.Username, "role": sd.Role})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = appTmpl.Execute(w, appData{UserJSON: template.JS(b)})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sd := sess(r)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"username": sd.Username, "role": sd.Role})
}

// ── rooms API (unchanged logic) ───────────────────────────────────────────────

type roomJSON struct {
	PasswordOverride string `json:"passwordOverride"`
	RoomID      string      `json:"roomID"`
	BookRef     string      `json:"bookRef"`
	DepartDate  string      `json:"departDate"`
	Guests      []guestJSON `json:"guests"`
	SelectedIdx int         `json:"selectedIdx"`
	Password    string      `json:"password"`
}
type guestJSON struct {
	Forename string `json:"forename"`
	Surname  string `json:"surname"`
}

func (s *Server) handleRooms(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rooms := s.Registry.Rooms()
	out := make([]roomJSON, 0, len(rooms))
	for _, room := range rooms {
		guests := make([]guestJSON, len(room.Guests))
		for i, g := range room.Guests {
			guests[i] = guestJSON{Forename: g.Forename, Surname: g.Surname}
		}
		out = append(out, roomJSON{
			RoomID: room.RoomID, BookRef: room.BookRef, DepartDate: room.DepartDate,
			Guests: guests, SelectedIdx: room.SelectedIdx, Password: room.Password(),
			PasswordOverride: room.PasswordOverride,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleRoom(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/rooms/")
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	roomID, action := parts[0], parts[1]
	w.Header().Set("Content-Type", "application/json")
	switch action {
	case "select":
		s.handleSelect(w, r, roomID)
	case "reset":
		s.handleReset(w, r, roomID)
	case "password":
		s.handlePasswordOverride(w, r, roomID)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleSelect(w http.ResponseWriter, r *http.Request, roomID string) {
	var req struct{ Idx int `json:"idx"` }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, "invalid json", http.StatusBadRequest)
		return
	}
	entry, ok := s.Registry.SetSelected(roomID, req.Idx)
	if !ok {
		jsonErr(w, "invalid room or guest index", http.StatusBadRequest)
		return
	}
	pwd := entry.Password()
	if s.Setter != nil {
		if err := s.Setter.SetPassword(r.Context(), roomID, pwd); err != nil {
			s.Logger.Printf("admin setpassword room=%s: %v", roomID, err)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	s.audit(r, sess(r).Username, "room_select", roomID, "idx:"+strconv.Itoa(req.Idx), true)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "password": pwd})
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, roomID string) {
	// Clear any manual override so Password() returns the selected guest's surname.
	s.Registry.ClearOverride(roomID)
	entry, ok := s.Registry.Get(roomID)
	if !ok {
		jsonErr(w, "room not found", http.StatusNotFound)
		return
	}
	pwd := entry.Password()
	if s.Setter != nil {
		if err := s.Setter.SetPassword(r.Context(), roomID, pwd); err != nil {
			s.Logger.Printf("admin reset room=%s: %v", roomID, err)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	s.audit(r, sess(r).Username, "room_reset", roomID, "", true)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "password": pwd})
}

func (s *Server) handleResync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	queued := false
	if s.TriggerResync != nil {
		queued = s.TriggerResync()
	}
	s.audit(r, sess(r).Username, "resync", "", "", true)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "queued": queued})
}

func (s *Server) handlePasswordOverride(w http.ResponseWriter, r *http.Request, roomID string) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, "invalid json", http.StatusBadRequest)
		return
	}
	override := strings.TrimSpace(req.Password)
	entry, ok := s.Registry.SetPasswordOverride(roomID, override)
	if !ok {
		jsonErr(w, "room not found", http.StatusNotFound)
		return
	}
	pwd := entry.Password()
	if s.Setter != nil {
		if err := s.Setter.SetPassword(r.Context(), roomID, pwd); err != nil {
			s.Logger.Printf("admin password-override room=%s: %v", roomID, err)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	detail := "override"
	if override == "" {
		detail = "override_cleared"
	}
	s.audit(r, sess(r).Username, "room_password", roomID, detail, true)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "password": pwd, "passwordOverride": override})
}

// ── user management API (IT only) ─────────────────────────────────────────────

type userJSON struct {
	Username  string  `json:"username"`
	Role      string  `json:"role"`
	Active    bool    `json:"active"`
	LastLogin string  `json:"lastLogin"` // RFC3339 or ""
	CreatedAt string  `json:"createdAt"` // RFC3339
}

func toUserJSON(u *User) userJSON {
	j := userJSON{Username: u.Username, Role: u.Role, Active: u.Active}
	if u.LastLogin != nil {
		j.LastLogin = u.LastLogin.Format(time.RFC3339)
	}
	if !u.CreatedAt.IsZero() {
		j.CreatedAt = u.CreatedAt.Format(time.RFC3339)
	}
	return j
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		users, err := s.UserStore.ListUsers()
		if err != nil {
			jsonErr(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]userJSON, len(users))
		for i, u := range users {
			out[i] = toUserJSON(u)
		}
		_ = json.NewEncoder(w).Encode(out)

	case http.MethodPost:
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonErr(w, "invalid json", http.StatusBadRequest)
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if req.Username == "" || req.Password == "" {
			jsonErr(w, "username and password required", http.StatusBadRequest)
			return
		}
		if req.Role != RoleIT && req.Role != RoleFO {
			req.Role = RoleFO
		}
		if err := s.UserStore.CreateUser(req.Username, req.Password, req.Role); err != nil {
			jsonErr(w, err.Error(), http.StatusConflict)
			return
		}
		me := sess(r)
		s.audit(r, me.Username, "user_create", req.Username, "role:"+req.Role, true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleUsersAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/users/")
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	username, action := parts[0], parts[1]
	me := sess(r)
	w.Header().Set("Content-Type", "application/json")

	switch action {
	case "delete":
		if username == me.Username {
			jsonErr(w, "ไม่สามารถลบบัญชีตัวเองได้", http.StatusBadRequest)
			return
		}
		if err := s.UserStore.DeleteUser(username); err != nil {
			s.audit(r, me.Username, "user_delete", username, "", false)
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.audit(r, me.Username, "user_delete", username, "", true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case "password":
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Password) == "" {
			jsonErr(w, "password required", http.StatusBadRequest)
			return
		}
		if err := s.UserStore.UpdatePassword(username, req.Password); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.audit(r, me.Username, "user_password", username, "", true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case "role":
		if username == me.Username {
			jsonErr(w, "ไม่สามารถเปลี่ยนบทบาทตัวเองได้", http.StatusBadRequest)
			return
		}
		var req struct {
			Role string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonErr(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.Role != RoleIT && req.Role != RoleFO {
			jsonErr(w, "invalid role", http.StatusBadRequest)
			return
		}
		if err := s.UserStore.UpdateRole(username, req.Role); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.audit(r, me.Username, "user_role", username, "→"+req.Role, true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case "disable":
		if username == me.Username {
			jsonErr(w, "ไม่สามารถปิดใช้งานบัญชีตัวเองได้", http.StatusBadRequest)
			return
		}
		if err := s.UserStore.SetActive(username, false); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.Sessions.DeleteByUsername(username)
		s.audit(r, me.Username, "user_disable", username, "", true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	case "enable":
		if err := s.UserStore.SetActive(username, true); err != nil {
			jsonErr(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.audit(r, me.Username, "user_enable", username, "", true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	default:
		http.NotFound(w, r)
	}
}

// ── iBSG settings API (IT only) ───────────────────────────────────────────────

func (s *Server) handleIBSGSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		if s.SettingsStore == nil {
			_ = json.NewEncoder(w).Encode(IBSGSettings{Policy: "guest", Concurrent: 4})
			return
		}
		cfg, err := s.SettingsStore.LoadIBSG()
		if err != nil {
			cfg = IBSGSettings{Policy: "guest", Concurrent: 4}
		}
		_ = json.NewEncoder(w).Encode(cfg)

	case http.MethodPost:
		var cfg IBSGSettings
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			jsonErr(w, "invalid json", http.StatusBadRequest)
			return
		}
		if cfg.Policy == "" {
			cfg.Policy = "guest"
		}
		if cfg.Concurrent <= 0 {
			cfg.Concurrent = 4
		}
		if s.SettingsStore != nil {
			if err := s.SettingsStore.SaveIBSG(cfg); err != nil {
				s.Logger.Printf("save ibsg settings: %v", err)
				jsonErr(w, "บันทึกไม่สำเร็จ: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		if s.ApplyIBSG != nil {
			if err := s.ApplyIBSG(cfg); err != nil {
				s.Logger.Printf("apply ibsg settings: %v", err)
				s.audit(r, sess(r).Username, "ibsg_settings", "", "base:"+cfg.BaseURL+" err:"+err.Error(), false)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":      false,
					"error":   err.Error(),
					"warning": "บันทึกแล้ว แต่เชื่อมต่อไม่สำเร็จ",
				})
				return
			}
		}
		s.audit(r, sess(r).Username, "ibsg_settings", "", "base:"+cfg.BaseURL, true)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleIBSGPing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		BaseURL string `json:"baseURL"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonErr(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.BaseURL == "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": "dry-run mode (ไม่มี BaseURL)"})
		return
	}
	if s.PingIBSG == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": "ping not configured"})
		return
	}
	if err := s.PingIBSG(req.BaseURL); err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": "เชื่อมต่อสำเร็จ"})
}

// ── license settings API (IT only) ───────────────────────────────────────────

type licenseStatusJSON struct {
	Valid    bool   `json:"valid"`
	Licensee string `json:"licensee,omitempty"`
	SiteID   string `json:"siteID,omitempty"`
	Issued   string `json:"issued,omitempty"`
	KeyMask  string `json:"keyMask,omitempty"` // first 12 chars + "…"
	Error    string `json:"error,omitempty"`
}

func maskKey(key string) string {
	if len(key) <= 12 {
		return key
	}
	return key[:12] + "…"
}

func (s *Server) licenseStatus() licenseStatusJSON {
	if s.SettingsStore == nil {
		return licenseStatusJSON{Error: "settings store ไม่ได้กำหนดค่า"}
	}
	key, err := s.SettingsStore.LoadLicense()
	if err != nil {
		return licenseStatusJSON{Error: "ยังไม่ได้ใส่ license key"}
	}
	if s.LicenseVerifier == nil {
		return licenseStatusJSON{Valid: true, KeyMask: maskKey(key), Error: "verification disabled (dev mode)"}
	}
	p, verifyErr := s.LicenseVerifier(key)
	if verifyErr != nil {
		return licenseStatusJSON{KeyMask: maskKey(key), Error: verifyErr.Error()}
	}
	return licenseStatusJSON{
		Valid:    true,
		Licensee: p.Licensee,
		SiteID:   p.SiteID,
		Issued:   p.Issued,
		KeyMask:  maskKey(key),
	}
}

func (s *Server) handleLicenseSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(s.licenseStatus())

	case http.MethodPost:
		var req struct {
			Key string `json:"key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonErr(w, "invalid json", http.StatusBadRequest)
			return
		}
		req.Key = strings.TrimSpace(req.Key)
		if req.Key == "" {
			jsonErr(w, "key ต้องไม่ว่างเปล่า", http.StatusBadRequest)
			return
		}

		// Verify before saving.
		if s.LicenseVerifier != nil {
			if _, err := s.LicenseVerifier(req.Key); err != nil {
				s.audit(r, sess(r).Username, "license_set", "", "invalid: "+err.Error(), false)
				jsonErr(w, err.Error(), http.StatusBadRequest)
				return
			}
		}

		if s.SettingsStore != nil {
			if err := s.SettingsStore.SaveLicense(req.Key); err != nil {
				s.Logger.Printf("save license: %v", err)
				jsonErr(w, "บันทึกไม่สำเร็จ: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		s.audit(r, sess(r).Username, "license_set", "", "ok", true)
		_ = json.NewEncoder(w).Encode(s.licenseStatus())

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ── audit log API (IT only) ───────────────────────────────────────────────────

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if s.AuditStore == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"logs": []any{}, "total": 0})
		return
	}
	q := AuditQuery{
		Limit:  50,
		Action: r.URL.Query().Get("action"),
		Actor:  r.URL.Query().Get("actor"),
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			q.Limit = n
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			q.Offset = n
		}
	}
	logs, total, err := s.AuditStore.Query(q)
	if err != nil {
		jsonErr(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if logs == nil {
		logs = []AuditLog{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"logs": logs, "total": total})
}

// ── helpers ───────────────────────────────────────────────────────────────────

// audit writes one entry to the audit log (no-op when AuditStore is nil).
func (s *Server) audit(r *http.Request, actor, action, target, detail string, ok bool) {
	if s.AuditStore == nil {
		return
	}
	ip := r.RemoteAddr
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		ip = strings.SplitN(fwd, ",", 2)[0]
	}
	_ = s.AuditStore.Log(AuditLog{
		Time:   time.Now().UTC(),
		Actor:  actor,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     strings.TrimSpace(ip),
		OK:     ok,
	})
}

func jsonErr(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// ── HTML templates ────────────────────────────────────────────────────────────

const loginHTML = `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vision StaySync — เข้าสู่ระบบ</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#edf2f7;min-height:100vh;display:flex;align-items:center;justify-content:center}
.card{background:#fff;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.1);padding:2.5rem 2rem;width:100%;max-width:360px}
.logo{font-size:1.6rem;font-weight:800;color:#1a365d;text-align:center}
.sub{text-align:center;color:#718096;font-size:.9rem;margin-top:.25rem;margin-bottom:1.75rem}
.err{background:#fff5f5;border:1px solid #feb2b2;color:#c53030;border-radius:6px;padding:.65rem .9rem;font-size:.875rem;margin-bottom:1.25rem}
label{display:block;font-size:.8rem;font-weight:600;color:#4a5568;margin-bottom:.3rem}
input{display:block;width:100%;padding:.55rem .85rem;border:1px solid #e2e8f0;border-radius:7px;font-size:.95rem;outline:none;transition:border .15s}
input:focus{border-color:#4299e1;box-shadow:0 0 0 3px rgba(66,153,225,.2)}
.field{margin-bottom:1rem}
button{width:100%;margin-top:.5rem;padding:.65rem;background:#2b6cb0;color:#fff;border:none;border-radius:7px;font-size:1rem;font-weight:700;cursor:pointer;transition:background .15s}
button:hover{background:#2c5282}
</style>
</head>
<body>
<div class="card">
  <div class="logo">Vision StaySync</div>
  <div class="sub">ระบบจัดการผู้ใช้อินเทอร์เน็ต</div>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="POST" action="/login">
    <div class="field">
      <label>ชื่อผู้ใช้</label>
      <input type="text" name="username" required autofocus autocomplete="username">
    </div>
    <div class="field">
      <label>รหัสผ่าน</label>
      <input type="password" name="password" required autocomplete="current-password">
    </div>
    <button type="submit">เข้าสู่ระบบ</button>
  </form>
</div>
</body>
</html>`

const appHTML = `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vision StaySync</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f0f2f5;color:#1a202c;min-height:100vh}

nav{background:#1a365d;color:#fff;height:52px;display:flex;align-items:center;padding:0 1.25rem;gap:1rem;position:sticky;top:0;z-index:100}
.nav-brand{font-weight:800;font-size:1.1rem;letter-spacing:.02em;margin-right:.5rem}
.tab-btn{background:none;border:none;color:rgba(255,255,255,.7);font-size:.875rem;font-weight:600;padding:.35rem .75rem;border-radius:5px;cursor:pointer;transition:all .15s}
.tab-btn:hover{color:#fff;background:rgba(255,255,255,.12)}
.tab-btn.active{color:#fff;background:rgba(255,255,255,.2)}
.nav-right{margin-left:auto;display:flex;align-items:center;gap:.75rem}
.user-badge{font-size:.78rem;background:rgba(255,255,255,.15);padding:.25rem .65rem;border-radius:20px}
.role-tag{font-size:.7rem;opacity:.8}
.btn-logout{background:rgba(255,255,255,.15);border:1px solid rgba(255,255,255,.25);color:#fff;padding:.3rem .75rem;border-radius:5px;font-size:.8rem;font-weight:600;cursor:pointer}
.btn-logout:hover{background:rgba(255,255,255,.25)}

.toolbar{padding:.65rem 1.25rem;display:flex;align-items:center;gap:.75rem;background:#fff;border-bottom:1px solid #e2e8f0}
.toolbar input{padding:.42rem .85rem;border:1px solid #e2e8f0;border-radius:6px;font-size:.875rem;width:220px;outline:none}
.toolbar input:focus{border-color:#4299e1}
.btn-sm{padding:.38rem .85rem;background:#edf2f7;border:1px solid #e2e8f0;border-radius:6px;font-size:.8rem;font-weight:600;color:#4a5568;cursor:pointer}
.btn-sm:hover{background:#e2e8f0}
.btn-resync{background:#ebf8ff;border-color:#bee3f8;color:#2b6cb0}.btn-resync:hover{background:#bee3f8}
.btn-resync:disabled{opacity:.5;cursor:not-allowed}
.last-upd{margin-left:auto;font-size:.75rem;color:#a0aec0}

.main{padding:1.1rem 1.25rem}
.section{display:none}.section.active{display:block}

/* Room cards */
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(350px,1fr));gap:1rem}
.card{background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.09);overflow:hidden}
.card-head{background:#2b6cb0;color:#fff;padding:.65rem 1rem;display:flex;align-items:flex-start;justify-content:space-between}
.room-no{font-size:1.5rem;font-weight:800;line-height:1}
.room-meta{font-size:.7rem;opacity:.85;text-align:right;line-height:1.5}
.card-body{padding:.9rem 1rem}
.sect-lbl{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:#718096;margin-bottom:.35rem}
.guest-item{display:flex;align-items:center;gap:.45rem;padding:.28rem 0;cursor:pointer}
.guest-item input{accent-color:#2b6cb0;cursor:pointer;flex-shrink:0}
.gname{font-size:.9rem}.gname.active{font-weight:700;color:#2b6cb0}
.pwd-row{margin-top:.75rem;display:flex;align-items:center;gap:.45rem}
.pwd-lbl{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:#718096;min-width:68px}
.pwd-val{flex:1;font-family:monospace;font-size:.92rem;background:#edf2f7;padding:.28rem .65rem;border-radius:5px}
.pwd-eye{background:none;border:none;cursor:pointer;padding:.2rem;font-size:.95rem;color:#718096;line-height:1}
.ovr-badge{display:inline-block;font-size:.65rem;font-weight:700;background:#f6ad55;color:#7b341e;border-radius:4px;padding:.1rem .35rem;vertical-align:middle;margin-left:.3rem;text-transform:uppercase;letter-spacing:.05em}
.ovr-row{margin-top:.5rem;display:flex;gap:.4rem;align-items:center}
.ovr-inp{flex:1;padding:.32rem .6rem;border:1px solid #e2e8f0;border-radius:6px;font-size:.85rem;font-family:monospace;outline:none}
.ovr-inp:focus{border-color:#9f7aea}
.btn-purple{background:#805ad5;color:#fff}.btn-purple:hover{background:#6b46c1}
.btn-gray{background:#a0aec0;color:#fff}.btn-gray:hover{background:#718096}
.actions{margin-top:.75rem;display:flex;gap:.45rem;flex-wrap:wrap}
.btn{padding:.38rem .85rem;border-radius:6px;font-size:.78rem;font-weight:700;border:none;cursor:pointer;transition:background .15s,opacity .15s}
.btn:disabled{opacity:.4;cursor:not-allowed}
.btn-blue{background:#2b6cb0;color:#fff}.btn-blue:hover:not(:disabled){background:#2c5282}
.btn-orange{background:#dd6b20;color:#fff}.btn-orange:hover:not(:disabled){background:#c05621}
.st-line{margin-top:.45rem;min-height:1rem;font-size:.76rem}
.st-ok{color:#276749}.st-err{color:#9b2c2c}.st-busy{color:#744210}
.empty{grid-column:1/-1;text-align:center;padding:3.5rem;color:#a0aec0}

/* Users table */
.users-hd{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem}
.users-hd h2{font-size:1rem;font-weight:700}
.add-form{background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.09);padding:1rem 1.25rem;margin-bottom:1rem;display:flex;align-items:flex-end;gap:.75rem;flex-wrap:wrap}
.add-form .fld{display:flex;flex-direction:column;gap:.25rem;min-width:140px}
.add-form label{font-size:.72rem;font-weight:700;color:#718096;text-transform:uppercase;letter-spacing:.05em}
.add-form input,.add-form select{padding:.42rem .7rem;border:1px solid #e2e8f0;border-radius:6px;font-size:.875rem;outline:none}
.add-form input:focus,.add-form select:focus{border-color:#4299e1}
.btn-green{background:#276749;color:#fff}.btn-green:hover:not(:disabled){background:#22543d}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.09);overflow:hidden}
th{background:#f7fafc;text-align:left;padding:.6rem 1rem;font-size:.75rem;font-weight:700;color:#718096;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid #e2e8f0}
td{padding:.7rem 1rem;border-bottom:1px solid #f0f2f5;font-size:.875rem;vertical-align:middle}
tr:last-child td{border-bottom:none}
.role-badge{display:inline-block;padding:.15rem .55rem;border-radius:20px;font-size:.72rem;font-weight:700}
.role-it{background:#bee3f8;color:#2b6cb0}
.role-fo{background:#c6f6d5;color:#276749}
.pwd-inline{display:none;margin-top:.4rem;display:none}
.pwd-inline.show{display:flex;gap:.4rem;align-items:center;margin-top:.4rem}
.pwd-inline input{padding:.32rem .6rem;border:1px solid #e2e8f0;border-radius:5px;font-size:.825rem;width:160px;outline:none}
.pwd-inline input:focus{border-color:#4299e1}

/* Settings */
.set-card{background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.09);padding:1.5rem;max-width:560px}
.set-card h2{font-size:1rem;font-weight:700;margin-bottom:.25rem}
.set-desc{font-size:.85rem;color:#718096;margin-bottom:1.25rem}
.set-field{margin-bottom:1rem}
.set-field label{display:block;font-size:.75rem;font-weight:700;color:#4a5568;text-transform:uppercase;letter-spacing:.05em;margin-bottom:.3rem}
.set-field input{display:block;width:100%;padding:.45rem .8rem;border:1px solid #e2e8f0;border-radius:6px;font-size:.9rem;outline:none}
.set-field input:focus{border-color:#4299e1;box-shadow:0 0 0 2px rgba(66,153,225,.18)}
.set-hint{font-size:.75rem;color:#a0aec0;margin-top:.3rem}
.set-status{min-height:1.4rem;font-size:.85rem;font-weight:600;margin:.75rem 0}
.set-actions{display:flex;gap:.6rem;flex-wrap:wrap;margin-top:.25rem}
.conn-indicator{display:inline-flex;align-items:center;gap:.4rem;font-size:.82rem;padding:.3rem .7rem;border-radius:20px;font-weight:600}
.conn-ok{background:#c6f6d5;color:#276749}
.conn-err{background:#fed7d7;color:#9b2c2c}
.conn-dry{background:#fefcbf;color:#744210}
.conn-busy{background:#e2e8f0;color:#4a5568}

/* Status badges */
.stat-badge{display:inline-block;padding:.15rem .55rem;border-radius:20px;font-size:.72rem;font-weight:700}
.stat-active{background:#c6f6d5;color:#276749}
.stat-disabled{background:#fed7d7;color:#9b2c2c}
tr.row-disabled td{opacity:.55}

/* Audit log */
.log-bar{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap;margin-bottom:.85rem}
.log-bar select,.log-bar input[type=text]{padding:.38rem .7rem;border:1px solid #e2e8f0;border-radius:6px;font-size:.85rem;outline:none}
.log-bar select:focus,.log-bar input:focus{border-color:#4299e1}
.log-wrap{overflow-x:auto}
.log-tbl{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.09);font-size:.82rem}
.log-tbl th{background:#f7fafc;text-align:left;padding:.5rem .9rem;font-size:.72rem;font-weight:700;color:#718096;text-transform:uppercase;letter-spacing:.05em;border-bottom:1px solid #e2e8f0;white-space:nowrap}
.log-tbl td{padding:.5rem .9rem;border-bottom:1px solid #f0f2f5;vertical-align:middle;white-space:nowrap}
.log-tbl tr:last-child td{border-bottom:none}
.log-ok{color:#276749;font-weight:700}
.log-fail{color:#9b2c2c;font-weight:700}
.log-tag{display:inline-block;padding:.1rem .45rem;border-radius:4px;font-size:.72rem;font-weight:600;background:#edf2f7;color:#4a5568}
.tag-login{background:#bee3f8;color:#2b6cb0}
.tag-fail{background:#fed7d7;color:#9b2c2c}
.tag-user{background:#fefcbf;color:#744210}
.tag-room{background:#c6f6d5;color:#276749}
.tag-sys{background:#e9d8fd;color:#553c9a}

/* Toast */
.toast{position:fixed;bottom:1.25rem;right:1.25rem;padding:.6rem 1rem;border-radius:8px;font-size:.83rem;font-weight:700;opacity:0;transition:opacity .3s;pointer-events:none;z-index:999}
.toast.show{opacity:1}
.t-ok{background:#276749;color:#fff}.t-err{background:#9b2c2c;color:#fff}

@media(max-width:640px){
  .add-form{flex-direction:column}
  .grid{grid-template-columns:1fr}
  .toolbar{flex-wrap:wrap}
  .toolbar input{width:100%}
}
</style>
</head>
<body>
<script>var ME = {{.UserJSON}};</script>

<nav>
  <span class="nav-brand">Vision StaySync</span>
  <button class="tab-btn active" onclick="showTab('rooms',this)">&#127968; ห้อง</button>
  <button class="tab-btn" id="tab-users" onclick="showTab('users',this)" style="display:none">&#128100; ผู้ใช้</button>
  <button class="tab-btn" id="tab-settings" onclick="showTab('settings',this)" style="display:none">&#9881; ตั้งค่า</button>
  <button class="tab-btn" id="tab-license" onclick="showTab('license',this)" style="display:none">&#128273; ใบอนุญาต</button>
  <button class="tab-btn" id="tab-logs" onclick="showTab('logs',this)" style="display:none">&#128196; บันทึก</button>
  <div class="nav-right">
    <span class="user-badge" id="user-badge"></span>
    <button class="btn-logout" onclick="logout()">ออกจากระบบ</button>
  </div>
</nav>

<!-- Rooms section -->
<div id="sec-rooms" class="section active">
  <div class="toolbar">
    <input id="q" type="search" placeholder="ค้นหาห้อง / ชื่อ...">
    <button class="btn-sm" onclick="loadRooms()">&#8635; รีเฟรช</button>
    <button class="btn-sm btn-resync" id="btn-resync" onclick="doResync()">&#8644; Resync จาก PMS</button>
    <div class="last-upd" id="last-upd"></div>
  </div>
  <div class="main">
    <div class="grid" id="grid"><div class="empty">กำลังโหลด…</div></div>
  </div>
</div>

<!-- Users section (IT only) -->
<div id="sec-users" class="section">
  <div class="main">
    <div class="users-hd">
      <h2>จัดการบัญชีผู้ใช้</h2>
    </div>

    <!-- Add user form -->
    <div class="add-form">
      <div class="fld"><label>ชื่อผู้ใช้</label><input id="nu-user" type="text" placeholder="username"></div>
      <div class="fld"><label>รหัสผ่าน</label><input id="nu-pass" type="password" placeholder="password"></div>
      <div class="fld">
        <label>บทบาท</label>
        <select id="nu-role">
          <option value="fo">พนักงานต้อนรับ (FO)</option>
          <option value="it">ไอที (IT)</option>
        </select>
      </div>
      <button class="btn btn-green" onclick="createUser()">+ เพิ่มผู้ใช้</button>
    </div>

    <table id="users-table">
      <thead><tr>
        <th>ชื่อผู้ใช้</th><th>บทบาท</th><th>สถานะ</th>
        <th>เข้าใช้ล่าสุด</th><th>เพิ่มเมื่อ</th><th>จัดการ</th>
      </tr></thead>
      <tbody id="users-body"><tr><td colspan="6" style="text-align:center;color:#a0aec0">กำลังโหลด…</td></tr></tbody>
    </table>
  </div>
</div>

<!-- Settings section (IT only) -->
<div id="sec-settings" class="section">
  <div class="main">
    <div class="set-card">
      <h2>iBSG Gateway</h2>
      <p class="set-desc">ตั้งค่าการเชื่อมต่อกับระบบ Captive Portal — เปลี่ยนแล้วมีผลทันทีไม่ต้อง restart</p>

      <div class="set-field">
        <label>Base URL</label>
        <input id="ibsg-url" type="text" placeholder="http://10.x.x.x/api" autocomplete="off">
        <div class="set-hint">URL ของ iBSG REST API &mdash; เว้นว่างเพื่อ dry-run mode (log เท่านั้น ไม่ส่ง WiFi)</div>
      </div>
      <div class="set-field">
        <label>Policy</label>
        <input id="ibsg-policy" type="text" placeholder="guest" autocomplete="off">
        <div class="set-hint">ชื่อ policy ใน iBSG ที่ใช้กับ account ห้องพัก</div>
      </div>
      <div class="set-field">
        <label>Concurrent Devices</label>
        <input id="ibsg-concurrent" type="number" min="0" max="20" placeholder="4" style="width:120px">
        <div class="set-hint">จำนวนอุปกรณ์สูงสุดต่อห้อง (0 = ตามค่า policy)</div>
      </div>

      <div id="ibsg-status"></div>

      <div class="set-actions">
        <button class="btn btn-sm" onclick="pingIBSG()">&#128301; ทดสอบการเชื่อมต่อ</button>
        <button class="btn btn-blue" onclick="saveIBSG()">&#10003; บันทึกการตั้งค่า</button>
      </div>
    </div>
  </div>
</div>

<!-- License section (IT only) -->
<div id="sec-license" class="section">
  <div class="main">
    <div class="set-card" style="max-width:580px">
      <h2>&#128273; ใบอนุญาตซอฟต์แวร์</h2>
      <p class="set-desc">ตรวจสอบและลงทะเบียน license key สำหรับ Vision StaySync</p>

      <!-- Status banner -->
      <div id="lic-banner" style="border-radius:8px;padding:.75rem 1rem;margin-bottom:1.25rem;font-size:.88rem;font-weight:600;display:flex;align-items:center;gap:.6rem;background:#edf2f7;color:#4a5568">
        <span id="lic-icon">&#9679;</span>
        <span id="lic-status-txt">กำลังโหลด…</span>
      </div>

      <!-- Details (shown when valid) -->
      <div id="lic-details" style="display:none;background:#f0fff4;border:1px solid #9ae6b4;border-radius:8px;padding:.85rem 1rem;margin-bottom:1.25rem;font-size:.88rem">
        <div style="display:grid;grid-template-columns:110px 1fr;gap:.3rem .75rem">
          <span style="color:#718096;font-weight:700">ชื่อลูกค้า</span><span id="lic-licensee"></span>
          <span style="color:#718096;font-weight:700">Site ID</span><span id="lic-site"></span>
          <span style="color:#718096;font-weight:700">วันออก</span><span id="lic-issued"></span>
          <span style="color:#718096;font-weight:700">Key</span><span id="lic-keymask" style="font-family:monospace;font-size:.82rem"></span>
        </div>
      </div>

      <div class="set-field">
        <label>License Key</label>
        <div style="display:flex;gap:.4rem">
          <input id="lic-key" type="password" placeholder="วางรหัส license ที่นี่" autocomplete="off" style="flex:1">
          <button class="btn btn-sm" onclick="toggleLicKey()" id="lic-eye" title="แสดง/ซ่อน">&#128584;</button>
        </div>
        <div class="set-hint">License key ออกโดย Vision CyberPort — ติดต่อเราเพื่อขอ key</div>
      </div>

      <div id="lic-save-status" class="set-status"></div>

      <div class="set-actions">
        <button class="btn btn-blue" onclick="saveLicense()">&#10003; บันทึก License Key</button>
      </div>
    </div>
  </div>
</div>

<!-- Audit log section (IT only) -->
<div id="sec-logs" class="section">
  <div class="main">
    <div class="log-bar">
      <select id="log-action-f">
        <option value="">ทุกการกระทำ</option>
        <option value="login">เข้าสู่ระบบ</option>
        <option value="login_failed">เข้าสู่ระบบล้มเหลว</option>
        <option value="logout">ออกจากระบบ</option>
        <option value="user_create">เพิ่มผู้ใช้</option>
        <option value="user_delete">ลบผู้ใช้</option>
        <option value="user_disable">ปิดใช้งาน</option>
        <option value="user_enable">เปิดใช้งาน</option>
        <option value="user_password">เปลี่ยนรหัสผ่าน</option>
        <option value="user_role">เปลี่ยนบทบาท</option>
        <option value="room_select">เลือกผู้เข้าพัก</option>
        <option value="room_reset">รีเซ็ตรหัสผ่านห้อง</option>
        <option value="ibsg_settings">แก้ไขตั้งค่า iBSG</option>
      </select>
      <input id="log-actor-f" type="text" placeholder="ผู้ดำเนินการ" style="width:130px">
      <button class="btn-sm" onclick="loadLogs(true)">&#128269; กรอง</button>
      <button class="btn-sm" onclick="loadLogs(true)">&#8635; รีเฟรช</button>
      <span class="last-upd" id="logs-count"></span>
    </div>
    <div class="log-wrap">
      <table class="log-tbl">
        <thead><tr>
          <th>เวลา</th><th>ผู้ดำเนินการ</th><th>การกระทำ</th>
          <th>เป้าหมาย</th><th>รายละเอียด</th><th>IP</th><th>ผล</th>
        </tr></thead>
        <tbody id="logs-body"></tbody>
      </table>
    </div>
    <div style="text-align:center;margin-top:1rem">
      <button class="btn-sm" id="log-more-btn" onclick="loadMoreLogs()" style="display:none">โหลดเพิ่ม</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
var rooms = [];
var hidden = {};

// ── init ──────────────────────────────────────────────────────────
(function init() {
  var roleLabel = ME.role === 'it' ? 'ไอที' : 'พนักงานต้อนรับ';
  document.getElementById('user-badge').textContent = ME.username + ' (' + roleLabel + ')';
  if (ME.role === 'it') {
    document.getElementById('tab-users').style.display = '';
    document.getElementById('tab-settings').style.display = '';
    document.getElementById('tab-license').style.display = '';
    document.getElementById('tab-logs').style.display = '';
  }
  loadRooms();
  setInterval(loadRooms, 30000);
})();

function showTab(name, btn) {
  document.querySelectorAll('.section').forEach(function(s) { s.classList.remove('active'); });
  document.querySelectorAll('.tab-btn').forEach(function(b) { b.classList.remove('active'); });
  document.getElementById('sec-' + name).classList.add('active');
  btn.classList.add('active');
  if (name === 'users') loadUsers();
  if (name === 'settings') loadSettings();
  if (name === 'license') loadLicense();
  if (name === 'logs') loadLogs(true);
}

function logout() {
  window.location.href = '/logout';
}

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function attr(s) { return String(s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }

// ── rooms ─────────────────────────────────────────────────────────
async function loadRooms() {
  try {
    var r = await fetch('/api/rooms');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    rooms = await r.json();
    document.getElementById('last-upd').textContent = 'อัปเดต ' + new Date().toLocaleTimeString('th-TH');
    render();
  } catch(e) { toast('โหลดข้อมูลห้องล้มเหลว: ' + e.message, 'err'); }
}

async function doResync() {
  var btn = document.getElementById('btn-resync');
  if (btn) { btn.disabled = true; btn.textContent = '⏳ กำลัง resync…'; }
  try {
    var resp = await fetch('/api/resync', {method: 'POST'});
    var d = await resp.json();
    if (!d.ok) throw new Error('ไม่สำเร็จ');
    toast(d.queued ? 'Resync จาก PMS เริ่มแล้ว — จะรีเฟรชใน 5 วินาที' : 'Resync กำลังดำเนินการอยู่แล้ว', 'ok');
    setTimeout(function() { loadRooms(); }, 5000);
  } catch(e) {
    toast('Resync ล้มเหลว: ' + e.message, 'err');
  } finally {
    setTimeout(function() {
      if (btn) { btn.disabled = false; btn.innerHTML = '&#8644; Resync จาก PMS'; }
    }, 6000);
  }
}

document.getElementById('q').addEventListener('input', render);

function render() {
  var q = (document.getElementById('q').value || '').toLowerCase();
  var list = rooms.filter(function(r) {
    if (!q) return true;
    if (r.roomID.toLowerCase().indexOf(q) >= 0) return true;
    return r.guests.some(function(g) { return (g.forename + ' ' + g.surname).toLowerCase().indexOf(q) >= 0; });
  });
  var grid = document.getElementById('grid');
  if (!list.length) {
    grid.innerHTML = '<div class="empty">' + (q ? 'ไม่พบห้องที่ค้นหา' : 'ไม่มีผู้เข้าพักในขณะนี้') + '</div>';
    return;
  }
  grid.innerHTML = list.map(cardHTML).join('');
}

function cardHTML(r) {
  var pwd = hidden[r.roomID] ? '&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;' : esc(r.password || '(ไม่มี)');
  var eye = hidden[r.roomID] ? '&#128065;' : '&#128584;';
  var overrideBadge = r.passwordOverride ? ' <span class="ovr-badge">กำหนดเอง</span>' : '';
  var rows = '';
  if (!r.guests.length) {
    rows = '<div style="color:#a0aec0;font-size:.85rem">ไม่มีข้อมูลผู้เข้าพัก</div>';
  } else {
    for (var i = 0; i < r.guests.length; i++) {
      var g = r.guests[i];
      var name = (g.forename + ' ' + g.surname).trim() || '(ไม่ระบุ)';
      var cls = i === r.selectedIdx ? 'gname active' : 'gname';
      rows += '<label class="guest-item">' +
        '<input type="radio" class="g-radio" data-room="' + attr(r.roomID) + '" data-idx="' + i + '" name="g-' + attr(r.roomID) + '" value="' + i + '"' + (i === r.selectedIdx ? ' checked' : '') + '>' +
        '<span class="' + cls + '">' + esc(name) + '</span></label>';
    }
  }
  var setBtn = r.guests.length > 1
    ? '<button class="btn btn-blue" data-room="' + attr(r.roomID) + '" data-action="set">&#10003; ตั้งจากชื่อที่เลือก</button>'
    : '';
  var bk = r.bookRef ? '<div>' + esc(r.bookRef) + '</div>' : '';
  var dp = r.departDate ? '<div>เช็คเอาต์ ' + esc(r.departDate) + '</div>' : '';
  return '<div class="card">' +
    '<div class="card-head"><div class="room-no">ห้อง ' + esc(r.roomID) + '</div><div class="room-meta">' + bk + dp + '</div></div>' +
    '<div class="card-body">' +
    '<div class="sect-lbl">ผู้เข้าพัก (' + r.guests.length + ' คน)</div>' +
    '<div>' + rows + '</div>' +
    '<div class="pwd-row"><span class="pwd-lbl">รหัสผ่าน</span>' +
    '<span class="pwd-val" id="pwd-' + attr(r.roomID) + '">' + pwd + '</span>' + overrideBadge +
    '<button class="pwd-eye" data-room="' + attr(r.roomID) + '" data-action="eye">' + eye + '</button></div>' +
    '<div class="ovr-row"><input type="text" class="ovr-inp" id="ovr-' + attr(r.roomID) + '" data-room="' + attr(r.roomID) + '" placeholder="กำหนดรหัสผ่านเอง..." value="' + attr(r.passwordOverride || '') + '">' +
    '<button class="btn btn-purple" data-room="' + attr(r.roomID) + '" data-action="setpwd">บันทึก</button>' +
    (r.passwordOverride ? '<button class="btn btn-gray" data-room="' + attr(r.roomID) + '" data-action="clrpwd">ล้าง</button>' : '') +
    '</div>' +
    '<div class="actions">' + setBtn +
    '<button class="btn btn-orange" data-room="' + attr(r.roomID) + '" data-action="reset">&#8635; รีเซ็ต</button></div>' +
    '<div class="st-line" id="st-' + attr(r.roomID) + '"></div>' +
    '</div></div>';
}

document.addEventListener('change', function(e) {
  if (e.target.classList.contains('g-radio')) {
    var rid = e.target.dataset.room, idx = parseInt(e.target.dataset.idx, 10);
    var r = rooms.find(function(x) { return x.roomID === rid; });
    if (r) {
      r.selectedIdx = idx;
      document.querySelectorAll('[name="g-' + rid + '"]').forEach(function(el, i) {
        var sp = el.nextElementSibling;
        if (sp) sp.className = i === idx ? 'gname active' : 'gname';
      });
    }
  }
});

document.addEventListener('click', function(e) {
  var btn = e.target.closest('[data-action]');
  if (!btn) return;
  var action = btn.dataset.action, rid = btn.dataset.room;
  if (action === 'eye') togglePwd(rid);
  else if (action === 'set') doSelect(rid);
  else if (action === 'reset') doReset(rid);
  else if (action === 'setpwd') doSetPassword(rid, false);
  else if (action === 'clrpwd') doSetPassword(rid, true);
});

function togglePwd(rid) {
  hidden[rid] = !hidden[rid];
  var r = rooms.find(function(x) { return x.roomID === rid; });
  var el = document.getElementById('pwd-' + rid);
  var eye = document.querySelector('[data-action="eye"][data-room="' + rid + '"]');
  if (el && r) el.innerHTML = hidden[rid] ? '&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;' : esc(r.password || '(ไม่มี)');
  if (eye) eye.innerHTML = hidden[rid] ? '&#128065;' : '&#128584;';
}

async function doSelect(rid) {
  var r = rooms.find(function(x) { return x.roomID === rid; });
  if (!r) return;
  setStatus(rid, 'busy', 'กำลังตั้งรหัสผ่าน…');
  try {
    var resp = await fetch('/api/rooms/' + encodeURIComponent(rid) + '/select', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({idx: r.selectedIdx})
    });
    var d = await resp.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    r.password = d.password;
    var el = document.getElementById('pwd-' + rid);
    if (el) el.innerHTML = hidden[rid] ? '&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;' : esc(r.password);
    setStatus(rid, 'ok', 'ตั้งรหัสผ่านเรียบร้อย');
    toast('ห้อง ' + rid + ': ตั้งรหัสผ่านเรียบร้อย', 'ok');
  } catch(e) { setStatus(rid, 'err', 'ล้มเหลว: ' + e.message); toast(e.message, 'err'); }
}

async function doReset(rid) {
  if (!confirm('รีเซ็ตรหัสผ่านห้อง ' + rid + '?')) return;
  setStatus(rid, 'busy', 'กำลังรีเซ็ต…');
  try {
    var resp = await fetch('/api/rooms/' + encodeURIComponent(rid) + '/reset', {method: 'POST'});
    var d = await resp.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    var r = rooms.find(function(x) { return x.roomID === rid; });
    if (r) {
      r.password = d.password;
      r.passwordOverride = '';
      var el = document.getElementById('pwd-' + rid);
      if (el) el.innerHTML = hidden[rid] ? '&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;' : esc(r.password);
      var inp = document.getElementById('ovr-' + rid);
      if (inp) inp.value = '';
    }
    setStatus(rid, 'ok', 'รีเซ็ตเรียบร้อย');
    toast('ห้อง ' + rid + ': รีเซ็ตเรียบร้อย', 'ok');
    render();
  } catch(e) { setStatus(rid, 'err', 'ล้มเหลว: ' + e.message); toast(e.message, 'err'); }
}

async function doSetPassword(rid, clear) {
  var inp = document.getElementById('ovr-' + rid);
  var pwd = clear ? '' : (inp ? inp.value.trim() : '');
  if (!clear && !pwd) { toast('กรุณาใส่รหัสผ่าน', 'err'); return; }
  setStatus(rid, 'busy', clear ? 'กำลังล้าง…' : 'กำลังบันทึก…');
  try {
    var resp = await fetch('/api/rooms/' + encodeURIComponent(rid) + '/password', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: pwd})
    });
    var d = await resp.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    var r = rooms.find(function(x) { return x.roomID === rid; });
    if (r) {
      r.password = d.password;
      r.passwordOverride = d.passwordOverride || '';
      var el = document.getElementById('pwd-' + rid);
      if (el) el.innerHTML = hidden[rid] ? '&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;' : esc(r.password);
      if (inp) inp.value = r.passwordOverride;
    }
    setStatus(rid, 'ok', clear ? 'ล้างรหัสผ่านเรียบร้อย' : 'บันทึกรหัสผ่านเรียบร้อย');
    toast('ห้อง ' + rid + ': ' + (clear ? 'ล้างรหัสผ่านเรียบร้อย' : 'บันทึกรหัสผ่านเรียบร้อย'), 'ok');
    render();
  } catch(e) { setStatus(rid, 'err', 'ล้มเหลว: ' + e.message); toast(e.message, 'err'); }
}

function setStatus(rid, type, msg) {
  var el = document.getElementById('st-' + rid);
  if (!el) return;
  el.className = 'st-line ' + {ok:'st-ok', err:'st-err', busy:'st-busy'}[type];
  el.textContent = msg;
}

// ── users (IT only) ───────────────────────────────────────────────
async function loadUsers() {
  try {
    var r = await fetch('/api/users');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    var users = await r.json();
    renderUsers(users);
  } catch(e) { toast('โหลดผู้ใช้ล้มเหลว: ' + e.message, 'err'); }
}

function roleLabel(role) {
  return role === 'it' ? 'ไอที (IT)' : 'พนักงานต้อนรับ (FO)';
}
function roleCls(role) { return role === 'it' ? 'role-badge role-it' : 'role-badge role-fo'; }

function fmtDate(iso) {
  if (!iso) return '';
  return new Date(iso).toLocaleString('th-TH', {dateStyle:'short', timeStyle:'short'});
}

function renderUsers(users) {
  var body = document.getElementById('users-body');
  if (!users || !users.length) {
    body.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#a0aec0">ไม่มีผู้ใช้</td></tr>';
    return;
  }
  body.innerHTML = users.map(function(u) {
    var isSelf = u.username === ME.username;
    var pwdId = 'pwd-form-' + attr(u.username);
    var statBadge = u.active
      ? '<span class="stat-badge stat-active">&#9679; ใช้งาน</span>'
      : '<span class="stat-badge stat-disabled">&#9675; ปิดแล้ว</span>';
    var toggleBtn = '';
    if (!isSelf) {
      toggleBtn = u.active
        ? ' <button class="btn btn-sm" data-user="' + attr(u.username) + '" data-action="disable" style="color:#744210">ปิดใช้งาน</button>'
        : ' <button class="btn btn-sm" data-user="' + attr(u.username) + '" data-action="enable" style="color:#276749">เปิดใช้งาน</button>';
    }
    return '<tr id="row-' + attr(u.username) + '" class="' + (u.active ? '' : 'row-disabled') + '">' +
      '<td><strong>' + esc(u.username) + '</strong>' + (isSelf ? ' <span style="font-size:.7rem;color:#718096">(คุณ)</span>' : '') + '</td>' +
      '<td><span class="' + roleCls(u.role) + '">' + roleLabel(u.role) + '</span>' +
        (!isSelf ? '<select data-user="' + attr(u.username) + '" data-action="role" style="margin-left:.5rem;padding:.2rem .4rem;border:1px solid #e2e8f0;border-radius:4px;font-size:.78rem">' +
          '<option value="fo"' + (u.role==='fo'?' selected':'') + '>FO</option>' +
          '<option value="it"' + (u.role==='it'?' selected':'') + '>IT</option>' +
        '</select>' : '') + '</td>' +
      '<td>' + statBadge + '</td>' +
      '<td style="font-size:.8rem;color:#718096">' + (u.lastLogin ? fmtDate(u.lastLogin) : '(ยังไม่เคย)') + '</td>' +
      '<td style="font-size:.8rem;color:#718096">' + fmtDate(u.createdAt) + '</td>' +
      '<td>' +
        '<button class="btn btn-sm" data-user="' + attr(u.username) + '" data-action="toggle-pwd">เปลี่ยนรหัสผ่าน</button>' +
        toggleBtn +
        (!isSelf ? ' <button class="btn btn-sm" data-user="' + attr(u.username) + '" data-action="del" style="color:#c53030">ลบ</button>' : '') +
        '<div class="pwd-inline" id="' + pwdId + '">' +
          '<input type="password" placeholder="รหัสผ่านใหม่" data-user="' + attr(u.username) + '">' +
          '<button class="btn btn-blue btn-sm" data-user="' + attr(u.username) + '" data-action="save-pwd">บันทึก</button>' +
          '<button class="btn btn-sm" data-user="' + attr(u.username) + '" data-action="cancel-pwd">ยกเลิก</button>' +
        '</div>' +
      '</td></tr>';
  }).join('');
}

document.addEventListener('click', function(e) {
  var btn = e.target.closest('[data-action]');
  if (!btn || !btn.dataset.user) return;
  var action = btn.dataset.action, username = btn.dataset.user;

  if (action === 'toggle-pwd') {
    var f = document.getElementById('pwd-form-' + username);
    if (f) f.classList.toggle('show');
  } else if (action === 'cancel-pwd') {
    var f = document.getElementById('pwd-form-' + username);
    if (f) { f.classList.remove('show'); f.querySelector('input').value = ''; }
  } else if (action === 'save-pwd') {
    var f = document.getElementById('pwd-form-' + username);
    var inp = f ? f.querySelector('input') : null;
    if (inp) doChangePassword(username, inp.value, f);
  } else if (action === 'del') {
    doDeleteUser(username);
  } else if (action === 'disable') {
    doSetActive(username, false);
  } else if (action === 'enable') {
    doSetActive(username, true);
  }
});

document.addEventListener('change', function(e) {
  if (e.target.dataset.action === 'role') {
    doChangeRole(e.target.dataset.user, e.target.value);
  }
});

async function createUser() {
  var username = document.getElementById('nu-user').value.trim();
  var password = document.getElementById('nu-pass').value;
  var role = document.getElementById('nu-role').value;
  if (!username || !password) { toast('กรุณากรอกชื่อผู้ใช้และรหัสผ่าน', 'err'); return; }
  try {
    var r = await fetch('/api/users', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username: username, password: password, role: role})
    });
    var d = await r.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    document.getElementById('nu-user').value = '';
    document.getElementById('nu-pass').value = '';
    toast('เพิ่มผู้ใช้ ' + username + ' เรียบร้อย', 'ok');
    loadUsers();
  } catch(e) { toast('ล้มเหลว: ' + e.message, 'err'); }
}

async function doChangePassword(username, password, formEl) {
  if (!password) { toast('กรุณากรอกรหัสผ่าน', 'err'); return; }
  try {
    var r = await fetch('/api/users/' + encodeURIComponent(username) + '/password', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: password})
    });
    var d = await r.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    if (formEl) { formEl.classList.remove('show'); formEl.querySelector('input').value = ''; }
    toast('เปลี่ยนรหัสผ่าน ' + username + ' เรียบร้อย', 'ok');
  } catch(e) { toast('ล้มเหลว: ' + e.message, 'err'); }
}

async function doChangeRole(username, role) {
  try {
    var r = await fetch('/api/users/' + encodeURIComponent(username) + '/role', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({role: role})
    });
    var d = await r.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    toast('เปลี่ยนบทบาท ' + username + ' เรียบร้อย', 'ok');
    loadUsers();
  } catch(e) { toast('ล้มเหลว: ' + e.message, 'err'); loadUsers(); }
}

async function doDeleteUser(username) {
  if (!confirm('ลบผู้ใช้ ' + username + '?')) return;
  try {
    var r = await fetch('/api/users/' + encodeURIComponent(username) + '/delete', {method: 'POST'});
    var d = await r.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    toast('ลบผู้ใช้ ' + username + ' เรียบร้อย', 'ok');
    loadUsers();
  } catch(e) { toast('ล้มเหลว: ' + e.message, 'err'); }
}

async function doSetActive(username, active) {
  var label = active ? 'เปิดใช้งาน' : 'ปิดใช้งาน';
  if (!confirm(label + ' ผู้ใช้ ' + username + '?')) return;
  try {
    var r = await fetch('/api/users/' + encodeURIComponent(username) + '/' + (active ? 'enable' : 'disable'), {method: 'POST'});
    var d = await r.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    toast(label + ' ' + username + ' เรียบร้อย', 'ok');
    loadUsers();
  } catch(e) { toast('ล้มเหลว: ' + e.message, 'err'); }
}

// ── audit log (IT only) ───────────────────────────────────────────
var logOffset = 0, logLimit = 50, logTotal = 0;

var ACTION_TH = {
  'login':         'เข้าสู่ระบบ',
  'login_failed':  'เข้าสู่ระบบล้มเหลว',
  'logout':        'ออกจากระบบ',
  'user_create':   'เพิ่มผู้ใช้',
  'user_delete':   'ลบผู้ใช้',
  'user_disable':  'ปิดใช้งาน',
  'user_enable':   'เปิดใช้งาน',
  'user_password': 'เปลี่ยนรหัสผ่าน',
  'user_role':     'เปลี่ยนบทบาท',
  'room_select':   'เลือกผู้เข้าพัก',
  'room_reset':    'รีเซ็ตรหัสผ่านห้อง',
  'ibsg_settings': 'แก้ไขตั้งค่า iBSG'
};

function logTagCls(a) {
  if (a==='login'||a==='logout') return 'log-tag tag-login';
  if (a==='login_failed') return 'log-tag tag-fail';
  if (a.startsWith('user_')) return 'log-tag tag-user';
  if (a.startsWith('room_')) return 'log-tag tag-room';
  if (a==='ibsg_settings') return 'log-tag tag-sys';
  return 'log-tag';
}

async function loadLogs(reset) {
  if (reset) {
    logOffset = 0;
    document.getElementById('logs-body').innerHTML = '';
    document.getElementById('log-more-btn').style.display = 'none';
  }
  var action = document.getElementById('log-action-f').value;
  var actor  = document.getElementById('log-actor-f').value.trim();
  var url = '/api/logs?limit=' + logLimit + '&offset=' + logOffset;
  if (action) url += '&action=' + encodeURIComponent(action);
  if (actor)  url += '&actor='  + encodeURIComponent(actor);
  try {
    var r = await fetch(url);
    if (!r.ok) throw new Error('HTTP ' + r.status);
    var data = await r.json();
    var list = data.logs || [];
    logTotal = data.total || 0;
    logOffset += list.length;
    appendLogs(list);
    document.getElementById('logs-count').textContent = logOffset + ' / ' + logTotal + ' รายการ';
    document.getElementById('log-more-btn').style.display = (logOffset < logTotal) ? '' : 'none';
  } catch(e) { toast('โหลด log ล้มเหลว: ' + e.message, 'err'); }
}

function loadMoreLogs() { loadLogs(false); }

function appendLogs(list) {
  var body = document.getElementById('logs-body');
  if (!list.length && logOffset === 0) {
    body.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#a0aec0;padding:2rem">ไม่มีบันทึก</td></tr>';
    return;
  }
  var html = list.map(function(l) {
    var ts = new Date(l.time).toLocaleString('th-TH', {dateStyle:'short', timeStyle:'medium'});
    var lbl = ACTION_TH[l.action] || l.action;
    var res = l.ok ? '<span class="log-ok">&#10003;</span>' : '<span class="log-fail">&#10005;</span>';
    return '<tr>' +
      '<td title="' + attr(l.time) + '">' + esc(ts) + '</td>' +
      '<td><strong>' + esc(l.actor) + '</strong></td>' +
      '<td><span class="' + logTagCls(l.action) + '">' + esc(lbl) + '</span></td>' +
      '<td>' + esc(l.target) + '</td>' +
      '<td style="color:#718096">' + esc(l.detail) + '</td>' +
      '<td style="color:#a0aec0;font-size:.76rem">' + esc(l.ip) + '</td>' +
      '<td>' + res + '</td></tr>';
  }).join('');
  body.insertAdjacentHTML('beforeend', html);
}

// ── settings ──────────────────────────────────────────────────────
async function loadSettings() {
  try {
    var r = await fetch('/api/settings/ibsg');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    var d = await r.json();
    document.getElementById('ibsg-url').value = d.baseURL || '';
    document.getElementById('ibsg-policy').value = d.policy || 'guest';
    document.getElementById('ibsg-concurrent').value = d.concurrent || 4;
    var statusEl = document.getElementById('ibsg-status');
    if (d.baseURL) {
      statusEl.innerHTML = '<span class="conn-indicator conn-ok">&#9679; พร้อมใช้งาน</span>';
    } else {
      statusEl.innerHTML = '<span class="conn-indicator conn-dry">&#9679; Dry-run mode</span>';
    }
  } catch(e) { toast('โหลด settings ล้มเหลว: ' + e.message, 'err'); }
}

async function pingIBSG() {
  var url = document.getElementById('ibsg-url').value.trim();
  setIBSGStatus('busy', 'กำลังทดสอบการเชื่อมต่อ…');
  try {
    var r = await fetch('/api/settings/ibsg/ping', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({baseURL: url})
    });
    var d = await r.json();
    if (!d.ok) throw new Error(d.error || 'ไม่สำเร็จ');
    setIBSGStatus('ok', d.message || 'เชื่อมต่อสำเร็จ');
  } catch(e) { setIBSGStatus('err', 'เชื่อมต่อไม่ได้: ' + e.message); }
}

async function saveIBSG() {
  var cfg = {
    baseURL: document.getElementById('ibsg-url').value.trim(),
    policy: document.getElementById('ibsg-policy').value.trim() || 'guest',
    concurrent: parseInt(document.getElementById('ibsg-concurrent').value, 10) || 4
  };
  setIBSGStatus('busy', 'กำลังบันทึก…');
  try {
    var r = await fetch('/api/settings/ibsg', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(cfg)
    });
    var d = await r.json();
    if (!d.ok && !d.warning) throw new Error(d.error || 'ไม่สำเร็จ');
    if (d.warning) {
      setIBSGStatus('err', 'บันทึกแล้ว แต่เชื่อมต่อไม่สำเร็จ: ' + (d.error || ''));
    } else if (cfg.baseURL) {
      setIBSGStatus('ok', 'บันทึกแล้ว — adapter ถูกสลับเรียบร้อย');
      toast('บันทึก iBSG settings เรียบร้อย', 'ok');
    } else {
      setIBSGStatus('dry', 'บันทึกแล้ว — dry-run mode (ไม่ส่งข้อมูล WiFi)');
      toast('บันทึก settings เรียบร้อย (dry-run mode)', 'ok');
    }
  } catch(e) { setIBSGStatus('err', 'ล้มเหลว: ' + e.message); }
}

function setIBSGStatus(type, msg) {
  var el = document.getElementById('ibsg-status');
  if (!el) return;
  var cls = {ok:'conn-ok', err:'conn-err', dry:'conn-dry', busy:'conn-busy'}[type] || 'conn-busy';
  var icon = {ok:'&#9679;', err:'&#9675;', dry:'&#9679;', busy:'&#8230;'}[type] || '&#8230;';
  el.innerHTML = '<span class="conn-indicator ' + cls + '">' + icon + ' ' + esc(msg) + '</span>';
}

// ── license (IT only) ─────────────────────────────────────────────
async function loadLicense() {
  try {
    var r = await fetch('/api/settings/license');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    renderLicenseStatus(await r.json());
  } catch(e) { renderLicenseStatus({error: e.message}); }
}

function renderLicenseStatus(d) {
  var banner = document.getElementById('lic-banner');
  var icon = document.getElementById('lic-icon');
  var txt = document.getElementById('lic-status-txt');
  var details = document.getElementById('lic-details');
  if (d.valid) {
    banner.style.background = '#c6f6d5'; banner.style.color = '#276749';
    icon.textContent = '✔'; txt.textContent = 'License ถูกต้อง';
    document.getElementById('lic-licensee').textContent = d.licensee || '';
    document.getElementById('lic-site').textContent = d.siteID || '';
    document.getElementById('lic-issued').textContent = d.issued || '';
    document.getElementById('lic-keymask').textContent = d.keyMask || '';
    details.style.display = '';
  } else {
    banner.style.background = d.error && d.error.indexOf('ยังไม่ได้') >= 0 ? '#fefcbf' : '#fed7d7';
    banner.style.color = d.error && d.error.indexOf('ยังไม่ได้') >= 0 ? '#744210' : '#9b2c2c';
    icon.textContent = d.error && d.error.indexOf('ยังไม่ได้') >= 0 ? '⚠' : '✖';
    txt.textContent = d.error || 'License ไม่ถูกต้อง';
    details.style.display = 'none';
  }
}

function toggleLicKey() {
  var inp = document.getElementById('lic-key');
  var eye = document.getElementById('lic-eye');
  if (inp.type === 'password') { inp.type = 'text'; eye.innerHTML = '&#128065;'; }
  else { inp.type = 'password'; eye.innerHTML = '&#128584;'; }
}

async function saveLicense() {
  var key = document.getElementById('lic-key').value.trim();
  if (!key) { toast('กรุณาใส่ license key', 'err'); return; }
  var st = document.getElementById('lic-save-status');
  st.textContent = 'กำลังบันทึก…'; st.style.color = '#744210';
  try {
    var r = await fetch('/api/settings/license', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({key: key})
    });
    var d = await r.json();
    if (!r.ok || d.error) throw new Error(d.error || 'ไม่สำเร็จ');
    renderLicenseStatus(d);
    st.textContent = 'บันทึก license เรียบร้อย'; st.style.color = '#276749';
    document.getElementById('lic-key').value = '';
    toast('บันทึก license key เรียบร้อย', 'ok');
  } catch(e) {
    st.textContent = 'ล้มเหลว: ' + e.message; st.style.color = '#9b2c2c';
    toast(e.message, 'err');
  }
}

// ── toast ─────────────────────────────────────────────────────────
var toastTimer;
function toast(msg, type) {
  var el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast t-' + type + ' show';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function() { el.className = 'toast'; }, 3500);
}
</script>
</body>
</html>`
