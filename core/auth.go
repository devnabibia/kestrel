package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	cookieName  = "kestrel_session"
	sessionTTL  = 12 * time.Hour
	maxFailures = 8
	failWindow  = time.Minute
	csrfHeader  = "X-Requested-With"
	csrfValue   = "kestrel"
)

// Roles map to permissions. Humans sign in to the dashboard with viewer/analyst/admin tokens;
// machines that ship logs use an ingest token that can do nothing else.
var rolePerms = map[string]map[string]bool{
	"viewer":  {"read": true},
	"analyst": {"read": true, "respond": true},
	"ingest":  {"ingest": true},
	"admin":   {"read": true, "respond": true, "ingest": true, "manage": true},
}

// TokenEntry is stored on disk. Only the SHA-256 of the token is kept, never the token itself.
type TokenEntry struct {
	Name    string     `json:"name"`
	Role    string     `json:"role"`
	SHA256  string     `json:"sha256"`
	Created time.Time  `json:"created,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
}

type Principal struct{ Name, Role, Via string }

type session struct {
	p   Principal
	exp time.Time
}

type Auth struct {
	path     string // the auth file; "" = in-memory only (tests)
	entries  []TokenEntry
	mu       sync.Mutex // guards everything below and entries
	sessions map[string]session
	fails    map[string][]time.Time
	lastUsed map[string]time.Time // in memory only: resets when the core restarts
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func validate(e TokenEntry) error {
	if e.Name == "" {
		return errors.New("token entry has no name")
	}
	if _, ok := rolePerms[e.Role]; !ok {
		return fmt.Errorf("token %q has unknown role %q (use viewer, analyst, ingest or admin)", e.Name, e.Role)
	}
	if len(e.SHA256) != 64 {
		return fmt.Errorf("token %q has a malformed sha256", e.Name)
	}
	return nil
}

func readEntries(path string) ([]TokenEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []TokenEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s contains no tokens", path)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if err := validate(e); err != nil {
			return nil, err
		}
		if seen[e.Name] {
			return nil, fmt.Errorf("%s: duplicate token name %q", path, e.Name)
		}
		seen[e.Name] = true
	}
	return entries, nil
}

func LoadAuth(path string) (*Auth, error) {
	entries, err := readEntries(path)
	if err != nil {
		return nil, err
	}
	return &Auth{path: path, entries: entries, sessions: map[string]session{}, fails: map[string][]time.Time{}, lastUsed: map[string]time.Time{}}, nil
}

// NewToken creates a random token. The plaintext is shown once and never stored.
func NewToken(role, name string) (string, TokenEntry, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", TokenEntry{}, err
	}
	tok := "kstl_" + hex.EncodeToString(b)
	e := TokenEntry{Name: name, Role: role, SHA256: hashToken(tok)}
	return tok, e, validate(e)
}

// writeEntries replaces the auth file atomically, readable by its owner only.
func writeEntries(path string, entries []TokenEntry) error {
	if path == "" {
		return nil
	}
	out, _ := json.MarshalIndent(entries, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// AppendToken adds an entry to the auth file while the core is not running (or before a reload).
func AppendToken(path string, e TokenEntry) error {
	var entries []TokenEntry
	if _, err := os.Stat(path); err == nil {
		if entries, err = readEntries(path); err != nil {
			return err
		}
	}
	for _, x := range entries {
		if x.Name == e.Name {
			return fmt.Errorf("a token named %q already exists", e.Name)
		}
	}
	return writeEntries(path, append(entries, e))
}

// lookup compares against every entry in constant time so timing reveals nothing.
// Expired tokens never match.
func (a *Auth) lookup(token string) (TokenEntry, bool) {
	h := []byte(hashToken(token))
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	var found TokenEntry
	ok := 0
	for _, e := range a.entries {
		live := e.Expires == nil || now.Before(*e.Expires)
		if subtle.ConstantTimeCompare([]byte(e.SHA256), h) == 1 && live {
			found, ok = e, 1
		}
	}
	if ok == 1 {
		a.touchLocked(found.Name)
	}
	return found, ok == 1
}

func (a *Auth) touchLocked(name string) {
	if a.lastUsed == nil {
		a.lastUsed = map[string]time.Time{}
	}
	a.lastUsed[name] = time.Now()
}

func (a *Auth) tooMany(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.recent(ip)) >= maxFailures
}

func (a *Auth) recent(ip string) []time.Time {
	now, l := time.Now(), a.fails[ip]
	i := 0
	for i < len(l) && now.Sub(l[i]) > failWindow {
		i++
	}
	l = l[i:]
	if len(l) == 0 {
		delete(a.fails, ip)
	} else {
		a.fails[ip] = l
	}
	return l
}

func (a *Auth) recordFail(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fails[ip] = append(a.recent(ip), time.Now())
}

func (a *Auth) newSession(p Principal, tokenExpires *time.Time) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	sid := hex.EncodeToString(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, s := range a.sessions { // drop expired sessions
		if now.After(s.exp) {
			delete(a.sessions, k)
		}
	}
	exp := now.Add(sessionTTL)
	if tokenExpires != nil && tokenExpires.Before(exp) {
		exp = *tokenExpires
	}
	a.sessions[sid] = session{p, exp}
	return sid
}

func (a *Auth) authenticate(r *http.Request) (Principal, bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		if tok, ok := strings.CutPrefix(h, "Bearer "); ok {
			if e, ok := a.lookup(strings.TrimSpace(tok)); ok {
				return Principal{e.Name, e.Role, "bearer"}, true
			}
		}
		return Principal{}, false
	}
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if ss, ok := a.sessions[c.Value]; ok {
			if time.Now().After(ss.exp) {
				delete(a.sessions, c.Value)
				return Principal{}, false
			}
			a.touchLocked(ss.p.Name)
			p := ss.p
			p.Via = "cookie"
			return p, true
		}
	}
	return Principal{}, false
}

// ---- HTTP layer ------------------------------------------------------------------------

type ctxKey struct{}

func principalOf(r *http.Request) Principal {
	if p, ok := r.Context().Value(ctxKey{}).(Principal); ok {
		return p
	}
	return Principal{Name: "unknown", Role: "none"}
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h // never trust X-Forwarded-For here: it is attacker-controlled
}

// require enforces authentication and a permission ("read", "respond" or "ingest").
func (s *Server) require(perm string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.auth == nil { // auth disabled (loopback development only)
			h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, Principal{"local", "admin", "none"})))
			return
		}
		ip := remoteIP(r)
		if r.Header.Get("Authorization") != "" && s.auth.tooMany(ip) {
			writeJSON(w, 429, map[string]string{"error": "too many failed attempts; try again in a minute"})
			return
		}
		p, ok := s.auth.authenticate(r)
		if !ok {
			if r.Header.Get("Authorization") != "" {
				s.auth.recordFail(ip)
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="kestrel"`)
			writeJSON(w, 401, map[string]string{"error": "authentication required"})
			return
		}
		// Cookie sessions are ambient credentials, so state-changing calls need a header
		// a cross-site form cannot send. Bearer tokens are explicit and exempt.
		if p.Via == "cookie" && r.Method != http.MethodGet && r.Header.Get(csrfHeader) != csrfValue {
			writeJSON(w, 403, map[string]string{"error": "missing " + csrfHeader + " header"})
			return
		}
		if !rolePerms[p.Role][perm] {
			writeJSON(w, 403, map[string]string{"error": fmt.Sprintf("role %q may not do this", p.Role)})
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	ip := remoteIP(r)
	if s.auth.tooMany(ip) {
		writeJSON(w, 429, map[string]string{"error": "too many failed attempts; try again in a minute"})
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	e, ok := s.auth.lookup(strings.TrimSpace(body.Token))
	if !ok {
		s.auth.recordFail(ip)
		s.audit(r, "login_failed", "", "")
		writeJSON(w, 401, map[string]string{"error": "That token wasn't recognised."})
		return
	}
	if e.Role == "ingest" {
		writeJSON(w, 403, map[string]string{"error": "Ingest tokens are for log shippers and can't sign in to the dashboard."})
		return
	}
	p := Principal{e.Name, e.Role, "cookie"}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.auth.newSession(p, e.Expires), Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
	s.audit(r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)), "login", "", "")
	writeJSON(w, 200, map[string]string{"name": p.Name, "role": p.Role})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil {
		if c, err := r.Cookie(cookieName); err == nil {
			s.auth.mu.Lock()
			delete(s.auth.sessions, c.Value)
			s.auth.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeJSON(w, 200, map[string]any{"auth_enabled": false, "authenticated": true, "name": "local", "role": "admin"})
		return
	}
	p, ok := s.auth.authenticate(r)
	writeJSON(w, 200, map[string]any{"auth_enabled": true, "authenticated": ok, "name": p.Name, "role": p.Role})
}

// ---- audit trail -----------------------------------------------------------------------

type auditRec struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Role   string    `json:"role"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// audit records who did what. Kestrel's responses affect real systems, so this is not optional.
func (s *Server) audit(r *http.Request, action, target, detail string) {
	p := principalOf(r)
	rec := auditRec{time.Now(), p.Name, p.Role, remoteIP(r), action, target, detail}
	log.Printf("audit actor=%s role=%s ip=%s action=%s target=%s %s", rec.Actor, rec.Role, rec.IP, action, target, detail)
	s.store.SaveAudit(rec)
}

// ---- hardening wrappers ----------------------------------------------------------------

func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// cors is off unless -cors-origin is set. A wildcard is never used: browsers refuse
// credentialed requests to it, and it would let any site read the API.
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := s.corsOrigin; o != "" && r.Header.Get("Origin") == o {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, "+csrfHeader)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isLoopbackAddr reports whether a listen address only accepts local connections.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
