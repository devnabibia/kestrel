package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tokens map[string]string // role -> plaintext token

func authedServer(t *testing.T) (*Server, tokens) {
	t.Helper()
	a := &Auth{sessions: map[string]session{}, fails: map[string][]time.Time{}}
	tk := tokens{}
	for _, role := range []string{"viewer", "analyst", "ingest", "admin"} {
		tok, e, err := NewToken(role, role+"-user")
		if err != nil {
			t.Fatal(err)
		}
		a.entries = append(a.entries, e)
		tk[role] = tok
	}
	s := newTestServer()
	s.auth = a
	return s, tk
}

func do(s *Server, method, path, body, token string, hdr map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:5555"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func TestAnonymousIsRejectedEverywhere(t *testing.T) {
	s, _ := authedServer(t)
	for _, c := range [][2]string{
		{"GET", "/api/alerts"}, {"GET", "/api/events"}, {"GET", "/api/stats"}, {"GET", "/api/stream"},
		{"POST", "/api/events"}, {"POST", "/api/alerts/x/block"}, {"POST", "/api/alerts/x/status"},
	} {
		if rec := do(s, c[0], c[1], "{}", "", nil); rec.Code != 401 {
			t.Errorf("%s %s without credentials: want 401, got %d", c[0], c[1], rec.Code)
		}
	}
}

func TestRolesAreEnforced(t *testing.T) {
	s, tk := authedServer(t)
	id := attackFrom(s, "8.8.4.4")
	status := `{"status":"acknowledged"}`

	if rec := do(s, "GET", "/api/alerts", "", tk["viewer"], nil); rec.Code != 200 {
		t.Errorf("viewer read: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/alerts/"+id+"/status", status, tk["viewer"], nil); rec.Code != 403 {
		t.Errorf("viewer must not respond: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/alerts/"+id+"/status", status, tk["analyst"], nil); rec.Code != 200 {
		t.Errorf("analyst respond: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/events", `{"type":"conn","src_ip":"1.2.3.4","port":1}`, tk["analyst"], nil); rec.Code != 403 {
		t.Errorf("analyst must not ingest: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/events", `{"type":"conn","src_ip":"1.2.3.4","port":1}`, tk["ingest"], nil); rec.Code != 202 {
		t.Errorf("ingest token ingest: %d", rec.Code)
	}
	if rec := do(s, "GET", "/api/alerts", "", tk["ingest"], nil); rec.Code != 403 {
		t.Errorf("ingest token must not read alerts: %d", rec.Code)
	}
	if rec := do(s, "GET", "/api/alerts", "", "sntl_wrong", nil); rec.Code != 401 {
		t.Errorf("bad token: %d", rec.Code)
	}
}

func TestCookieSessionAndCSRF(t *testing.T) {
	s, tk := authedServer(t)
	id := attackFrom(s, "8.8.4.4")

	rec := do(s, "POST", "/api/login", `{"token":"`+tk["analyst"]+`"}`, "", nil)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var ck *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie must be HttpOnly + SameSite=Strict: %+v", ck)
	}
	if rec := do(s, "GET", "/api/alerts", "", "", nil, ck); rec.Code != 200 {
		t.Errorf("cookie read: %d", rec.Code)
	}
	// A cross-site form post carries the cookie but cannot set this header.
	if rec := do(s, "POST", "/api/alerts/"+id+"/status", `{"status":"resolved"}`, "", nil, ck); rec.Code != 403 {
		t.Errorf("cookie POST without CSRF header must be refused: %d", rec.Code)
	}
	hdr := map[string]string{csrfHeader: csrfValue}
	if rec := do(s, "POST", "/api/alerts/"+id+"/status", `{"status":"resolved"}`, "", hdr, ck); rec.Code != 200 {
		t.Errorf("cookie POST with header: %d", rec.Code)
	}

	do(s, "POST", "/api/logout", "", "", hdr, ck)
	if rec := do(s, "GET", "/api/alerts", "", "", nil, ck); rec.Code != 401 {
		t.Errorf("session must die on logout: %d", rec.Code)
	}
}

func TestIngestTokenCannotSignIn(t *testing.T) {
	s, tk := authedServer(t)
	if rec := do(s, "POST", "/api/login", `{"token":"`+tk["ingest"]+`"}`, "", nil); rec.Code != 403 {
		t.Fatalf("want 403, got %d", rec.Code)
	}
}

func TestGuessingIsRateLimited(t *testing.T) {
	s, tk := authedServer(t)
	for i := 0; i < maxFailures; i++ {
		if rec := do(s, "POST", "/api/login", `{"token":"guess"}`, "", nil); rec.Code != 401 {
			t.Fatalf("attempt %d: want 401, got %d", i, rec.Code)
		}
	}
	// Even the correct token is refused while the source is locked out.
	if rec := do(s, "POST", "/api/login", `{"token":"`+tk["admin"]+`"}`, "", nil); rec.Code != 429 {
		t.Fatalf("want 429 after repeated failures, got %d", rec.Code)
	}
	if rec := do(s, "GET", "/api/alerts", "", tk["admin"], nil); rec.Code != 429 {
		t.Fatalf("bearer from a locked-out source should also get 429, got %d", rec.Code)
	}
}

func TestMeReportsState(t *testing.T) {
	s, tk := authedServer(t)
	var me map[string]any
	_ = json.Unmarshal(do(s, "GET", "/api/me", "", "", nil).Body.Bytes(), &me)
	if me["auth_enabled"] != true || me["authenticated"] != false {
		t.Fatalf("anonymous /api/me: %v", me)
	}
	_ = json.Unmarshal(do(s, "GET", "/api/me", "", tk["viewer"], nil).Body.Bytes(), &me)
	if me["authenticated"] != true || me["role"] != "viewer" {
		t.Fatalf("viewer /api/me: %v", me)
	}
}

func TestNoCORSByDefault(t *testing.T) {
	s, tk := authedServer(t)
	req := httptest.NewRequest("GET", "/api/alerts", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Authorization", "Bearer "+tk["viewer"])
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("must not send CORS headers when no origin is configured")
	}
}

func TestTokenFileRoundTripAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.json")
	tok, e, _ := NewToken("analyst", "alice")
	if err := AppendToken(path, e); err != nil {
		t.Fatal(err)
	}
	if err := AppendToken(path, e); err == nil {
		t.Fatal("duplicate names must be rejected")
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), tok) {
		t.Fatal("plaintext token must never be written to disk")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("auth file must be 0600, got %v", fi.Mode().Perm())
	}
	a, err := LoadAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := a.lookup(tok); !ok || got.Name != "alice" {
		t.Fatal("token should verify against the stored hash")
	}
	if _, _, err := NewToken("root", "x"); err == nil {
		t.Fatal("unknown role must be rejected")
	}
}

func TestLoopbackDetection(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8080": true, "localhost:8080": true, "[::1]:8080": true,
		":8080": false, "0.0.0.0:8080": false, "10.1.2.3:8080": false,
	} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
