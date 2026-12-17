package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// managedServer is like authedServer but backed by a real auth file, so persistence is exercised.
func managedServer(t *testing.T) (*Server, tokens, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.json")
	tk := tokens{}
	for _, role := range []string{"viewer", "analyst", "admin"} {
		tok, e, _ := NewToken(role, role+"-user")
		e.Created = time.Now()
		if err := AppendToken(path, e); err != nil {
			t.Fatal(err)
		}
		tk[role] = tok
	}
	a, err := LoadAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer()
	s.auth = a
	return s, tk, path
}

func createVia(t *testing.T, s *Server, adminTok, body string) (int, map[string]any) {
	t.Helper()
	rec := do(s, "POST", "/api/tokens", body, adminTok, nil)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestOnlyAdminsManageTokens(t *testing.T) {
	s, tk, _ := managedServer(t)
	for _, role := range []string{"viewer", "analyst"} {
		if rec := do(s, "GET", "/api/tokens", "", tk[role], nil); rec.Code != 403 {
			t.Errorf("%s list tokens: want 403, got %d", role, rec.Code)
		}
		if code, _ := createVia(t, s, tk[role], `{"name":"evil","role":"admin"}`); code != 403 {
			t.Errorf("%s must not create tokens (privilege escalation): %d", role, code)
		}
		if rec := do(s, "DELETE", "/api/tokens/admin-user", "", tk[role], nil); rec.Code != 403 {
			t.Errorf("%s must not revoke: %d", role, rec.Code)
		}
	}
	if rec := do(s, "GET", "/api/tokens", "", tk["admin"], nil); rec.Code != 200 {
		t.Errorf("admin list: %d", rec.Code)
	}
}

func TestCreatedTokenWorksImmediatelyAndIsPersistedHashed(t *testing.T) {
	s, tk, path := managedServer(t)
	code, out := createVia(t, s, tk["admin"], `{"name":"web1-shipper","role":"ingest","expires_in_days":30}`)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	tok := out["token"].(string)
	if rec := do(s, "POST", "/api/events", `{"type":"conn","src_ip":"1.2.3.4","port":1}`, tok, nil); rec.Code != 202 {
		t.Fatalf("new token should work with no restart: %d", rec.Code)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), tok) || !strings.Contains(string(b), "web1-shipper") {
		t.Fatal("file must contain the entry but never the plaintext token")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("auth file must stay 0600, got %v", fi.Mode().Perm())
	}
	// A restart (fresh load from disk) still knows the token and its expiry.
	a2, err := LoadAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := a2.lookup(tok)
	if !ok || e.Expires == nil || time.Until(*e.Expires) < 29*24*time.Hour {
		t.Fatalf("persisted token lost or expiry wrong: %+v ok=%v", e, ok)
	}
}

func TestListNeverLeaksSecrets(t *testing.T) {
	s, tk, _ := managedServer(t)
	body := do(s, "GET", "/api/tokens", "", tk["admin"], nil).Body.String()
	if strings.Contains(body, "sha256") || strings.Contains(body, tk["admin"]) {
		t.Fatalf("listing must not contain hashes or tokens: %s", body)
	}
	if !strings.Contains(body, `"current":true`) {
		t.Fatalf("the caller's own token should be flagged current: %s", body)
	}
}

func TestInputValidation(t *testing.T) {
	s, tk, _ := managedServer(t)
	for name, body := range map[string]string{
		"bad role":      `{"name":"x","role":"root"}`,
		"empty name":    `{"name":"","role":"viewer"}`,
		"path-ish name": `{"name":"../etc","role":"viewer"}`,
		"spaces":        `{"name":"a b","role":"viewer"}`,
		"negative days": `{"name":"x","role":"viewer","expires_in_days":-1}`,
		"absurd days":   `{"name":"x","role":"viewer","expires_in_days":99999}`,
		"not json":      `nope`,
	} {
		if code, _ := createVia(t, s, tk["admin"], body); code != 400 {
			t.Errorf("%s: want 400, got %d", name, code)
		}
	}
	if code, _ := createVia(t, s, tk["admin"], `{"name":"viewer-user","role":"viewer"}`); code != 409 {
		t.Errorf("duplicate name: want 409, got %d", code)
	}
}

func TestRevokeKillsTokenAndSessions(t *testing.T) {
	s, tk, _ := managedServer(t)
	hdr := map[string]string{csrfHeader: csrfValue}

	// An analyst signs in to the dashboard...
	rec := do(s, "POST", "/api/login", `{"token":"`+tk["analyst"]+`"}`, "", nil)
	var ck *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			ck = c
		}
	}
	if do(s, "GET", "/api/alerts", "", "", nil, ck).Code != 200 {
		t.Fatal("setup: session should work")
	}
	// ...then an admin revokes their token.
	if rec := do(s, "DELETE", "/api/tokens/analyst-user", "", tk["admin"], hdr); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "GET", "/api/alerts", "", tk["analyst"], nil); rec.Code != 401 {
		t.Errorf("revoked bearer token must stop working: %d", rec.Code)
	}
	if rec := do(s, "GET", "/api/alerts", "", "", nil, ck); rec.Code != 401 {
		t.Errorf("revoked token's live dashboard session must end immediately: %d", rec.Code)
	}
	if rec := do(s, "DELETE", "/api/tokens/analyst-user", "", tk["admin"], nil); rec.Code != 404 {
		t.Errorf("revoking twice: want 404, got %d", rec.Code)
	}
}

func TestCannotLockYourselfOut(t *testing.T) {
	s, tk, _ := managedServer(t)
	if rec := do(s, "DELETE", "/api/tokens/admin-user", "", tk["admin"], nil); rec.Code != 409 {
		t.Fatalf("revoking your own token: want 409, got %d", rec.Code)
	}
	// With a second admin, the first can be revoked by the second but the LAST admin never can.
	_, out := createVia(t, s, tk["admin"], `{"name":"admin2","role":"admin"}`)
	admin2 := out["token"].(string)
	if rec := do(s, "DELETE", "/api/tokens/admin-user", "", admin2, nil); rec.Code != 200 {
		t.Fatalf("second admin revoking the first: %d %s", rec.Code, rec.Body)
	}
	if err := s.auth.Revoke("admin2", "someone-else"); err != errLastAdmin {
		t.Fatalf("revoking the last admin must be refused, got %v", err)
	}
}

func TestExpiredTokensAreRejectedAndSessionsCapped(t *testing.T) {
	s, tk, path := managedServer(t)
	_ = tk
	tok, e, _ := NewToken("viewer", "temp")
	past := time.Now().Add(-time.Minute)
	e.Expires = &past
	if err := AppendToken(path, e); err != nil {
		t.Fatal(err)
	}
	if err := s.auth.Reload(); err != nil {
		t.Fatal(err)
	}
	if rec := do(s, "GET", "/api/alerts", "", tok, nil); rec.Code != 401 {
		t.Fatalf("expired token must be rejected: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/login", `{"token":"`+tok+`"}`, "", nil); rec.Code != 401 {
		t.Fatalf("expired token must not sign in: %d", rec.Code)
	}
	// A session can never outlive the token that created it.
	soon := time.Now().Add(time.Hour)
	if sid := s.auth.newSession(Principal{"x", "viewer", "cookie"}, &soon); s.auth.sessions[sid].exp.After(soon) {
		t.Fatal("session must expire no later than its token")
	}
	var expired bool
	for _, ti := range s.auth.List("") {
		if ti.Name == "temp" {
			expired = ti.Expired
		}
	}
	if !expired {
		t.Fatal("listing should mark the token as expired")
	}
}

func TestReloadPicksUpCLITokensAndRejectsBrokenFiles(t *testing.T) {
	s, tk, path := managedServer(t)
	tok, e, _ := NewToken("ingest", "added-by-cli")
	if err := AppendToken(path, e); err != nil {
		t.Fatal(err)
	}
	if rec := do(s, "POST", "/api/events", `{"type":"conn","src_ip":"1.2.3.4","port":1}`, tok, nil); rec.Code != 401 {
		t.Fatal("not visible before reload")
	}
	if err := s.auth.Reload(); err != nil {
		t.Fatal(err)
	}
	if rec := do(s, "POST", "/api/events", `{"type":"conn","src_ip":"1.2.3.4","port":1}`, tok, nil); rec.Code != 202 {
		t.Fatalf("visible after reload: %d", rec.Code)
	}
	// A corrupt file must not wipe out access: keep the old tokens and report the error.
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.auth.Reload(); err == nil {
		t.Fatal("corrupt file should be reported")
	}
	if rec := do(s, "GET", "/api/alerts", "", tk["viewer"], nil); rec.Code != 200 {
		t.Fatalf("tokens must still work after a failed reload: %d", rec.Code)
	}
}

func TestTokenManagementDisabledWithoutAuth(t *testing.T) {
	s := newTestServer() // auth off
	if rec := do(s, "GET", "/api/tokens", "", "", nil); rec.Code != 409 {
		t.Fatalf("want 409 explaining auth is off, got %d", rec.Code)
	}
}

func TestManagementActionsAreAudited(t *testing.T) {
	dir := t.TempDir()
	st, _, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, tk, _ := managedServer(t)
	s.store = st
	createVia(t, s, tk["admin"], `{"name":"ci","role":"viewer"}`)
	do(s, "DELETE", "/api/tokens/ci", "", tk["admin"], nil)
	st.Close()
	b, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(b), `"action":"token.create"`) || !strings.Contains(string(b), `"action":"token.revoke"`) {
		t.Fatalf("create and revoke must be audited:\n%s", b)
	}
	if strings.Contains(string(b), "kstl_") {
		t.Fatal("tokens must never appear in the audit log")
	}
}
