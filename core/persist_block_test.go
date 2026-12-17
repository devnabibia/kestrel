package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func attackFrom(s *Server, ip string) string {
	for i := 0; i < 6; i++ {
		s.ingest(Event{Type: "login_failed", SrcIP: ip, User: "root"})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alerts[len(s.alerts)-1].ID
}

func post(s *Server, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec
}

func TestStateSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	st, snap, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer()
	s.store = st
	s.Restore(snap)
	id := attackFrom(s, "8.8.4.4")
	if rec := post(s, "/api/alerts/"+id+"/status", `{"status":"acknowledged"}`); rec.Code != 200 {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	if rec := post(s, "/api/alerts/"+id+"/block", ""); rec.Code != 200 {
		t.Fatalf("block: %d %s", rec.Code, rec.Body)
	}
	st.Close()

	st2, snap2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	s2 := newTestServer()
	s2.Restore(snap2)
	if len(s2.alerts) != 1 || s2.alerts[0].Status != "acknowledged" || !s2.alerts[0].Blocked {
		t.Fatalf("alert not restored with latest state: %+v", s2.alerts)
	}
	if !s2.blocklist["8.8.4.4"] {
		t.Fatal("blocklist not restored")
	}
}

func TestTornWriteIsSkipped(t *testing.T) {
	dir := t.TempDir()
	good := `{"id":"a1","rule":"r","title":"t","severity":"high","src_ip":"1.1.1.1","status":"open"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "alerts.jsonl"), []byte(good+`{"id":"a2","ru`), 0o640); err != nil {
		t.Fatal(err)
	}
	st, snap, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if len(snap.Alerts) != 1 || snap.Alerts[0].ID != "a1" {
		t.Fatalf("expected only the intact record, got %+v", snap.Alerts)
	}
}

func TestBlockEnforcementOutcomes(t *testing.T) {
	s := newTestServer()
	id := attackFrom(s, "8.8.4.4")

	s.blocker = NewBlocker("", "false {ip}", "") // enforcement command fails
	if rec := post(s, "/api/alerts/"+id+"/block", ""); rec.Code != 502 {
		t.Fatalf("failed enforcement should return 502, got %d", rec.Code)
	}
	if s.blocklist["8.8.4.4"] {
		t.Fatal("address must not be marked blocked when enforcement failed")
	}

	s.blocker = NewBlocker("", "true {ip}", "true {ip}") // succeeds
	rec := post(s, "/api/alerts/"+id+"/block", "")
	if rec.Code != 200 || !s.blocklist["8.8.4.4"] || !strings.Contains(rec.Body.String(), "enforced via command") {
		t.Fatalf("block: %d %s", rec.Code, rec.Body)
	}
	if rec := post(s, "/api/alerts/"+id+"/unblock", ""); rec.Code != 200 || s.blocklist["8.8.4.4"] {
		t.Fatalf("unblock: %d blocked=%v", rec.Code, s.blocklist["8.8.4.4"])
	}
}

func TestInternalAddressesAreProtected(t *testing.T) {
	s := newTestServer()
	id := attackFrom(s, "10.0.1.50")
	if rec := post(s, "/api/alerts/"+id+"/block", ""); rec.Code != 409 {
		t.Fatalf("internal block should be refused with 409, got %d", rec.Code)
	}
	s.allowInternal = true
	if rec := post(s, "/api/alerts/"+id+"/block", ""); rec.Code != 200 {
		t.Fatalf("override should allow it, got %d", rec.Code)
	}
}

func TestWebhookReceivesAction(t *testing.T) {
	var got string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 200)
		n, _ := r.Body.Read(b)
		got = string(b[:n])
	}))
	defer hook.Close()
	s := newTestServer()
	s.blocker = NewBlocker(hook.URL, "", "")
	id := attackFrom(s, "8.8.4.4")
	if rec := post(s, "/api/alerts/"+id+"/block", ""); rec.Code != 200 {
		t.Fatalf("block via webhook: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(got, `"action":"block"`) || !strings.Contains(got, `"ip":"8.8.4.4"`) {
		t.Fatalf("webhook payload wrong: %q", got)
	}
}
