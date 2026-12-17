package main

import (
	"testing"
	"time"
)

func newTestServer() *Server { return NewServer("http://127.0.0.1:1") } // engine unreachable: fail-open

func TestBruteForceThenCompromise(t *testing.T) {
	s := newTestServer()
	for i := 0; i < 6; i++ {
		s.ingest(Event{Type: "login_failed", SrcIP: "1.2.3.4", User: "admin"})
	}
	s.ingest(Event{Type: "login_success", SrcIP: "1.2.3.4", User: "admin"})
	rules := map[string]bool{}
	for _, a := range s.alerts {
		rules[a.Rule] = true
	}
	if !rules["brute_force"] || !rules["compromised_login"] {
		t.Fatalf("expected brute_force and compromised_login, got %v", rules)
	}
}

func TestSpreadFailuresDoNotAlert(t *testing.T) {
	s := newTestServer()
	base := time.Now()
	for i := 0; i < 6; i++ {
		s.ingest(Event{Type: "login_failed", SrcIP: "10.0.0.9", User: "bob", Time: base.Add(time.Duration(i) * 30 * time.Second)})
	}
	if len(s.alerts) != 0 {
		t.Fatalf("slow failures should not alert, got %d", len(s.alerts))
	}
}

func TestPortScanAndCooldown(t *testing.T) {
	s := newTestServer()
	for p := 1; p <= 30; p++ {
		s.ingest(Event{Type: "conn", SrcIP: "9.9.9.9", Port: p})
	}
	if len(s.alerts) != 1 {
		t.Fatalf("expected exactly one deduplicated port_scan alert, got %d", len(s.alerts))
	}
}

func TestBlockedSourceIsDropped(t *testing.T) {
	s := newTestServer()
	s.blocklist["6.6.6.6"] = true
	s.ingest(Event{Type: "login_failed", SrcIP: "6.6.6.6", User: "x"})
	if s.totalEvents != 0 || s.droppedBlocked != 1 {
		t.Fatalf("blocked event should be dropped, total=%d dropped=%d", s.totalEvents, s.droppedBlocked)
	}
}
