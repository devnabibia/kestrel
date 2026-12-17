package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- parsers -------------------------------------------------------------------------

func TestNginx(t *testing.T) {
	line := `203.0.113.5 - bob [16/Dec/2026:06:57:22 +0300] "GET /p?id=1%27%20UNION%20SELECT%201 HTTP/1.1" 500 1234 "-" "sqlmap/1.7"`
	e, ok := parseNginx(line, time.Now())
	if !ok || e.SrcIP != "203.0.113.5" || e.Type != "request" || e.User != "bob" || e.Bytes != 1234 {
		t.Fatalf("bad parse: %+v ok=%v", e, ok)
	}
	if !strings.Contains(e.Message, "UNION") || !strings.Contains(e.Message, "sqlmap") {
		t.Fatalf("message must carry the request and user agent for the engine: %q", e.Message)
	}
	if e.Time.UTC().Hour() != 3 {
		t.Fatalf("timezone offset not honoured: %v", e.Time)
	}
	if _, ok := parseNginx(`not a log line`, time.Now()); ok {
		t.Fatal("garbage must be skipped")
	}
	if _, ok := parseNginx(`not-an-ip - - [16/Dec/2026:06:57:22 +0000] "GET / HTTP/1.1" 200 1 "-" "x"`, time.Now()); ok {
		t.Fatal("non-IP client address must be skipped")
	}
}

func TestSSHD(t *testing.T) {
	now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	cases := []struct {
		line, typ, user, ip string
	}{
		{`Dec 16 06:57:22 web1 sshd[812]: Failed password for invalid user admin from 203.0.113.5 port 4242 ssh2`, "login_failed", "admin", "203.0.113.5"},
		{`Dec 16 06:57:22 web1 sshd[812]: Failed password for root from 203.0.113.5 port 4242 ssh2`, "login_failed", "root", "203.0.113.5"},
		{`2026-12-16T06:57:22.123456+00:00 web1 sshd[812]: Accepted publickey for alice from 10.0.0.4 port 5000 ssh2: RSA SHA256:abc`, "login_success", "alice", "10.0.0.4"},
		{`Dec 16 06:57:22 web1 sshd[812]: Failed password for fe80user from 2001:db8::1 port 22 ssh2`, "login_failed", "fe80user", "2001:db8::1"},
	}
	for _, c := range cases {
		e, ok := parseSSHD(c.line, now)
		if !ok || e.Type != c.typ || e.User != c.user || e.SrcIP != c.ip {
			t.Errorf("%q -> %+v ok=%v", c.line, e, ok)
		}
	}
	// "Invalid user" is logged alongside "Failed password" for the same attempt: counting it would double failures.
	if _, ok := parseSSHD(`Dec 16 06:57:22 web1 sshd[812]: Invalid user admin from 203.0.113.5 port 4242`, now); ok {
		t.Fatal("Invalid user lines must be skipped to avoid double counting")
	}
	if _, ok := parseSSHD(`Dec 16 06:57:22 web1 CRON[1]: session opened`, now); ok {
		t.Fatal("unrelated lines must be skipped")
	}
}

func TestSyslogYearRollover(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 5, 0, 0, time.UTC)
	got, ok := parseSyslogTime("Dec 31 23:59:00", now)
	if !ok || got.Year() != 2026 {
		t.Fatalf("a December line read in January belongs to last year, got %v", got)
	}
}

func TestJSONLines(t *testing.T) {
	if e, ok := parseJSON(`{"type":"conn","src_ip":"1.2.3.4","port":22}`, time.Now()); !ok || e.Source != "json" {
		t.Fatalf("%+v %v", e, ok)
	}
	if _, ok := parseJSON(`{"type":"conn","src_ip":"nope"}`, time.Now()); ok {
		t.Fatal("invalid IP must be skipped")
	}
}

// ---- tailer --------------------------------------------------------------------------

func collect(t *Tailer) (lines []string, last Line) {
	_ = t.Poll(func(l Line) { lines = append(lines, l.Text); last = l })
	return
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(s)
}

func TestFirstRunSkipsHistory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "old1\nold2\n")
	tl := NewTailer(p, false, fileState{}, false)
	defer tl.Close()
	if got, _ := collect(tl); len(got) != 0 {
		t.Fatalf("history should be skipped, got %v", got)
	}
	appendTo(t, p, "new1\n")
	if got, _ := collect(tl); len(got) != 1 || got[0] != "new1" {
		t.Fatalf("got %v", got)
	}
}

func TestPartialLineWaitsForNewline(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "")
	tl := NewTailer(p, true, fileState{}, false)
	defer tl.Close()
	appendTo(t, p, "half a li")
	if got, _ := collect(tl); len(got) != 0 {
		t.Fatalf("partial line must not be emitted: %v", got)
	}
	appendTo(t, p, "ne\nnext\n")
	got, last := collect(tl)
	if len(got) != 2 || got[0] != "half a line" || got[1] != "next" {
		t.Fatalf("got %v", got)
	}
	if want := int64(len("half a line\nnext\n")); last.End != want {
		t.Fatalf("End=%d want %d", last.End, want)
	}
}

func TestRotationLosesNothing(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.log")
	appendTo(t, p, "")
	tl := NewTailer(p, true, fileState{}, false)
	defer tl.Close()

	appendTo(t, p, "a1\na2\n")
	got, _ := collect(tl)
	// Lines land in the old file after our last read, then logrotate renames it and a new file starts.
	appendTo(t, p, "a3-written-just-before-rotation\n")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "b1\nb2\n")
	more, _ := collect(tl)
	got = append(got, more...)
	appendTo(t, p, "b3\n")
	more, _ = collect(tl)
	got = append(got, more...)

	want := "a1 a2 a3-written-just-before-rotation b1 b2 b3"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %q want %q", strings.Join(got, " "), want)
	}
}

func TestTruncationRestartsFromTop(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "")
	tl := NewTailer(p, true, fileState{}, false)
	defer tl.Close()
	appendTo(t, p, "one\ntwo\nthree\n")
	collect(tl)
	if err := os.Truncate(p, 0); err != nil { // copytruncate
		t.Fatal(err)
	}
	appendTo(t, p, "fresh\n")
	if got, _ := collect(tl); len(got) != 1 || got[0] != "fresh" {
		t.Fatalf("got %v", got)
	}
}

func TestResumeFromCommittedOffset(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	appendTo(t, p, "l1\nl2\nl3\n")
	tl := NewTailer(p, true, fileState{}, false)
	var ends []Line
	_ = tl.Poll(func(l Line) { ends = append(ends, l) })
	tl.Close()

	// Only l1 was acknowledged before the "crash"; l2 and l3 must be read again.
	saved := fileState{Offset: ends[0].End, ID: ends[0].ID}
	appendTo(t, p, "l4\n")
	tl2 := NewTailer(p, false, saved, true)
	defer tl2.Close()
	got, _ := collect(tl2)
	if strings.Join(got, " ") != "l2 l3 l4" {
		t.Fatalf("got %v", got)
	}
}

// ---- sender --------------------------------------------------------------------------

func run(t *testing.T, s *Sender, items ...item) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := make(chan item, len(items))
	for _, it := range items {
		in <- it
	}
	close(in)
	return s.Run(ctx, cancel, in)
}

func ev(ip string) *Event { return &Event{Type: "conn", SrcIP: ip, Source: "firewall"} }

func TestOffsetsCommitOnlyAfterAcceptance(t *testing.T) {
	var got []Event
	var mu sync.Mutex
	var failFirst atomic.Bool
	failFirst.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if failFirst.CompareAndSwap(true, false) {
			w.WriteHeader(503) // transient outage
			return
		}
		var b []Event
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		got = append(got, b...)
		mu.Unlock()
		w.WriteHeader(202)
	}))
	defer srv.Close()

	st, _ := LoadState(filepath.Join(t.TempDir(), "s.json"))
	s := NewSender(srv.URL, "tok", false, st)
	err := run(t, s,
		item{Line{"f", 7, 10, "x"}, ev("1.1.1.1")},
		item{Line{"f", 7, 20, "y"}, nil}, // skipped line still advances the offset
		item{Line{"f", 7, 30, "z"}, ev("2.2.2.2")},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("both events should arrive after the retry, got %d", len(got))
	}
	if v, _ := st.Get("f"); v.Offset != 30 {
		t.Fatalf("offset should be committed after acceptance, got %+v", v)
	}
}

func TestRejectedTokenIsFatalAndCommitsNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer srv.Close()
	st, _ := LoadState("")
	s := NewSender(srv.URL, "wrong-role", false, st)
	if err := run(t, s, item{Line{"f", 1, 5, "x"}, ev("1.1.1.1")}); err == nil || !strings.Contains(err.Error(), "ingest role") {
		t.Fatalf("want a clear fatal error, got %v", err)
	}
	if _, ok := st.Get("f"); ok {
		t.Fatal("nothing may be committed when the server refused the events")
	}
}

func TestMalformedBatchIsDroppedNotRetriedForever(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(400) }))
	defer srv.Close()
	st, _ := LoadState("")
	s := NewSender(srv.URL, "tok", false, st)
	if err := run(t, s, item{Line{"f", 1, 5, "x"}, ev("1.1.1.1")}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("a 400 must not be retried, calls=%d", calls.Load())
	}
}
