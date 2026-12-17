package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	maxEvents = 5000
	maxAlerts = 1000
)

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type Server struct {
	mu        sync.Mutex
	events    []Event
	alerts    []Alert
	blocklist map[string]bool
	cooldown  map[string]time.Time
	fails     *window
	ports     *window

	totalEvents    int
	droppedBlocked int

	engine *EngineClient
	hub    *Hub

	store         *Store   // nil = in-memory only
	blocker       *Blocker // nil = record only
	auth          *Auth    // nil = authentication disabled (loopback only)
	corsOrigin    string   // exact origin allowed to call the API cross-site; empty = none
	allowInternal bool     // permit blocking private/loopback addresses
}

func NewServer(engineURL string) *Server {
	return &Server{
		blocklist: map[string]bool{}, cooldown: map[string]time.Time{},
		fails: newWindow(), ports: newWindow(),
		engine: NewEngineClient(engineURL), hub: NewHub(),
	}
}

// ingest is the single pipeline every event passes through:
// block check -> Rust engine scoring -> correlation rules -> store -> broadcast.
func (s *Server) ingest(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.ID = newID()

	s.mu.Lock()
	blocked := s.blocklist[e.SrcIP]
	if blocked {
		s.droppedBlocked++
	}
	s.mu.Unlock()
	if blocked {
		return
	}

	res := s.engine.Analyze(e) // network call: done outside the lock
	e.Score, e.Tags, e.Reasons = res.Score, res.Tags, res.Reasons

	s.mu.Lock()
	s.events = append(s.events, e)
	if len(s.events) > maxEvents {
		s.events = s.events[len(s.events)-maxEvents:]
	}
	s.totalEvents++
	if e.Score >= 0.6 {
		s.store.SaveEvent(e)
	}
	alerts := s.detect(e)
	s.mu.Unlock()

	s.hub.Publish("event", e)
	for _, a := range alerts {
		s.hub.Publish("alert", a)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var batch []Event
	dec := json.NewDecoder(r.Body)
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid JSON"})
		return
	}
	if json.Unmarshal(raw, &batch) != nil { // not an array: accept a single event
		var one Event
		if err := json.Unmarshal(raw, &one); err != nil {
			writeJSON(w, 400, map[string]string{"error": "expected an event or an array of events"})
			return
		}
		batch = []Event{one}
	}
	for _, e := range batch {
		if e.SrcIP == "" || e.Type == "" {
			continue
		}
		s.ingest(e)
	}
	writeJSON(w, 202, map[string]int{"accepted": len(batch)})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	s.mu.Lock()
	n := len(s.events)
	start := max(0, n-limit)
	out := make([]Event, 0, n-start)
	for i := n - 1; i >= start; i-- { // newest first
		out = append(out, s.events[i])
	}
	s.mu.Unlock()
	writeJSON(w, 200, out)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	out := make([]Alert, 0, len(s.alerts))
	for i := len(s.alerts) - 1; i >= 0; i-- {
		out = append(out, s.alerts[i])
	}
	s.mu.Unlock()
	writeJSON(w, 200, out)
}

// mutateAlert applies fn to the alert with the given id and broadcasts the result.
func (s *Server) mutateAlert(id string, fn func(*Alert)) (Alert, bool) {
	s.mu.Lock()
	var got Alert
	found := false
	for i := range s.alerts {
		if s.alerts[i].ID == id {
			fn(&s.alerts[i])
			got, found = s.alerts[i], true
			s.store.SaveAlert(got)
			break
		}
	}
	s.mu.Unlock()
	if found {
		s.hub.Publish("alert_update", got)
	}
	return got, found
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status string `json:"status"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil ||
		(body.Status != "open" && body.Status != "acknowledged" && body.Status != "resolved") {
		writeJSON(w, 400, map[string]string{"error": "status must be open, acknowledged or resolved"})
		return
	}
	a, ok := s.mutateAlert(r.PathValue("id"), func(a *Alert) { a.Status = body.Status })
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "alert not found"})
		return
	}
	s.audit(r, "alert.status", a.ID, body.Status)
	writeJSON(w, 200, a)
}

func (s *Server) findAlert(id string) (Alert, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.alerts {
		if a.ID == id {
			return a, true
		}
	}
	return Alert{}, false
}

// setBlocked flips the blocked flag on every alert from ip and persists/broadcasts the change.
func (s *Server) setBlocked(ip string, blocked bool, result string) {
	s.mu.Lock()
	if blocked {
		s.blocklist[ip] = true
	} else {
		delete(s.blocklist, ip)
	}
	s.store.SaveBlock(ip, blocked)
	var changed []Alert
	for i := range s.alerts {
		if s.alerts[i].SrcIP == ip {
			s.alerts[i].Blocked, s.alerts[i].BlockResult = blocked, result
			s.store.SaveAlert(s.alerts[i])
			changed = append(changed, s.alerts[i])
		}
	}
	s.mu.Unlock()
	for _, a := range changed {
		s.hub.Publish("alert_update", a)
	}
}

// handleBlock enforces first, then records. If enforcement fails the address is NOT
// marked blocked, so the analyst sees the failure and can retry.
func (s *Server) handleBlock(w http.ResponseWriter, r *http.Request) { s.blockAction(w, r, "block") }
func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	s.blockAction(w, r, "unblock")
}

func (s *Server) blockAction(w http.ResponseWriter, r *http.Request, action string) {
	a, ok := s.findAlert(r.PathValue("id"))
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "alert not found"})
		return
	}
	ip := net.ParseIP(a.SrcIP)
	if ip == nil {
		writeJSON(w, 400, map[string]string{"error": "alert has no valid source address"})
		return
	}
	if action == "block" && isInternal(ip) && !s.allowInternal {
		writeJSON(w, 409, map[string]string{"error": a.SrcIP + " is an internal address. Blocking it could cut off your own systems; start the core with -allow-internal-block to permit it."})
		return
	}
	result, err := s.blocker.Apply(r.Context(), action, a.SrcIP)
	if err != nil {
		s.audit(r, action+"_failed", a.SrcIP, err.Error())
		writeJSON(w, 502, map[string]string{"error": "Could not " + action + " " + a.SrcIP + ": " + err.Error()})
		return
	}
	s.setBlocked(a.SrcIP, action == "block", result)
	s.audit(r, action, a.SrcIP, result)
	updated, _ := s.findAlert(a.ID)
	writeJSON(w, 200, updated)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	const buckets, width = 30, 10 * time.Second
	now := time.Now()
	type bucket struct {
		T       int64 `json:"t"`
		Events  int   `json:"events"`
		Flagged int   `json:"flagged"`
	}
	tl := make([]bucket, buckets)
	for i := range tl {
		tl[i].T = now.Add(-time.Duration(buckets-1-i) * width).Unix()
	}

	s.mu.Lock()
	for _, e := range s.events {
		age := int(now.Sub(e.Time) / width)
		if age >= 0 && age < buckets {
			b := &tl[buckets-1-age]
			b.Events++
			if e.Score >= 0.6 {
				b.Flagged++
			}
		}
	}
	bySev := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	open := 0
	perIP := map[string]int{}
	for _, a := range s.alerts {
		perIP[a.SrcIP]++
		if a.Status != "resolved" {
			bySev[a.Severity]++
		}
		if a.Status == "open" {
			open++
		}
	}
	type src struct {
		IP      string `json:"ip"`
		Alerts  int    `json:"alerts"`
		Blocked bool   `json:"blocked"`
	}
	top := make([]src, 0, len(perIP))
	for ip, n := range perIP {
		top = append(top, src{ip, n, s.blocklist[ip]})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Alerts > top[j].Alerts })
	if len(top) > 6 {
		top = top[:6]
	}
	out := map[string]any{
		"total_events": s.totalEvents, "total_alerts": len(s.alerts), "open_alerts": open,
		"by_severity": bySev, "blocked_ips": len(s.blocklist), "dropped_blocked": s.droppedBlocked,
		"engine_up": s.engine.up.Load(), "timeline": tl, "top_sources": top,
	}
	s.mu.Unlock()
	writeJSON(w, 200, out)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := s.hub.Subscribe()
	defer s.hub.Unsubscribe(ch)
	_, _ = w.Write([]byte(": connected\n\n"))
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = w.Write(msg)
			fl.Flush()
		case <-ping.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			fl.Flush()
		}
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Expose process liveness only; do not disclose configuration or operational data.
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "kestrel-core"})
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/me", s.handleMe)
	mux.HandleFunc("POST /api/events", s.require("ingest", s.handleIngest))
	mux.HandleFunc("GET /api/events", s.require("read", s.handleEvents))
	mux.HandleFunc("GET /api/alerts", s.require("read", s.handleAlerts))
	mux.HandleFunc("POST /api/alerts/{id}/status", s.require("respond", s.handleStatus))
	mux.HandleFunc("POST /api/alerts/{id}/block", s.require("respond", s.handleBlock))
	mux.HandleFunc("POST /api/alerts/{id}/unblock", s.require("respond", s.handleUnblock))
	mux.HandleFunc("GET /api/stats", s.require("read", s.handleStats))
	mux.HandleFunc("GET /api/stream", s.require("read", s.handleStream))
	mux.HandleFunc("GET /api/tokens", s.require("manage", s.handleTokenList))
	mux.HandleFunc("POST /api/tokens", s.require("manage", s.handleTokenCreate))
	mux.HandleFunc("DELETE /api/tokens/{name}", s.require("manage", s.handleTokenRevoke))
	return s.secure(s.cors(mux))
}

// Restore loads persisted state into memory; call once before serving.
func (s *Server) Restore(snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts, s.events = snap.Alerts, snap.Events
	for ip := range snap.Blocklist {
		s.blocklist[ip] = true
	}
}
