package main

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

const maxStoredEvents = 2000

// Store persists state as append-only JSON lines. It is deliberately simple:
// no dependencies, human-readable, safe to tail or grep, and compacted on startup.
//
//	alerts.jsonl    one record per alert change; the last record for an id wins
//	events.jsonl    events the engine flagged (score >= 0.6), kept as alert evidence
//	blocklist.jsonl {"ip":..., "blocked":true|false}; the last record per ip wins
type Store struct {
	mu                   sync.Mutex
	alerts, events, blks *os.File
	audit                *os.File
}

type Snapshot struct {
	Alerts    []Alert
	Events    []Event
	Blocklist map[string]bool
}

type blockRec struct {
	IP      string `json:"ip"`
	Blocked bool   `json:"blocked"`
}

// readLines decodes every well-formed line; a torn final line from a crash is skipped.
func readLines[T any](path string) []T {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var v T
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func rewrite[T any](path string, items []T) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, it := range items {
		b, _ := json.Marshal(it)
		w.Write(b)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// OpenStore loads the previous snapshot, compacts the files, then opens them for appending.
func OpenStore(dir string) (*Store, Snapshot, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, Snapshot{}, err
	}
	ap, ep, bp := filepath.Join(dir, "alerts.jsonl"), filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "blocklist.jsonl")

	// Alerts: latest version of each id, in order of first appearance, newest maxAlerts kept.
	var order []string
	latest := map[string]Alert{}
	for _, a := range readLines[Alert](ap) {
		if _, seen := latest[a.ID]; !seen {
			order = append(order, a.ID)
		}
		latest[a.ID] = a
	}
	if len(order) > maxAlerts {
		order = order[len(order)-maxAlerts:]
	}
	snap := Snapshot{Blocklist: map[string]bool{}}
	for _, id := range order {
		snap.Alerts = append(snap.Alerts, latest[id])
	}

	snap.Events = readLines[Event](ep)
	sort.SliceStable(snap.Events, func(i, j int) bool { return snap.Events[i].Time.Before(snap.Events[j].Time) })
	if len(snap.Events) > maxStoredEvents {
		snap.Events = snap.Events[len(snap.Events)-maxStoredEvents:]
	}

	for _, r := range readLines[blockRec](bp) {
		if r.Blocked {
			snap.Blocklist[r.IP] = true
		} else {
			delete(snap.Blocklist, r.IP)
		}
	}
	var blocks []blockRec
	for ip := range snap.Blocklist {
		blocks = append(blocks, blockRec{ip, true})
	}

	for path, err := range map[string]error{
		ap: rewrite(ap, snap.Alerts), ep: rewrite(ep, snap.Events), bp: rewrite(bp, blocks),
	} {
		if err != nil {
			return nil, snap, err
		}
		_ = path
	}

	open := func(p string) (*os.File, error) { return os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640) }
	st := &Store{}
	var err error
	if st.alerts, err = open(ap); err != nil {
		return nil, snap, err
	}
	if st.events, err = open(ep); err != nil {
		return nil, snap, err
	}
	if st.blks, err = open(bp); err != nil {
		return nil, snap, err
	}
	// The audit log is append-only and never compacted or trimmed.
	if st.audit, err = open(filepath.Join(dir, "audit.jsonl")); err != nil {
		return nil, snap, err
	}
	return st, snap, nil
}

func (st *Store) append(f *os.File, v any) {
	if st == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, err := f.Write(append(b, '\n')); err != nil {
		log.Printf("store write failed: %v", err)
	}
}

func (st *Store) SaveAlert(a Alert) {
	if st != nil {
		st.append(st.alerts, a)
	}
}
func (st *Store) SaveEvent(e Event) {
	if st != nil {
		st.append(st.events, e)
	}
}
func (st *Store) SaveBlock(ip string, blocked bool) {
	if st != nil {
		st.append(st.blks, blockRec{ip, blocked})
	}
}

func (st *Store) SaveAudit(v any) {
	if st != nil {
		st.append(st.audit, v)
	}
}

func (st *Store) Close() {
	if st == nil {
		return
	}
	for _, f := range []*os.File{st.alerts, st.events, st.blks, st.audit} {
		_ = f.Sync()
		_ = f.Close()
	}
}
