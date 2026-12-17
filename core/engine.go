package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"
)

// EngineResult is the Rust engine's verdict on one event.
type EngineResult struct {
	Score   float64  `json:"score"`
	Tags    []string `json:"tags"`
	Reasons []string `json:"reasons"`
}

// EngineClient talks to the Rust detection engine. It fails open: if the engine
// is down, events still flow and the rule-based detectors keep working.
type EngineClient struct {
	url string
	c   *http.Client
	up  atomic.Bool
}

func NewEngineClient(url string) *EngineClient {
	return &EngineClient{url: url, c: &http.Client{Timeout: 500 * time.Millisecond}}
}

func (en *EngineClient) Analyze(e Event) EngineResult {
	body, _ := json.Marshal(map[string]any{
		"src_ip": e.SrcIP, "kind": e.Type, "message": e.Message, "host": e.Host, "bytes": e.Bytes,
	})
	resp, err := en.c.Post(en.url+"/analyze", "application/json", bytes.NewReader(body))
	if err != nil {
		en.up.Store(false)
		return EngineResult{}
	}
	defer resp.Body.Close()
	var r EngineResult
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&r) != nil {
		return EngineResult{}
	}
	en.up.Store(true)
	return r
}
