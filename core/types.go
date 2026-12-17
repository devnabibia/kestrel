package main

import "time"

// Event is one normalised log record from any source (auth, web, dns, firewall, netflow).
type Event struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Type    string    `json:"type"` // login_failed, login_success, request, conn, dns_query, transfer
	SrcIP   string    `json:"src_ip"`
	DstIP   string    `json:"dst_ip,omitempty"`
	User    string    `json:"user,omitempty"`
	Host    string    `json:"host,omitempty"`
	Port    int       `json:"port,omitempty"`
	Bytes   int64     `json:"bytes,omitempty"`
	Message string    `json:"message,omitempty"`

	Score   float64  `json:"score"`
	Tags    []string `json:"tags,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
}

type Alert struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Rule        string    `json:"rule"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"` // critical, high, medium, low
	MITRE       string    `json:"mitre,omitempty"`
	SrcIP       string    `json:"src_ip"`
	User        string    `json:"user,omitempty"`
	Detail      string    `json:"detail"`
	Status      string    `json:"status"` // open, acknowledged, resolved
	Blocked     bool      `json:"blocked"`
	BlockResult string    `json:"block_result,omitempty"`
	EventIDs    []string  `json:"event_ids"`
}
