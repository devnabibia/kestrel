package main

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Event mirrors the core's ingest format.
type Event struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Type    string    `json:"type"`
	SrcIP   string    `json:"src_ip"`
	DstIP   string    `json:"dst_ip,omitempty"`
	User    string    `json:"user,omitempty"`
	Host    string    `json:"host,omitempty"`
	Port    int       `json:"port,omitempty"`
	Bytes   int64     `json:"bytes,omitempty"`
	Message string    `json:"message,omitempty"`
}

const maxMessage = 2000

func clip(s string) string {
	if len(s) > maxMessage {
		return s[:maxMessage]
	}
	return s
}

// Parser turns one log line into an event. ok=false means "not interesting"; the line is skipped.
type Parser func(line string, now time.Time) (Event, bool)

var parsers = map[string]Parser{"nginx": parseNginx, "sshd": parseSSHD, "json": parseJSON}

// nginx/Apache "combined" format:
// 203.0.113.5 - - [16/Dec/2026:06:57:22 +0000] "GET /a?id=1 HTTP/1.1" 200 512 "-" "curl/8.0"
var nginxRe = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"`)

func parseNginx(line string, _ time.Time) (Event, bool) {
	m := nginxRe.FindStringSubmatch(line)
	if m == nil || net.ParseIP(m[1]) == nil {
		return Event{}, false
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	if err != nil {
		return Event{}, false
	}
	bytes, _ := strconv.ParseInt(m[6], 10, 64)
	user := ""
	if m[2] != "-" {
		user = m[2]
	}
	// The user agent goes into the message so tool signatures (sqlmap, nikto) can match it.
	return Event{
		Time: t, Source: "web", Type: "request", SrcIP: m[1], User: user, Bytes: bytes,
		Message: clip(fmt.Sprintf("%s %s ua=%s", m[4], m[5], m[8])),
	}, true
}

// sshd lines from /var/log/auth.log, classic or ISO timestamps:
//
//	Dec 16 06:57:22 web1 sshd[812]: Failed password for invalid user admin from 203.0.113.5 port 4242 ssh2
//	2026-12-16T06:57:22.123456+00:00 web1 sshd[812]: Accepted publickey for alice from 10.0.0.4 port 5000 ssh2
//
// Only "Failed ..." and "Accepted ..." are used. sshd also logs "Invalid user ..." for the same
// attempt, and counting both would double every failure.
var sshdRe = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\S+|\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) sshd(?:\[\d+\])?: (Failed|Accepted) (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)

func parseSyslogTime(s string, now time.Time) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05", s, now.Location())
	if err != nil {
		return time.Time{}, false
	}
	t = t.AddDate(now.Year(), 0, 0) // classic syslog has no year
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0) // a December line read in January
	}
	return t, true
}

func parseSSHD(line string, now time.Time) (Event, bool) {
	m := sshdRe.FindStringSubmatch(line)
	if m == nil || net.ParseIP(m[6]) == nil {
		return Event{}, false
	}
	t, ok := parseSyslogTime(m[1], now)
	if !ok {
		return Event{}, false
	}
	typ := "login_failed"
	if m[3] == "Accepted" {
		typ = "login_success"
	}
	port, _ := strconv.Atoi(m[7])
	return Event{
		Time: t, Source: "auth", Type: typ, SrcIP: m[6], User: m[5], Host: m[2], Port: port,
		Message: clip(fmt.Sprintf("sshd %s %s for %s", strings.ToLower(m[3]), m[4], m[5])),
	}, true
}

// JSON lines already in Kestrel's event shape (for custom sources and other shippers).
func parseJSON(line string, _ time.Time) (Event, bool) {
	var e Event
	if json.Unmarshal([]byte(line), &e) != nil || e.Type == "" || net.ParseIP(e.SrcIP) == nil {
		return Event{}, false
	}
	if e.Source == "" {
		e.Source = "json"
	}
	e.Message = clip(e.Message)
	return e, true
}
