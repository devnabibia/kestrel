package main

import (
	"fmt"
	"strconv"
	"time"
)

type wentry struct {
	t time.Time
	v string
}

// window is a per-key sliding window used by the correlation rules.
type window struct{ m map[string][]wentry }

func newWindow() *window { return &window{m: map[string][]wentry{}} }

func prune(l []wentry, now time.Time, span time.Duration) []wentry {
	i := 0
	for i < len(l) && now.Sub(l[i].t) > span {
		i++
	}
	return l[i:]
}

func distinct(l []wentry) int {
	seen := map[string]struct{}{}
	for _, e := range l {
		seen[e.v] = struct{}{}
	}
	return len(seen)
}

// add records a value for key and returns (total entries, distinct values) in the window.
func (w *window) add(key, val string, now time.Time, span time.Duration) (int, int) {
	l := append(prune(w.m[key], now, span), wentry{now, val})
	w.m[key] = l
	if len(w.m) > 5000 { // sweep idle keys so memory stays bounded
		for k, v := range w.m {
			if len(prune(v, now, span)) == 0 {
				delete(w.m, k)
			}
		}
	}
	return len(l), distinct(l)
}

func (w *window) count(key string, now time.Time, span time.Duration) int {
	return len(prune(w.m[key], now, span))
}

func severityFor(score float64) string {
	switch {
	case score >= 0.9:
		return "critical"
	case score >= 0.75:
		return "high"
	default:
		return "medium"
	}
}

var engineMeta = map[string]struct{ title, mitre string }{
	"sqli":       {"SQL injection attempt", "T1190"},
	"xss":        {"Cross-site scripting attempt", "T1190"},
	"traversal":  {"Path traversal attempt", "T1083"},
	"cmdi":       {"Command injection / reverse shell", "T1059"},
	"webshell":   {"Web shell activity", "T1505.003"},
	"scanner":    {"Attack tool detected", "T1595"},
	"dga":        {"Algorithmically generated domain", "T1568.002"},
	"dns_tunnel": {"Possible DNS tunnelling", "T1071.004"},
	"exfil":      {"Anomalous outbound data volume", "T1048"},
}

// raise creates an alert unless the same rule fired for the same source recently.
// Caller must hold s.mu.
func (s *Server) raise(e Event, rule, title, sev, mitre, detail string) *Alert {
	key := rule + "|" + e.SrcIP
	if t, ok := s.cooldown[key]; ok && e.Time.Sub(t) < 60*time.Second {
		return nil
	}
	s.cooldown[key] = e.Time
	a := Alert{
		ID: newID(), Time: e.Time, Rule: rule, Title: title, Severity: sev, MITRE: mitre,
		SrcIP: e.SrcIP, User: e.User, Detail: detail, Status: "open", EventIDs: []string{e.ID},
	}
	s.store.SaveAlert(a)
	s.alerts = append(s.alerts, a)
	if len(s.alerts) > maxAlerts {
		s.alerts = s.alerts[len(s.alerts)-maxAlerts:]
	}
	return &a
}

// detect runs the correlation rules and turns engine findings into alerts.
// Caller must hold s.mu.
func (s *Server) detect(e Event) []*Alert {
	var out []*Alert
	add := func(a *Alert) {
		if a != nil {
			out = append(out, a)
		}
	}
	switch e.Type {
	case "login_failed":
		n, users := s.fails.add(e.SrcIP, e.User, e.Time, 60*time.Second)
		if users >= 5 {
			add(s.raise(e, "password_spray", "Password spraying", "high", "T1110.003",
				fmt.Sprintf("%d failed logins across %d accounts in 60s", n, users)))
		} else if n >= 5 {
			add(s.raise(e, "brute_force", "Brute-force login attempt", "high", "T1110",
				fmt.Sprintf("%d failed logins for %q in 60s", n, e.User)))
		}
	case "login_success":
		if n := s.fails.count(e.SrcIP, e.Time, 120*time.Second); n >= 5 {
			add(s.raise(e, "compromised_login", "Successful login after repeated failures", "critical", "T1078",
				fmt.Sprintf("%q logged in after %d recent failures from the same address", e.User, n)))
		}
	case "conn":
		if _, ports := s.ports.add(e.SrcIP, strconv.Itoa(e.Port), e.Time, 30*time.Second); ports >= 12 {
			add(s.raise(e, "port_scan", "Port scan", "medium", "T1046",
				fmt.Sprintf("%d distinct ports probed in 30s", ports)))
		}
	}
	if e.Score >= 0.6 && len(e.Tags) > 0 {
		tag := e.Tags[0]
		meta, ok := engineMeta[tag]
		if !ok {
			meta.title, meta.mitre = "Engine finding: "+tag, ""
		}
		detail := e.Message
		if len(e.Reasons) > 0 {
			detail = e.Reasons[0]
		}
		add(s.raise(e, "engine."+tag, meta.title, severityFor(e.Score), meta.mitre, detail))
	}
	return out
}
