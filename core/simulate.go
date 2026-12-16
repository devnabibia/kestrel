package main

import (
	"fmt"
	"math/rand"
	"strings"
	"time"
)

// simulate generates realistic background traffic and, every ~20s, one attack scenario.
// It lets the whole system be demonstrated without real log sources.
func (s *Server) simulate() {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	hosts := []string{"10.0.1.11", "10.0.1.12", "10.0.1.23", "10.0.2.7", "10.0.2.9", "10.0.3.4"}
	users := []string{"alice", "bob", "carol", "dmitri", "elena", "farid", "grace", "hiro"}
	domains := []string{"www.example.com", "api.github.com", "updates.microsoft.com", "cdn.jsdelivr.net", "mail.corp.local"}
	paths := []string{"/", "/index.html", "/products?id=42", "/login", "/static/app.js", "/api/v1/orders"}
	pick := func(l []string) string { return l[r.Intn(len(l))] }

	// Warm up per-host volume baselines (the engine needs ~10 samples before it flags spikes).
	for _, h := range hosts {
		for i := 0; i < 15; i++ {
			s.ingest(Event{Source: "netflow", Type: "transfer", SrcIP: h, Bytes: int64(120_000 + r.Intn(300_000))})
		}
	}

	go func() {
		time.Sleep(8 * time.Second)
		scenarios := []func(*rand.Rand){s.bruteForce(hosts, users), s.exfil(hosts), s.sqlInjection(), s.portScan(), s.dnsTunnel(hosts), s.passwordSpray(users), s.webShell()}
		for i := 0; ; i++ {
			scenarios[i%len(scenarios)](r)
			time.Sleep(time.Duration(15+r.Intn(10)) * time.Second)
		}
	}()

	for range time.Tick(300 * time.Millisecond) {
		h := pick(hosts)
		switch r.Intn(10) {
		case 0, 1:
			s.ingest(Event{Source: "auth", Type: "login_success", SrcIP: h, User: pick(users), Message: "session opened"})
		case 2:
			if r.Intn(8) == 0 { // occasional typo: realistic noise that must NOT trip the rules
				s.ingest(Event{Source: "auth", Type: "login_failed", SrcIP: h, User: pick(users), Message: "bad password (typo)"})
			}
		case 3, 4, 5:
			s.ingest(Event{Source: "web", Type: "request", SrcIP: h, Message: "GET " + pick(paths) + " HTTP/1.1 200"})
		case 6, 7:
			s.ingest(Event{Source: "dns", Type: "dns_query", SrcIP: h, Host: pick(domains)})
		case 8:
			s.ingest(Event{Source: "netflow", Type: "transfer", SrcIP: h, Bytes: int64(120_000 + r.Intn(300_000))})
		default:
			s.ingest(Event{Source: "firewall", Type: "conn", SrcIP: h, Port: []int{80, 443, 22, 53}[r.Intn(4)]})
		}
	}
}

func attacker(r *rand.Rand) string { return fmt.Sprintf("203.0.113.%d", 10+r.Intn(200)) }
func pause()                       { time.Sleep(120 * time.Millisecond) }

func (s *Server) bruteForce(_ []string, _ []string) func(*rand.Rand) {
	return func(r *rand.Rand) {
		ip := attacker(r)
		for i := 0; i < 7; i++ {
			s.ingest(Event{Source: "auth", Type: "login_failed", SrcIP: ip, User: "admin", Message: "invalid password"})
			pause()
		}
		s.ingest(Event{Source: "auth", Type: "login_success", SrcIP: ip, User: "admin", Message: "session opened"})
	}
}

func (s *Server) passwordSpray(users []string) func(*rand.Rand) {
	return func(r *rand.Rand) {
		ip := attacker(r)
		for _, u := range users[:6] {
			s.ingest(Event{Source: "auth", Type: "login_failed", SrcIP: ip, User: u, Message: "invalid password"})
			pause()
		}
	}
}

func (s *Server) sqlInjection() func(*rand.Rand) {
	return func(r *rand.Rand) {
		s.ingest(Event{Source: "web", Type: "request", SrcIP: attacker(r),
			Message: "GET /products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1 500"})
	}
}

func (s *Server) webShell() func(*rand.Rand) {
	return func(r *rand.Rand) {
		s.ingest(Event{Source: "web", Type: "request", SrcIP: attacker(r), Message: "POST /uploads/cmd.php?cmd=whoami HTTP/1.1 200"})
	}
}

func (s *Server) portScan() func(*rand.Rand) {
	return func(r *rand.Rand) {
		ip := attacker(r)
		for p := 20; p < 36; p++ {
			s.ingest(Event{Source: "firewall", Type: "conn", SrcIP: ip, DstIP: "10.0.1.1", Port: p, Message: "SYN dropped"})
			time.Sleep(40 * time.Millisecond)
		}
	}
}

func (s *Server) dnsTunnel(hosts []string) func(*rand.Rand) {
	return func(r *rand.Rand) {
		const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
		var sb strings.Builder
		for i := 0; i < 44; i++ {
			sb.WriteByte(alphabet[r.Intn(len(alphabet))])
		}
		s.ingest(Event{Source: "dns", Type: "dns_query", SrcIP: hosts[r.Intn(len(hosts))], Host: sb.String() + ".exfil-cdn.net"})
	}
}

func (s *Server) exfil(hosts []string) func(*rand.Rand) {
	return func(r *rand.Rand) {
		s.ingest(Event{Source: "netflow", Type: "transfer", SrcIP: hosts[r.Intn(len(hosts))], DstIP: "198.51.100.77", Bytes: 480_000_000})
	}
}
