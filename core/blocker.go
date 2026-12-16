package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// Blocker enforces blocks outside Sentinel. Two mechanisms, either or both:
//
//	webhook  POST {"action":"block"|"unblock","ip":"...","source":"sentinel"} to a URL
//	command  a template run WITHOUT a shell, e.g. "iptables -I INPUT -s {ip} -j DROP"
//
// Only a parsed, validated IP address is ever substituted into a command.
type Blocker struct {
	Webhook    string
	BlockCmd   string
	UnblockCmd string
	client     *http.Client
}

func NewBlocker(webhook, blockCmd, unblockCmd string) *Blocker {
	return &Blocker{Webhook: webhook, BlockCmd: blockCmd, UnblockCmd: unblockCmd, client: &http.Client{Timeout: 5 * time.Second}}
}

func (b *Blocker) Enabled() bool {
	return b != nil && (b.Webhook != "" || b.BlockCmd != "")
}

// isInternal reports addresses that should never be blocked by accident.
func isInternal(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
}

func (b *Blocker) runCmd(ctx context.Context, tmpl, ip string) error {
	fields := strings.Fields(tmpl)
	if len(fields) == 0 {
		return nil
	}
	for i := range fields {
		fields[i] = strings.ReplaceAll(fields[i], "{ip}", ip)
	}
	if out, err := exec.CommandContext(ctx, fields[0], fields[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("command failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply enforces action ("block" or "unblock") and returns a human-readable result.
func (b *Blocker) Apply(ctx context.Context, action, ip string) (string, error) {
	if parsed := net.ParseIP(ip); parsed == nil {
		return "", errors.New("invalid IP address")
	}
	if !b.Enabled() {
		return "recorded only: no enforcement configured", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var done []string
	if b.Webhook != "" {
		body, _ := json.Marshal(map[string]string{"action": action, "ip": ip, "source": "sentinel"})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.Webhook, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := b.client.Do(req)
		if err != nil {
			return "", fmt.Errorf("webhook failed: %w", err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return "", fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		}
		done = append(done, "webhook")
	}
	tmpl := b.BlockCmd
	if action == "unblock" {
		tmpl = b.UnblockCmd
	}
	if tmpl != "" {
		if err := b.runCmd(ctx, tmpl, ip); err != nil {
			return "", err
		}
		done = append(done, "command")
	}
	if len(done) == 0 {
		return "recorded only: no " + action + " enforcement configured", nil
	}
	return "enforced via " + strings.Join(done, " + "), nil
}
