package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	errBadInput  = errors.New("invalid request")
	errExists    = errors.New("a token with that name already exists")
	errNotFound  = errors.New("no token with that name")
	errLastAdmin = errors.New("that is the last admin token; create another admin token first")
	errSelf      = errors.New("that is the token you are signed in with; sign in with another admin token to revoke it")
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type TokenInfo struct {
	Name     string     `json:"name"`
	Role     string     `json:"role"`
	Created  *time.Time `json:"created,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Expired  bool       `json:"expired"`
	Current  bool       `json:"current"` // the token the caller is using right now
}

// List never exposes hashes.
func (a *Auth) List(current string) []TokenInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	out := make([]TokenInfo, 0, len(a.entries))
	for _, e := range a.entries {
		ti := TokenInfo{Name: e.Name, Role: e.Role, Expires: e.Expires, Current: e.Name == current}
		if !e.Created.IsZero() {
			c := e.Created
			ti.Created = &c
		}
		if lu, ok := a.lastUsed[e.Name]; ok {
			ti.LastUsed = &lu
		}
		ti.Expired = e.Expires != nil && !now.Before(*e.Expires)
		out = append(out, ti)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Create makes a token live immediately (no restart) and persists it. The plaintext is
// returned once and never stored. days=0 means it does not expire.
func (a *Auth) Create(role, name string, days int) (string, TokenEntry, error) {
	if !nameRe.MatchString(name) {
		return "", TokenEntry{}, fmt.Errorf("%w: name must be 1-64 letters, digits, dots, dashes or underscores", errBadInput)
	}
	if _, ok := rolePerms[role]; !ok {
		return "", TokenEntry{}, fmt.Errorf("%w: role must be viewer, analyst, ingest or admin", errBadInput)
	}
	if days < 0 || days > 3650 {
		return "", TokenEntry{}, fmt.Errorf("%w: expiry must be between 0 (never) and 3650 days", errBadInput)
	}
	tok, e, err := NewToken(role, name)
	if err != nil {
		return "", TokenEntry{}, err
	}
	now := time.Now().UTC()
	e.Created = now
	if days > 0 {
		x := now.AddDate(0, 0, days)
		e.Expires = &x
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.entries {
		if x.Name == name {
			return "", TokenEntry{}, errExists
		}
	}
	next := append(append([]TokenEntry{}, a.entries...), e)
	if err := writeEntries(a.path, next); err != nil {
		return "", TokenEntry{}, fmt.Errorf("could not save the auth file: %w", err)
	}
	a.entries = next
	return tok, e, nil
}

// Revoke removes a token and ends every dashboard session that came from it.
func (a *Auth) Revoke(name, actor string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	idx, admins := -1, 0
	for i, e := range a.entries {
		if e.Name == name {
			idx = i
		} else if e.Role == "admin" && (e.Expires == nil || time.Now().Before(*e.Expires)) {
			admins++
		}
	}
	if idx < 0 {
		return errNotFound
	}
	if name == actor {
		return errSelf
	}
	if a.entries[idx].Role == "admin" && admins == 0 {
		return errLastAdmin
	}
	next := append(append([]TokenEntry{}, a.entries[:idx]...), a.entries[idx+1:]...)
	if err := writeEntries(a.path, next); err != nil {
		return fmt.Errorf("could not save the auth file: %w", err)
	}
	a.entries = next
	a.dropSessionsLocked(func(p Principal) bool { return p.Name == name })
	delete(a.lastUsed, name)
	return nil
}

func (a *Auth) dropSessionsLocked(match func(Principal) bool) {
	for k, s := range a.sessions {
		if match(s.p) {
			delete(a.sessions, k)
		}
	}
}

// Reload re-reads the auth file (SIGHUP), so tokens added with the CLI take effect without a
// restart. If the file is invalid the current tokens stay in force.
func (a *Auth) Reload() error {
	if a.path == "" {
		return nil
	}
	entries, err := readEntries(a.path)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = entries
	byName := map[string]TokenEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	a.dropSessionsLocked(func(p Principal) bool { // removed, or its role changed
		e, ok := byName[p.Name]
		return !ok || e.Role != p.Role
	})
	return nil
}

// ---- HTTP ----------------------------------------------------------------------------

func (s *Server) tokenAPIError(w http.ResponseWriter, err error) {
	code := 500
	switch {
	case errors.Is(err, errBadInput):
		code = 400
	case errors.Is(err, errNotFound):
		code = 404
	case errors.Is(err, errExists), errors.Is(err, errLastAdmin), errors.Is(err, errSelf):
		code = 409
	}
	writeJSON(w, code, map[string]string{"error": strings.TrimPrefix(err.Error(), errBadInput.Error()+": ")})
}

func (s *Server) noAuthConfigured(w http.ResponseWriter) bool {
	if s.auth == nil {
		writeJSON(w, 409, map[string]string{"error": "Authentication is not enabled, so there are no tokens to manage. Start the core with -auth-file."})
		return true
	}
	return false
}

func (s *Server) handleTokenList(w http.ResponseWriter, r *http.Request) {
	if s.noAuthConfigured(w) {
		return
	}
	writeJSON(w, 200, s.auth.List(principalOf(r).Name))
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	if s.noAuthConfigured(w) {
		return
	}
	var body struct {
		Name          string `json:"name"`
		Role          string `json:"role"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid JSON"})
		return
	}
	tok, e, err := s.auth.Create(body.Role, strings.TrimSpace(body.Name), body.ExpiresInDays)
	if err != nil {
		s.tokenAPIError(w, err)
		return
	}
	s.audit(r, "token.create", e.Name, "role="+e.Role)
	writeJSON(w, 201, map[string]any{"token": tok, "name": e.Name, "role": e.Role, "expires": e.Expires})
}

func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	if s.noAuthConfigured(w) {
		return
	}
	name := r.PathValue("name")
	if err := s.auth.Revoke(name, principalOf(r).Name); err != nil {
		s.tokenAPIError(w, err)
		return
	}
	s.audit(r, "token.revoke", name, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}
