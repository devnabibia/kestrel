package main

import (
	"encoding/json"
	"os"
	"sync"
)

type fileState struct {
	Offset int64  `json:"offset"`
	ID     uint64 `json:"id"`
}

// State remembers the committed position in each file across restarts.
type State struct {
	mu   sync.Mutex
	path string // "" = in-memory only
	m    map[string]fileState
}

func LoadState(path string) (*State, error) {
	s := &State{path: path, m: map[string]fileState{}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.m); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *State) Get(p string) (fileState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[p]
	return v, ok
}

func (s *State) Set(p string, v fileState) {
	s.mu.Lock()
	s.m[p] = v
	s.mu.Unlock()
}

func (s *State) Save() error {
	if s.path == "" {
		return nil
	}
	s.mu.Lock()
	b, _ := json.MarshalIndent(s.m, "", "  ")
	s.mu.Unlock()
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
