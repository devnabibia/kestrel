package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

type item struct {
	line Line
	ev   *Event // nil = line skipped, but its offset still advances
}

type Sender struct {
	URL, Token string
	DryRun     bool
	State      *State
	client     *http.Client

	lines, sent, skipped, retries atomic.Int64
}

func NewSender(url, token string, dry bool, st *State) *Sender {
	return &Sender{URL: url, Token: token, DryRun: dry, State: st, client: &http.Client{Timeout: 15 * time.Second}}
}

var errFatal = errors.New("fatal")

// try posts once. It returns (retry, error): retry=false with an error means give up on this batch.
func (s *Sender) try(ctx context.Context, body []byte) (retry bool, err error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.URL+"/api/events", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err := s.client.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	switch {
	case resp.StatusCode/100 == 2:
		return false, nil
	case resp.StatusCode == 401:
		return false, fmt.Errorf("%w: Kestrel did not recognise the token (HTTP 401). It may be mistyped, revoked or expired. If you added it with the CLI, send the core SIGHUP to reload", errFatal)
	case resp.StatusCode == 403:
		return false, fmt.Errorf("%w: this token's role may not send events (HTTP 403). Create one with the ingest role: %s", errFatal, bytes.TrimSpace(msg))
	case resp.StatusCode == 400 || resp.StatusCode == 413:
		// Retrying a malformed batch can never succeed, and would block everything behind it.
		log.Printf("dropping a batch the server rejected (HTTP %d): %s", resp.StatusCode, bytes.TrimSpace(msg))
		return false, nil
	default:
		return true, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
}

func (s *Sender) post(ctx context.Context, batch []Event) error {
	body, _ := json.Marshal(batch)
	delay := time.Second
	for {
		retry, err := s.try(ctx, body)
		if err == nil {
			s.sent.Add(int64(len(batch)))
			return nil
		}
		if !retry {
			return err
		}
		s.retries.Add(1)
		log.Printf("send failed (%v); retrying in %s", err, delay)
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
		if delay *= 2; delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
}

// Run batches events and commits file offsets only after the server accepted them.
func (s *Sender) Run(ctx context.Context, cancel context.CancelFunc, in <-chan item) error {
	var batch []Event
	commits := map[string]fileState{}

	flush := func(c context.Context) error {
		if len(batch) == 0 && len(commits) == 0 {
			return nil
		}
		if len(batch) > 0 {
			if s.DryRun {
				enc := json.NewEncoder(os.Stdout)
				for _, e := range batch {
					_ = enc.Encode(e)
				}
			} else if err := s.post(c, batch); err != nil {
				return err
			}
		}
		if !s.DryRun {
			for p, v := range commits {
				s.State.Set(p, v)
			}
			if err := s.State.Save(); err != nil {
				log.Printf("could not save state: %v", err)
			}
		}
		batch, commits = batch[:0], map[string]fileState{}
		return nil
	}
	handle := func(c context.Context) error {
		err := flush(c)
		if errors.Is(err, errFatal) {
			log.Printf("%v", err)
			cancel()
			return err
		}
		return nil // transient or cancelled: keep the batch, try again on the next tick
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case it, ok := <-in:
			if !ok {
				fctx, done := context.WithTimeout(context.Background(), 10*time.Second)
				defer done()
				if err := flush(fctx); err != nil {
					log.Printf("final flush failed; unsent events will be re-read on next start: %v", err)
					if errors.Is(err, errFatal) {
						return err
					}
				}
				return nil
			}
			s.lines.Add(1)
			commits[it.line.Path] = fileState{Offset: it.line.End, ID: it.line.ID}
			if it.ev == nil {
				s.skipped.Add(1)
				continue
			}
			batch = append(batch, *it.ev)
			if len(batch) >= 200 {
				if err := handle(ctx); err != nil {
					return err
				}
			}
		case <-tick.C:
			if err := handle(ctx); err != nil {
				return err
			}
		}
	}
}
