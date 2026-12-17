// kestrel-shipper tails log files, turns lines into Kestrel events and sends them
// to the core with an ingest token.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type fileFlags []string

func (f *fileFlags) String() string     { return strings.Join(*f, ",") }
func (f *fileFlags) Set(v string) error { *f = append(*f, v); return nil }

func main() {
	var files fileFlags
	flag.Var(&files, "file", "log to follow as path:format (nginx, sshd or json); repeatable")
	url := flag.String("url", "http://127.0.0.1:8080", "Kestrel core URL")
	tokenFile := flag.String("token-file", "", "file containing the ingest token (or set KESTREL_TOKEN)")
	statePath := flag.String("state", "kestrel-shipper.state.json", "where to remember file positions")
	fromStart := flag.Bool("from-start", false, "on the first run, read existing log content instead of only new lines")
	dry := flag.Bool("dry-run", false, "print parsed events as JSON instead of sending them; saves no state")
	flag.Parse()

	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "usage: kestrel-shipper -file /var/log/nginx/access.log:nginx -file /var/log/auth.log:sshd")
		os.Exit(2)
	}
	token := os.Getenv("KESTREL_TOKEN") // env, not a flag, so it doesn't show up in `ps`
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			log.Fatalf("cannot read token file: %v", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" && !*dry {
		log.Fatal("no token: set KESTREL_TOKEN or pass -token-file (create one with: kestrel-core token auth.json ingest <name>)")
	}

	state, err := LoadState(*statePath)
	if *dry {
		state, err = LoadState("")
	}
	if err != nil {
		log.Fatalf("cannot read state file: %v", err)
	}

	type source struct {
		t     *Tailer
		parse Parser
	}
	var sources []source
	for _, spec := range files {
		i := strings.LastIndex(spec, ":") // last colon, so Windows drive letters work
		if i <= 0 {
			log.Fatalf("bad -file %q: expected path:format", spec)
		}
		path, format := spec[:i], spec[i+1:]
		p, ok := parsers[format]
		if !ok {
			log.Fatalf("unknown format %q for %s (use nginx, sshd or json)", format, path)
		}
		saved, has := state.Get(path)
		sources = append(sources, source{NewTailer(path, *fromStart || *dry, saved, has), p})
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	sender := NewSender(*url, token, *dry, state)
	in := make(chan item, 4096)

	errc := make(chan error, 1)
	go func() { errc <- sender.Run(ctx, cancel, in) }()

	var wg sync.WaitGroup
	for _, src := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer src.t.Close()
			emit := func(l Line) {
				var it item
				it.line = l
				if ev, ok := src.parse(l.Text, time.Now()); ok {
					it.ev = &ev
				}
				select {
				case in <- it: // blocks when the server is slow: backpressure, not unbounded memory
				case <-ctx.Done():
				}
			}
			tk := time.NewTicker(500 * time.Millisecond)
			defer tk.Stop()
			for {
				if err := src.t.Poll(emit); err != nil {
					log.Printf("%s: %v", src.t.Path, err)
				}
				select {
				case <-tk.C:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	log.Printf("following %d file(s), sending to %s", len(sources), *url)

	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				log.Printf("lines=%d sent=%d skipped=%d retries=%d", sender.lines.Load(), sender.sent.Load(), sender.skipped.Load(), sender.retries.Load())
			case <-ctx.Done():
				return
			}
		}
	}()

	<-ctx.Done()
	wg.Wait()
	close(in)
	if err := <-errc; err != nil {
		os.Exit(1)
	}
	log.Printf("stopped. lines=%d sent=%d skipped=%d", sender.lines.Load(), sender.sent.Load(), sender.skipped.Load())
}
