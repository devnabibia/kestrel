package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func tokenCommand(args []string) {
	if len(args) != 3 {
		log.Fatal("usage: sentinel-core token <auth-file> <viewer|analyst|ingest|admin> <name>")
	}
	tok, entry, err := NewToken(args[1], args[2])
	if err != nil {
		log.Fatal(err)
	}
	if err := AppendToken(args[0], entry); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "added %q (%s) to %s\nToken below is shown once; only its hash is stored:\n", entry.Name, entry.Role, args[0])
	fmt.Println(tok) // stdout, bare: safe to capture with $(...)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "token" {
		tokenCommand(os.Args[2:])
		return
	}
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	authFile := flag.String("auth-file", "", "JSON file of hashed API tokens (create with: sentinel-core token)")
	insecure := flag.Bool("insecure-no-auth", false, "allow running WITHOUT authentication on a non-loopback address")
	corsOrigin := flag.String("cors-origin", "", "exact origin allowed to call the API cross-site (default: none)")
	engine := flag.String("engine", "http://127.0.0.1:7070", "Rust detection engine URL")
	sim := flag.Bool("simulate", false, "generate demo traffic and attack scenarios")
	data := flag.String("data", "", "directory for persistent state (empty = in-memory only)")
	hook := flag.String("block-webhook", "", "URL that receives POST {action, ip} when an address is blocked or unblocked")
	blockCmd := flag.String("block-cmd", "", "command template run (no shell) to block, e.g. \"iptables -I INPUT -s {ip} -j DROP\"")
	unblockCmd := flag.String("unblock-cmd", "", "command template run (no shell) to unblock, e.g. \"iptables -D INPUT -s {ip} -j DROP\"")
	allowInternal := flag.Bool("allow-internal-block", false, "permit blocking private/loopback addresses")
	flag.Parse()

	s := NewServer(*engine)
	s.corsOrigin = *corsOrigin
	if *authFile != "" {
		a, err := LoadAuth(*authFile)
		if err != nil {
			log.Fatalf("cannot load auth file: %v", err)
		}
		s.auth = a
		log.Printf("authentication enabled (%d tokens)", len(a.entries))
	} else if !isLoopbackAddr(*addr) && !*insecure {
		log.Fatalf("refusing to listen on %s without authentication.\n"+
			"  create a token:  sentinel-core token auth.json admin alice\n"+
			"  then run with:   -auth-file auth.json\n"+
			"  (or bind to 127.0.0.1, or pass -insecure-no-auth if another layer protects the API)", *addr)
	} else if !isLoopbackAddr(*addr) {
		log.Println("WARNING: running without authentication on a network address")
	}
	s.blocker = NewBlocker(*hook, *blockCmd, *unblockCmd)
	s.allowInternal = *allowInternal
	if *data != "" {
		st, snap, err := OpenStore(*data)
		if err != nil {
			log.Fatalf("cannot open data dir: %v", err)
		}
		s.store = st
		s.Restore(snap)
		log.Printf("restored %d alerts, %d flagged events, %d blocked addresses from %s",
			len(snap.Alerts), len(snap.Events), len(snap.Blocklist), *data)
	}
	if *sim {
		go s.simulate()
		log.Println("simulator enabled")
	}

	srv := &http.Server{Addr: *addr, Handler: s.Routes()}
	go func() {
		log.Printf("sentinel-core listening on %s (engine: %s, enforcement: %v)", *addr, *engine, s.blocker.Enabled())
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	s.store.Close()
}
