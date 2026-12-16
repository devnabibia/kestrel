# Sentinel

A small security monitoring and threat-detection system. Events come in, get scored,
get correlated into alerts, and show up live on a dashboard where an analyst can respond.

```
 log sources ──POST /api/events──▶  Go core  ──POST /analyze──▶  Rust engine
 (or -simulate)                     │  ▲                         signatures, entropy,
                                    │  └──── score + tags ───────  volume baselines
                                    │
                       correlation rules ─▶ alerts ──SSE /api/stream──▶ React dashboard
                                                     ◀── acknowledge / resolve / block ──
```

| Service | Language | Job |
|---|---|---|
| `engine/` | Rust | Per-event analysis: attack signatures (URL-decoded), DNS entropy for DGA/tunnelling, per-host EWMA volume baselines for exfiltration |
| `core/` | Go | Ingestion API, sliding-window correlation rules, alert lifecycle, IP blocklist, live SSE stream, traffic simulator |
| `web/` | React + TypeScript | Live dashboard: volume timeline, alert queue, alert detail and response actions, event tail |

## Run it

Needs Go 1.22+, Rust (cargo), Node 18+.

```bash
./run.sh            # then open http://localhost:5173
```

Or one service at a time:

```bash
cd engine && cargo run --release              # :7070
cd core   && go run . -simulate -data ./data  # :8080, local only, no auth (drop -simulate for real traffic)
cd web    && npm install && npm run dev       # :5173, proxies /api to :8080
```

The simulator produces background traffic plus one attack roughly every 20 seconds
(brute force, password spray, port scan, SQL injection, web shell, DNS tunnelling, exfiltration).

## Authentication

Sentinel refuses to listen on a network address without authentication. The default bind is
`127.0.0.1:8080`, where it runs open for local development; anything else needs `-auth-file`.

```bash
cd core
go build -o sentinel-core .
./sentinel-core token auth.json admin alice      # prints the token once; only its SHA-256 is saved
./sentinel-core token auth.json viewer vera
./sentinel-core token auth.json ingest nginx-01  # for a log shipper
./sentinel-core -addr :8080 -auth-file auth.json -data ./data
```

Open the dashboard and sign in with a token. Log shippers send it as a header:

```bash
curl -XPOST https://sentinel.example/api/events -H "Authorization: Bearer $INGEST_TOKEN" -d '{...}'
```

| Role | Can do |
|---|---|
| `viewer` | read alerts, events, stats and the live stream |
| `analyst` | everything a viewer can, plus acknowledge, resolve, block and unblock |
| `ingest` | send events and nothing else (cannot read data or sign in to the dashboard) |
| `admin` | all of the above |

How it is protected:

- Tokens are random 256-bit values; the file stores only hashes (mode 600) and lookups are constant-time.
- Dashboard sign-in sets an `HttpOnly`, `SameSite=Strict` session cookie (12 hours), and it is marked `Secure` when served over HTTPS.
- Cookie-authenticated writes also require an `X-Requested-With` header that other websites cannot send (CSRF defence). Bearer tokens are exempt.
- After 8 failed attempts in a minute, a source address is locked out (HTTP 429), even for the right token.
- CORS is off. Set `-cors-origin https://your-ui.example` only if the UI is served from another origin.
- Every login, failed login, status change, block and unblock is written to `audit.jsonl` (when `-data` is set) and to the log, with who, from where, and what.

**Put TLS in front of it.** Tokens and cookies cross the network, so terminate HTTPS at a reverse proxy
(nginx, Caddy, a cloud load balancer) and forward `X-Forwarded-Proto: https`. Sentinel does not use
`X-Forwarded-For` for lockouts, because clients can forge it; behind a proxy all users share the proxy's address,
so a lockout affects them together. Revoke a token by deleting its entry and restarting.

## Detections

| Rule | Where | Trigger | MITRE |
|---|---|---|---|
| `brute_force` | Go | 5+ failed logins from one address in 60s | T1110 |
| `password_spray` | Go | failures across 5+ accounts from one address in 60s | T1110.003 |
| `compromised_login` | Go | successful login after 5+ failures in 120s | T1078 |
| `port_scan` | Go | 12+ distinct ports from one address in 30s | T1046 |
| `engine.sqli/xss/traversal/cmdi/webshell/scanner` | Rust | signature match in request text, after double URL-decoding | T1190, T1059, T1505.003 |
| `engine.dga` / `engine.dns_tunnel` | Rust | high-entropy or 40+ char DNS subdomain | T1568.002, T1071.004 |
| `engine.exfil` | Rust | transfer more than 4 sigma above the host's baseline and over 1 MB | T1048 |

Alerts for the same rule and source are de-duplicated for 60 seconds.

## Sending your own events

```bash
curl -XPOST localhost:8080/api/events -d '[
  {"source":"auth","type":"login_failed","src_ip":"198.51.100.4","user":"root"},
  {"source":"web","type":"request","src_ip":"198.51.100.4","message":"GET /?id=1 union select 1"}
]'
```

Event types: `login_failed`, `login_success`, `request`, `conn` (with `port`),
`dns_query` (with `host`), `transfer` (with `bytes`). Shipping from real logs means writing
a small parser per source that maps lines to this shape.

## API

| Method | Path | |
|---|---|---|
| POST | `/api/events` | ingest one event or an array |
| GET | `/api/events?limit=` | recent events, newest first |
| POST | `/api/login`, `/api/logout` | dashboard session; `GET /api/me` reports who you are |
| GET | `/api/alerts` | all alerts, newest first |
| POST | `/api/alerts/{id}/status` | `{"status":"open"\|"acknowledged"\|"resolved"}` |
| POST | `/api/alerts/{id}/block` | enforce the block (if configured), then add the source to the blocklist; later events from it are dropped |
| POST | `/api/alerts/{id}/unblock` | undo a block the same way |
| GET | `/api/stats` | counters, 5-minute timeline, top sources |
| GET | `/api/stream` | SSE: `event`, `alert`, `alert_update` |

## Tests

```bash
cd engine && cargo test     # signatures, entropy, baseline spike
cd core   && go test ./...  # rules, persistence, enforcement, roles, sessions, CSRF, lockout, token file
cd web    && npm run build  # typecheck + bundle
```

## Persistence

Start the core with `-data ./data` and state survives restarts. It is plain JSON lines, so you can
`grep` or `tail -f` it:

| File | Holds |
|---|---|
| `alerts.jsonl` | every alert change; the latest record per alert wins |
| `events.jsonl` | events the engine flagged (score 0.6+), kept as alert evidence |
| `blocklist.jsonl` | blocked and unblocked addresses |

Files are compacted on every start, the newest 1,000 alerts and 2,000 flagged events are kept, and a
half-written last line from a crash is skipped. Routine, unflagged events are not stored: they stay in
the in-memory ring buffer only, so the log doesn't grow with your traffic. Without `-data`, everything is in memory.

## Enforcing blocks

"Block address" can act on your real network. Configure either or both:

```bash
# run a command (no shell; only a validated IP replaces {ip})
go run . -data ./data \
  -block-cmd   "iptables -I INPUT -s {ip} -j DROP" \
  -unblock-cmd "iptables -D INPUT -s {ip} -j DROP"

# and/or call your WAF, firewall or SOAR; receives {"action":"block"|"unblock","ip":"...","source":"sentinel"}
go run . -data ./data -block-webhook https://firewall.example/hooks/sentinel
```

- **Enforce first, record second.** If the command fails or the webhook returns an error, the address is *not* marked blocked, the dashboard shows why, and the analyst can retry.
- **Internal addresses are protected.** Blocking private, loopback or link-local addresses is refused (HTTP 409) unless you pass `-allow-internal-block`, so one bad alert can't cut off your own servers.
- **Unblock** uses the same path, so enforcement and Sentinel's own blocklist stay in step.
- With neither option configured, a block is recorded only: Sentinel drops that source's events but touches nothing else. The alert says "recorded only".
- Sentinel does not re-apply firewall rules after a restart; rules you installed stay in your firewall, and Sentinel remembers which addresses it blocked.
- The core needs permission to run your command (for `iptables`, root or `CAP_NET_ADMIN`). Run it with the least privilege that works, or prefer the webhook and let a separate, privileged service do the enforcing.

## Limits to know about before production use

- **Unflagged events are not persisted** (see above), and the dashboard's counters restart from zero with the process.
- **Tokens are static.** There is no expiry or in-app revocation (delete the entry and restart), and no per-user SSO. For a team, put Sentinel behind your identity-aware proxy as well.
- **Authentication is off on loopback.** That is for local development; never rely on it for a shared machine.
- **Signatures are a starting set.** Treat them as examples, and tune thresholds against your own traffic. The volume baseline needs about 10 normal transfers per host before it flags anything, and baselines are rebuilt after an engine restart.
- **The engine fails open.** If it is down, correlation rules keep working and the dashboard shows "Detection engine offline".
- **Single node.** One core process owns the state. Scaling out means moving to a real database and message queue.
