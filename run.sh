#!/usr/bin/env bash
# Local development: runs on 127.0.0.1 with authentication off. See README for real deployments.
# Starts the Rust engine, the Go core (with demo traffic) and the React dev server.
set -euo pipefail
cd "$(dirname "$0")"
trap 'kill 0' EXIT

(cd engine && cargo run --release) &
sleep 2
(cd core && go run . -simulate -data ./data) &
(cd web && npm install --silent && npm run dev) &
wait
