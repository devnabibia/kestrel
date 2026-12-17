.PHONY: test build test-go test-rust build-web

test: test-go test-rust build-web

test-go:
	cd core && go test -race ./...
	cd shipper && go test -race ./...

test-rust:
	cd engine && cargo fmt --all -- --check
	cd engine && cargo test --locked
	cd engine && cargo clippy --locked --all-targets -- -D warnings

build-web:
	cd web && npm ci && npm run build

build: test
	cd core && go build -o kestrel-core .
	cd shipper && go build -o kestrel-shipper .
	cd engine && cargo build --release --locked
