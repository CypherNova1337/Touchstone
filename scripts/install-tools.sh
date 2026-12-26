#!/usr/bin/env bash
# Builds the DNS-track tools into tools/bin at the versions the adapters expect.
# Needs Go, git, make and a C compiler. Binaries are built for linux/amd64 so
# they run inside the range's debian base image.
set -euo pipefail

cd "$(dirname "$0")/.."
BIN="$PWD/tools/bin"
mkdir -p "$BIN"
export GOBIN="$BIN" CGO_ENABLED=0 GOOS=linux GOARCH=amd64

go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1
go install github.com/d3mondev/puredns/v2@v2.1.1
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.2.1
go install github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0
go install github.com/CypherNova1337/dns-helix@v1.0.2

if [ ! -x "$BIN/massdns" ]; then
  tmp=$(mktemp -d)
  git clone --quiet --depth 1 --branch v1.1.0 https://github.com/blechschmidt/massdns "$tmp/massdns"
  make -C "$tmp/massdns" LDFLAGS=-static >/dev/null
  cp "$tmp/massdns/bin/massdns" "$BIN/massdns"
  rm -rf "$tmp"
fi

ls -1 "$BIN"
