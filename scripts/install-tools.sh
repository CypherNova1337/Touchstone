#!/usr/bin/env bash
# Builds every tool the adapters use into tools/bin, at the versions the
# adapters expect. Needs Go, git, make, a C compiler and python3 with pip.
# Binaries are built for linux/amd64 so they run inside the range's images.
set -euo pipefail

cd "$(dirname "$0")/.."
BIN="$PWD/tools/bin"
mkdir -p "$BIN"
export GOBIN="$BIN" CGO_ENABLED=0 GOOS=linux GOARCH=amd64

go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1
go install github.com/d3mondev/puredns/v2@v2.1.1
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.2.1
go install github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0
go install github.com/CypherNova1337/dns-helix@0f3863993c07  # tag 1.2.0
go install github.com/hakluke/hakoriginfinder@837a771381f2

if [ ! -x "$BIN/massdns" ]; then
  tmp=$(mktemp -d)
  git clone --quiet --depth 1 --branch v1.1.0 https://github.com/blechschmidt/massdns "$tmp/massdns"
  make -C "$tmp/massdns" LDFLAGS=-static >/dev/null
  cp "$tmp/massdns/bin/massdns" "$BIN/massdns"
  rm -rf "$tmp"
fi

# VoidOrigin runs in python:3.12-slim with its pure-Python dependencies
# mounted from tools/bin/pylib, since the sealed network has no PyPI.
if [ ! -f "$BIN/voidorigin.py" ]; then
  tmp=$(mktemp -d)
  git clone --quiet https://github.com/CypherNova1337/VoidOrigin "$tmp/vo"
  git -C "$tmp/vo" checkout --quiet 43142f029ea51d7c4bc24ef9b30437446169fb15
  cp "$tmp/vo/voidorigin.py" "$BIN/voidorigin.py"
  rm -rf "$tmp"
fi
python3 -m pip install --quiet --target "$BIN/pylib" --upgrade \
  --python-version 3.12 --implementation cp --only-binary=:all: --platform manylinux2014_x86_64 \
  dnspython==2.7.0 requests==2.32.3 urllib3==2.2.3 ipwhois==1.3.0

ls -1 "$BIN"
