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
go install github.com/CypherNova1337/dns-helix@v1.2.0
go install github.com/hakluke/hakoriginfinder@837a771381f2
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.4.1
go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@v1.4.1
go install github.com/zricethezav/gitleaks/v8@v8.30.1
go install github.com/ffuf/ffuf/v2@v2.3.0
go install github.com/OJ/gobuster/v3@v3.8.2
go install github.com/Emoe/kxss@acb2dc76e84077d2e529f6c488269c32c5e2b07a
go install github.com/CypherNova1337/paramvoid@aae6c6f2769f7af64a9e27443f44f4587fc09ebf

if [ ! -x "$BIN/massdns" ]; then
  tmp=$(mktemp -d)
  git clone --quiet https://github.com/blechschmidt/massdns "$tmp/massdns"
  git -C "$tmp/massdns" checkout --quiet ca8114164361f6a296399d8160bb07d55bdc4843  # v1.1.0
  make -C "$tmp/massdns" LDFLAGS=-static >/dev/null
  cp "$tmp/massdns/bin/massdns" "$BIN/massdns"
  rm -rf "$tmp"
fi

# The Python tools run in python:3.12-slim with their pure-Python dependencies
# mounted from tools/bin/pylib, since the sealed network has no PyPI.
if [ ! -f "$BIN/voidorigin.py" ]; then
  tmp=$(mktemp -d)
  git clone --quiet https://github.com/CypherNova1337/VoidOrigin "$tmp/vo"
  git -C "$tmp/vo" checkout --quiet 43142f029ea51d7c4bc24ef9b30437446169fb15
  cp "$tmp/vo/voidorigin.py" "$BIN/voidorigin.py"
  rm -rf "$tmp"
fi
if [ ! -f "$BIN/NovaLure.py" ]; then
  tmp=$(mktemp -d)
  git clone --quiet https://github.com/CypherNova1337/NovaLure "$tmp/nl"
  git -C "$tmp/nl" checkout --quiet 82e9b6318bc8f91c59eb756a2b5221d3e9224267
  cp "$tmp/nl/NovaLure.py" "$BIN/NovaLure.py"
  rm -rf "$tmp"
fi
# fetch REPO COMMIT DEST: a pinned checkout of a tool that isn't packaged.
fetch() {
  [ -e "$3" ] && return
  tmp=$(mktemp -d)
  git -C "$tmp" init --quiet
  git -C "$tmp" fetch --quiet --depth 1 "$1" "$2"
  git -C "$tmp" checkout --quiet FETCH_HEAD
  rm -rf "$tmp/.git"
  mkdir -p "$3"
  cp -r "$tmp/." "$3/"
  rm -rf "$tmp"
}
fetch https://github.com/CypherNova1337/Personal_Scipts 72454a165ea5abdace035b7b435d293f0a263891 "$BIN/personal_scipts"
fetch https://github.com/s0md3v/Corsy 2985ae24da524ba6905d36bfbadca7fe71a9f199 "$BIN/corsy"
fetch https://github.com/sqlmapproject/sqlmap 6faa9bb929347189a62c046d7d02349140e9933d "$BIN/sqlmap"
fetch https://github.com/CypherNova1337/SmartSQL 94da0138b47dd3f0bc33ad13f462f438edaed765 "$BIN/smartsql"
fetch https://github.com/r0oth3x49/ghauri 18e367781caca5f9783a242f34aa90164edc902a "$BIN/ghauri"
fetch https://github.com/vladko312/SSTImap 1c27fdb4a4cc7d55b66fc0e16937ee7de7047490 "$BIN/sstimap"
fetch https://github.com/commixproject/commix fb90bfa44c64bd8ccf3bcb5262b15e68a8ff1422 "$BIN/commix"
fetch https://github.com/CypherNova1337/LFI-Machine 1d24941980944bee9c8a991291672660a8cc9ced "$BIN/lfimachine"
fetch https://github.com/s0md3v/Arjun 1b11c3574e1e173b47990e7d914f0c183986ec32 "$BIN/arjun"
fetch https://github.com/CypherNova1337/GF_Patterns 77813fcf61fda6ac0ddf7c5ec72a1955152bbb02 "$BIN/gf-cyphernova"
fetch https://github.com/1ndianl33t/Gf-Patterns f686f06ae647726578920084c894100d702496cc "$BIN/gf-1ndianl33t"
fetch https://github.com/tomnomnom/gf dcd4c361f9f5ba302294ed38b8ce278e8ba69006 "$BIN/gf-src"
fetch https://github.com/projectdiscovery/nuclei-templates e7a2f7f0267cc447568b0463bf398a85685e6793 "$BIN/nuclei-templates"
cp scripts/gfgrep.py "$BIN/gfgrep.py"
cp scripts/jsonfields.py "$BIN/jsonfields.py"
cp scripts/answers.py "$BIN/answers.py"
cp scripts/redirectcheck.py "$BIN/redirectcheck.py"

# feroxbuster is a Rust tool; its release binary is checked against a pinned hash.
if [ ! -e "$BIN/feroxbuster" ]; then
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/f.tgz" https://github.com/epi052/feroxbuster/releases/download/v2.13.1/x86_64-linux-feroxbuster.tar.gz
  echo "7985c00e6803b0f25d5e9139f7472279f3f4d891429627a5cedc629e53992d80  $tmp/f.tgz" | sha256sum -c --quiet -
  tar -xzf "$tmp/f.tgz" -C "$tmp"
  mv "$tmp/feroxbuster" "$BIN/feroxbuster"
  rm -rf "$tmp"
fi

# dalfox 3 is a Rust tool too; the static build, checked the same way.
if [ ! -e "$BIN/dalfox" ]; then
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/d.tgz" https://github.com/hahwul/dalfox/releases/download/v3.4.0/dalfox-v3.4.0-linux-x86_64-musl.tar.gz
  echo "3b35b56bb74d4df2fcd40004f3d3997da0fdd1047ec12befa3afc411ff7a35d2  $tmp/d.tgz" | sha256sum -c --quiet -
  tar -xzf "$tmp/d.tgz" -C "$tmp"
  mv "$tmp/dalfox-v3.4.0-linux-x86_64-musl/dalfox" "$BIN/dalfox"
  rm -rf "$tmp"
fi

# nuclei is another long build; SKIP_NUCLEI=1 leaves it out.
if [ ! -e "$BIN/nuclei" ] && [ -z "${SKIP_NUCLEI:-}" ]; then
  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1
fi

# trufflehog's go.mod has replace directives, so go install can't build it.
# It's a long build; SKIP_TRUFFLEHOG=1 leaves it out.
if [ ! -e "$BIN/trufflehog" ] && [ -z "${SKIP_TRUFFLEHOG:-}" ]; then
  fetch https://github.com/trufflesecurity/trufflehog 4ef51f69ca6347aaa76a5e64a87eac9c0c909f71 "$BIN/.trufflehog-src"
  (cd "$BIN/.trufflehog-src" && go build -trimpath -o "$BIN/trufflehog" .)
  rm -rf "$BIN/.trufflehog-src"
fi

python3 -m pip install --quiet --target "$BIN/pylib" --upgrade --require-hashes --no-deps \
  --python-version 3.12 --implementation cp --only-binary=:all: --platform manylinux2014_x86_64 \
  -r scripts/python-requirements.txt

# Arjun's ratelimit is published only as source; it's three Python files,
# taken from the pinned tarball.
if [ ! -e "$BIN/pylib/ratelimit" ]; then
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/r.tgz" https://files.pythonhosted.org/packages/ab/38/ff60c8fc9e002d50d48822cc5095deb8ebbc5f91a6b8fdd9731c87a147c9/ratelimit-2.2.1.tar.gz
  echo "af8a9b64b821529aca09ebaf6d8d279100d766f19e90b5059ac6a718ca6dee42  $tmp/r.tgz" | sha256sum -c --quiet -
  tar -xzf "$tmp/r.tgz" -C "$tmp"
  cp -r "$tmp/ratelimit-2.2.1/ratelimit" "$BIN/pylib/ratelimit"
  rm -rf "$tmp"
fi

ls -1 "$BIN"
