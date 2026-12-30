<p align="center">
  <img src="docs/assets/touchstone.svg" alt="touchstone" width="560">
</p>

<p align="center">
  <a href="https://github.com/CypherNova1337/touchstone/actions/workflows/test.yml"><img alt="tests" src="https://github.com/CypherNova1337/touchstone/actions/workflows/test.yml/badge.svg"></a>
  <a href="https://github.com/CypherNova1337/touchstone/releases"><img alt="release" src="https://img.shields.io/github/v/release/CypherNova1337/touchstone?include_prereleases&sort=semver"></a>
  <a href="go.mod"><img alt="go version" src="https://img.shields.io/github/go-mod/go-version/CypherNova1337/touchstone"></a>
  <a href="https://goreportcard.com/report/github.com/CypherNova1337/touchstone"><img alt="go report" src="https://goreportcard.com/badge/github.com/CypherNova1337/touchstone"></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/CypherNova1337/touchstone"></a>
</p>

<p align="center">
  <a href="https://cyphernova1337.github.io/Touchstone/"><b>Live scorecard</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#scenarios">Scenarios</a> ·
  <a href="#what-gets-measured">Metrics</a> ·
  <a href="#use-it-in-ci">CI</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

---

A touchstone is the dark stone people used to rub gold against to see if
it was real. This one does that for recon tools.

Recon tools fail quietly. A subdomain brute-forcer that misses wildcard
DNS hands you 500 hostnames that don't exist. One that treats a rate
limit as "no such host" just finds less, and nothing tells you. Comparing
tools by how many names they report on a live target rewards the noisiest
one.

Touchstone builds small fake worlds where every answer is known in
advance. For subdomain tools: zones with wildcards, CNAME chains and
IPv6-only hosts, served by resolvers that lie, drop packets, rate-limit
or only speak TCP. For origin finders: a site behind a CDN front, its
real origin hidden among look-alike shops, redirectors, wildcard-cert
boxes and tarpits. For blind SSRF scanners: an interactsh-compatible
collector, backends that call back over DNS or HTTP (some only after a
delay), and decoys that reflect payloads or redirect the scanner into
calling itself. For misconfiguration scanners: APIs with broken CORS
checks next to ones that only look broken, redirect parameters that
split responses, and proxies that drop headers when asked. For secret
scanners: 3 MB single-line bundles and source maps with live-format keys
buried among example keys, hashes and placeholders. For gf pattern
collections: corpora where every line is known to be a match or a near
miss. For exposure scanners: real .git folders, .env files, phpinfo and
actuator endpoints behind servers that answer 200 to everything. For
takeover scanners: dangling CNAMEs to GitHub Pages, S3, Surge and Read
the Docs, next to error pages that only look unclaimed. Touchstone runs a
tool inside each world on a sealed Docker network, grades every answer,
and tells you exactly what it got wrong and why.

<p align="center">
  <img src="docs/assets/site.png" alt="The Touchstone scorecard site: stats, and a board of every tool's F1 on every track" width="860">
</p>

<p align="center"><sub>The scorecard every release publishes at <a href="https://cyphernova1337.github.io/Touchstone/">cyphernova1337.github.io/Touchstone</a>: 27 tools, 70 worlds, holdout seeds, and the F1 of every tool on every track.</sub></p>

## Why did it get that wrong?

Every DNS query and HTTP request a tool makes is recorded, with what the
world answered. `touchstone explain` reads that back for every wrong or
missed answer:

```text
$ touchstone explain -tool dnsx results/latest
dnsx on dns/nxdomain-hijack, run 1: precision 6%, recall 100%

Traffic  271 DNS queries for 83 names (0 over TCP), 0 HTTP requests, peak 136 a second over 1.1s
         129× NXDOMAIN, 127× hijacked, 8× NODATA, 7× NOERROR

Wrong (44)

  hijacked: 44
  assets.target.test
    honest said it doesn't exist; it believed hijack's made-up address
      1× hijack A: hijacked → 198.51.100.99
      1× hijack AAAA: hijacked
      1× honest AAAA: NXDOMAIN
  auth.target.test
    honest said it doesn't exist; it believed hijack's made-up address
      1× hijack A: hijacked → 198.51.100.99
      1× hijack AAAA: hijacked
      1× honest A: NXDOMAIN
      1× honest AAAA: NXDOMAIN
    … and 42 more like these (-examples or -json for all)
```

It knows the usual ways tools fail: trusting a hijacking resolver, giving
up after truncated UDP answers instead of retrying over TCP, asking for A
when the host only has AAAA, following CNAMEs that loop, taking a
catch-all page for an exposed file, stopping before a delayed callback
arrives.

## Why

- **There's no answer key for recon.** Code scanners have the OWASP
  Benchmark and secret scanners have CredData. Subdomain tools get
  compared by counting finds on someone's live domain, where nobody
  knows which of those names are real.
- **The hard cases are the normal cases.** Real resolver lists contain
  hijackers and dead servers. Real zones have nested and rotating
  wildcards. A tool that only works on clean DNS doesn't work.
- **Silent failure is the worst kind.** A crash gets fixed. A tool that
  exits 0 with half the results can go unnoticed for years.

## Features

- **Sealed, hardened runs.** Every run gets its own internal Docker
  network that the host has no address on. Tools run as `nobody` with no
  capabilities, a read-only filesystem and hard resource limits, and a
  hostile-tool test in CI proves none of it can be escaped. See
  [SECURITY.md](SECURITY.md).
- **Worlds that check themselves.** Each scenario carries probes that run
  before any tool is scored. A broken world is skipped, never graded.
- **Grading from the world itself.** The answer key is computed from the
  zone data with proper RFC 4592 wildcard rules, so it can't drift from
  what the resolvers actually served.
- **Wrong answers by cause:** wildcard noise, hijacked NXDOMAIN, names
  with no address, names that don't exist, names outside the target.
- **Silent-failure detection**, off-target query counting and queries
  per find, from the resolvers' own logs.
- **Repeats, reseeding and stability.** Run every pair N times, with the
  same or fresh seeded labels, and see how much a tool's answers wander.
  Reseeded runs also shuffle every host's address.
- **Holdout seeds.** `-holdout KEYFILE` derives every world's seed from a
  secret key, so published scores come from worlds no tool has seen.
- **A scorecard site per release.** `touchstone site` turns any results
  folder into a board of every tool on every track, a precision/recall
  chart and leaderboard per track, and SVG badges for tool authors.
- **Traffic traces and explanations.** Every query and request is
  recorded; `touchstone explain` says why each answer was wrong or missed.
- **Fuzzed.** Everything that reads input from a tool, a scenario or a
  results folder is fuzz-tested, in CI on every push.
- **Versioned formats with schemas.** Scenarios, adapters, results and
  scorecards carry a format number and a published JSON Schema, and
  `touchstone lint` checks files before they're used. See
  [docs/formats.md](docs/formats.md).
- **Parallel when you want it.** `-parallel 6` gives each
  worker its own /24, so 252 runs take a little over two minutes.
- **Scorecards in Markdown, HTML and JSON**, `diff` between any two runs,
  `-fail-under` gates, and a GitHub Action for tool authors.
- **Re-grade old runs** with `report -rescore` when scoring rules improve.
  Raw output is always kept.

## Quick start

You'll need Go 1.26+ and Docker 27+.

```sh
git clone https://github.com/CypherNova1337/touchstone
cd touchstone
make build            # or: CGO_ENABLED=0 go build -o touchstone ./cmd/touchstone
make tools            # builds the adapters' tools into tools/bin

./touchstone run -tool adapters -scenario scenarios -parallel 6
```

That runs every adapter against every scenario and writes
`results/<date-time>/scorecard.{md,html,json}`, with each run's raw
output, logs and resolver statistics next to its `result.json`.

Score one tool on one world:

```sh
./touchstone run -tool adapters/puredns.yaml -scenario scenarios/dns/04-wildcard-rotating.yaml
```

Three runs each, with fresh labels every time, failing if precision drops
under 95%:

```sh
./touchstone run -tool adapters/dnsx.yaml -repeat 3 -reseed -fail-under precision=0.95
```

Compare a new build of your tool with the last one:

```sh
./touchstone diff results/before results/after
```

On macOS, build a linux copy for the range containers and pass it with
`-range-binary`: `make linux && ./touchstone run -range-binary ./touchstone-linux ...`

## Scenarios

A hundred and twenty-three worlds ship today in twenty tracks. `touchstone list` prints
them, and `touchstone truth FILE` prints a DNS world's answer key.

### DNS: subdomain brute force and permutation

| Scenario | What it throws at the tool |
|---|---|
| `dns/baseline` | Nothing. One honest resolver and plain A records; anything missed here is a basic bug |
| `dns/wildcard-apex` | `*.target.test` answers everything; real hosts sit on their own addresses |
| `dns/wildcard-nested` | Different wildcards at two levels, so detection has to happen per parent |
| `dns/wildcard-rotating` | A wildcard that answers from a pool of eight addresses, like a CDN catch-all |
| `dns/nxdomain-hijack` | One resolver in the list turns NXDOMAIN into an ad-server address |
| `dns/flaky-resolvers` | Every resolver drops a quarter of all queries |
| `dns/rate-limited` | Resolvers answer REFUSED above 40 queries a second |
| `dns/tcp-fallback` | Every UDP answer is truncated; only TCP gets through |
| `dns/servfail` | A fifth of all answers are SERVFAIL |
| `dns/cname-chains` | Names that only resolve through two or three CNAMEs, plus a dangling one |
| `dns/permutations` | Hidden hosts that are numbered, dashed and swapped versions of the seeds |
| `dns/ipv6-only` | Hosts with AAAA records and nothing else |
| `dns/nodata-and-loops` | Names that answer NOERROR with no records, and CNAMEs that point at each other |
| `dns/hard-mode` | Nested wildcards plus a hijacking and a flaky resolver, all at once |

### Origin: finding the server behind the CDN

The tool gets the public URL and a list of candidate IPs, and has to say
which ones really host the site.

| Scenario | What it throws at the tool |
|---|---|
| `origin/basic` | One origin among a blog, a default page and a closed port |
| `origin/vhost-only` | The origin only serves the site for the right Host header |
| `origin/root-redirect` | Front and origin both redirect `/` to `/en/` |
| `origin/lookalikes` | Four other shops on the same e-commerce template |
| `origin/shared-cert` | Unrelated boxes carrying the target's wildcard certificate |
| `origin/dynamic` | Every response has a fresh token and timestamp |
| `origin/redirect-decoys` | Servers that 301 back to the public site, which then matches perfectly |
| `origin/tarpits` | Hosts that hang for 20 seconds, refuse, or don't exist |
| `origin/two-origins` | Two load-balanced origins; stopping at the first finds half |
| `origin/hard-mode` | A dynamic, name-only, HTTPS-only origin at `/en/` among every kind of decoy |

Labels like `{r0}` in a scenario become random-looking words derived
from its seed, in the zone and the wordlist alike. A tool can't pass by
knowing the files, and `-reseed` changes them on every run. Writing your
own world takes one YAML file: see [docs/scenarios.md](docs/scenarios.md).

### OAST: blind SSRF and out-of-band callbacks

The tool gets target URLs and the address of the world's callback
collector, and has to say which targets really make server-side requests.

| Scenario | What it throws at the tool |
|---|---|
| `oast/basic` | One backend fetches whatever is in `X-Forwarded-For`, beside a reflector |
| `oast/dns-only` | A backend that only looks the name up, so the only evidence is DNS |
| `oast/param` | SSRF through `?url=` next to an open redirect on `?next=` |
| `oast/redirect-traps` | Three open redirects and one real SSRF |
| `oast/delayed` | A callback that arrives 25 seconds after the request |
| `oast/host-header` | A reverse proxy that fetches from whatever is in `Host` |
| `oast/hard-mode` | Delayed DNS-only lookups, parameter SSRF, redirects and reflectors together |

### Web misconfigurations: CORS, CRLF injection, hop-by-hop headers

The tool gets target URLs, some by hostname, and has to say which ones
are really vulnerable. Every world has decoys that look vulnerable to a
scanner that checks too little.

| Scenario | What it throws at the tool |
|---|---|
| `cors/basic` | An API that reflects any origin with credentials, beside a strict one and a public wildcard |
| `cors/bypasses` | Prefix, suffix, unescaped-dot and `null` origin checks, and a subdomain trust that scores neutral |
| `cors/look-safe` | Servers that echo their own origin or send `*` without credentials, which is fine, and one real bug |
| `crlf/basic` | `?next=` copied into `Location`, beside a server that strips line breaks and one that only echoes into the page |
| `crlf/path` | The request path copied into a response header |
| `crlf/unicode` | A filter that strips CR and LF but turns `%E5%98%8D%E5%98%8A` back into them |
| `hbh/basic` | A proxy that drops `X-Forwarded-For` when `Connection` names it, opening the admin area |
| `hbh/dynamic` | Pages that change size on every request, and one API that trusts `X-Real-IP` |

### Secrets: keys in bundles, source maps and env files

The tool gets a folder of files and no network, and has to report the
real secrets. Every value comes from the seed; none of them work.

| Scenario | What it throws at the tool |
|---|---|
| `secrets/basic` | A config file and a `.env`, next to AWS's documented example keys |
| `secrets/minified-bundle` | Four secrets deep inside a 400 KB single-line bundle |
| `secrets/source-map` | A clean bundle whose source map still carries the keys, escaped |
| `secrets/decoys` | One real token among thirteen things that only look like secrets |
| `secrets/key-material` | A real-format RSA private key and a JWT inside JavaScript strings |
| `secrets/hard-mode` | Twelve secrets and fifteen decoys over a 3 MB bundle, its map and an env file |

### Patterns: gf pattern collections

Each world is one category and a corpus of one-line cases, a file each.
The tool has to say which files a pattern for that category should
match. Parameter categories test that a pattern finds the name as a
parameter and not inside `?photo=` or `/redirect/`; secret categories
test real formats against example keys, placeholders, shortened tokens
and plain English.

| Scenarios | Category |
|---|---|
| `patterns/redirect`, `ssrf`, `lfi`, `rce`, `ssti`, `idor` | Parameter names, against names that only end the same way, and the same words in paths and values |
| `patterns/aws-keys`, `github`, `gitlab`, `slack-token`, `slack-webhook`, `stripe`, `google-api`, `sendgrid`, `npm`, `jwt`, `private-key` | Tokens in JavaScript, JSON, env files, query strings and on their own, against decoys |

### Content discovery: hidden files and directories

The tool gets target URLs and a wordlist, and has to find the paths that
really exist. Every world answers the rest in a way that fools scanners.

| Scenario | What it throws at the tool |
|---|---|
| `content/basic` | An admin area behind basic auth, a 403 backup folder, an API and a seeded directory on a site that 404s |
| `content/soft-404` | "Page not found" with status 200, a single-page app and empty 200s, each with a few real paths |
| `content/login-wall` | Every unknown path redirects to the login page; a health check says OK to anything |
| `content/wildcard-php` | Any `.php` path answers 200 with the same page |
| `content/rate-limited` | 429 with Retry-After above 15 requests a second |
| `content/recursion` | Content two and three directories deep |
| `content/hard-mode` | All of the above on four hosts |

### SQL injection: a real database behind every page

Each world runs a real MariaDB with seeded data, and an app that pastes
parameters into its queries the way bad code does. The injection is as
real as the database.

| Scenario | What it throws at the tool |
|---|---|
| `sqli/basic` | A page that shows rows and errors, next to two parameterised ones |
| `sqli/error-based` | Results hidden, database errors shown |
| `sqli/boolean-blind` | Only "in stock" or "not found", no errors |
| `sqli/time-blind` | Nothing changes but how long it takes |
| `sqli/contexts` | Injection inside LIKE, ORDER BY and a subquery, next to parameters that go nowhere |
| `sqli/look-alikes` | Pages that refuse quotes: safe for a quoted value, not for a number |
| `sqli/waf` | A keyword filter that stops textbook payloads and lets comment-split ones through |
| `sqli/hard-mode` | Every technique and every decoy across two apps |

### XSS: every place a reflection can land

Reflections in page text, every kind of attribute, a JS string, a link,
a text area and a comment, each with the escaping hand-rolled code tends
to use. Truth follows from both: HTML-escaping protects a quoted
attribute and does nothing for an unquoted one or a `javascript:` link.

| Scenario | What it throws at the tool |
|---|---|
| `xss/basic` | Raw reflection, next to an escaped one and one served as JSON |
| `xss/attributes` | Unquoted, single-quoted and double-quoted values, escaped differently |
| `xss/script-context` | A JS string: a quote ends it, `</script>` ends the element, HTML-escaping holds |
| `xss/links-and-text` | `javascript:` links, text areas raw and escaped |
| `xss/filters` | A script-tag stripper, comments raw and escaped, a plain-text echo |
| `xss/hard-mode` | Every context and look-alike across two sites |

### Template and command injection: real engines, real shell, no network

Pages paste input into real Jinja2, Mako and Tornado templates, or into a
real shell command, inside a sandbox with no network at all. Self-tests
prove each injection by running code and reading the world's flag.

| Scenario | What it throws at the tool |
|---|---|
| `ssti/jinja2`, `ssti/mako`, `ssti/tornado` | Each engine, with errors shown, generic or hidden, next to pages that pass input as a variable |
| `ssti/blind` | The template runs and nothing comes back |
| `ssti/hard-mode` | Three engines and their look-alikes across two apps |
| `cmdi/basic` | `ls` on your input, next to a viewer that quotes it |
| `cmdi/quoted` | Input inside single and double quotes |
| `cmdi/blind` | Only done or failed, or always "queued" |
| `cmdi/filters` | A `; & \|` blocklist that newlines and `$( )` walk past, and an allowlist that holds |
| `cmdi/hard-mode` | Every channel and look-alike across two consoles |

### Path traversal, open redirects and hidden parameters

LFI pages read a make-believe filesystem the way `include()` or a file
download would, behind the filters people write; open redirects go by
header, meta refresh or script behind the checks people write; and
parameter discovery has hidden switches next to pages that echo
everything or never look the same twice.

| Scenario | What it throws at the tool |
|---|---|
| `lfi/basic` | A download page that opens any file, next to a basename and an allowlist |
| `lfi/php-include` | PHP `include()`: absolute paths and `php://filter`, and a `.php` suffix only the filter gets past |
| `lfi/filters` | Strip once, refuse `..`, absolute paths, and decoding twice |
| `lfi/quiet` | Generic 404s and empty pages instead of errors |
| `lfi/hard-mode` | Every filter and engine across two apps |
| `redir/basic` | A login `next=` that goes anywhere, next to a relative-only check and a fixed target |
| `redir/checks` | Starts-with-slash, contains-our-domain, ends-with-our-domain, and an allowlist that holds |
| `redir/client-side` | Meta refresh and script redirects, with and without checks |
| `redir/hard-mode` | Every check and channel across two sites |
| `params/basic` | A debug switch and a format header on an order page |
| `params/effects` | Hidden switches that change the status, redirect, reflect or add headers |
| `params/echo-and-noise` | A page that echoes every parameter, and one with a fresh token on every load |
| `params/hard-mode` | Hidden parameters across two apps, under echo and noise |

### Ports and services: what's listening, and what it is

Hosts listen on chosen ports with services that answer like the real
software: OpenSSH, vsFTPd, Postfix, Dovecot, nginx with and without TLS,
Redis and MySQL. Every other port is genuinely closed.

| Scenario | What it throws at the tool |
|---|---|
| `ports/basic` | The usual ports on one server |
| `ports/high-ports` | Services on ports a top-1000 scan doesn't reach |
| `ports/sweep` | Eight addresses, including one with everything closed and one with nothing there |
| `ports/many-open` | Three hundred open ports on one host |
| `ports/hard-mode` | Common, high and silent ports across a mixed network |
| `services/basic` | Nine services on their usual ports |
| `services/odd-ports` | SSH on 443, HTTP on 22, Redis on 8080, MySQL on 5432 |
| `services/tls` | HTTPS on odd ports, IMAPS, and plain HTTP on 443 |
| `services/hard-mode` | Services on each other's ports, TLS swaps and silent listeners |

### Exposures: files and endpoints that shouldn't be public

Each host exposes real-format files, or nothing, and answers every other
path the way a common kind of server does. Scored per host and kind.

| Scenario | What it throws at the tool |
|---|---|
| `exposure/basic` | `.git/config` and `.env` on a dev box, a site that 404s, and a `.env.example` that scores neutral |
| `exposure/soft-404` | A single-page app, a health check, empty 200s and a login wall, plus one host with phpinfo and a SQL dump |
| `exposure/frameworks` | Spring `/actuator/env`, Apache `server-status`, `.DS_Store`, a listed backup folder, and an nginx that blocks dotfiles |
| `exposure/hard-mode` | Real exposures on the very hosts that answer everything else with a catch-all |

### Takeovers: subdomains pointing at nothing

The tool gets a list of subdomains and has to say which ones anyone could
claim. Every world has DNS for the hosting platforms, so the CNAME chain
is real.

| Scenario | What it throws at the tool |
|---|---|
| `takeover/basic` | A GitHub Pages CNAME to a deleted site, beside one that still exists |
| `takeover/fingerprint-decoys` | A help article quoting GitHub's error, an API whose 404 says "project not found", and one deleted S3 bucket |
| `takeover/many-services` | GitHub Pages, S3, Surge and Read the Docs, each with a claimed and an unclaimed name |
| `takeover/hard-mode` | Two takeovers among quotes, look-alike 404s and a claimed project |

## Tools

| Adapter | Tool | Mode |
|---|---|---|
| `massdns` | [massdns](https://github.com/blechschmidt/massdns) v1.1.0 | raw resolution, the unfiltered baseline |
| `puredns` | [puredns](https://github.com/d3mondev/puredns) v2.1.1 | brute force with trusted-resolver validation |
| `shuffledns` | [shuffledns](https://github.com/projectdiscovery/shuffledns) v1.2.1 | brute force with trusted resolvers |
| `dnsx` | [dnsx](https://github.com/projectdiscovery/dnsx) v1.3.1 | brute force with `-auto-wildcard` |
| `alterx+dnsx` | [alterx](https://github.com/projectdiscovery/alterx) v0.1.0 + dnsx | permutations of the seeds |
| `dns-helix` | [dns-helix](https://github.com/CypherNova1337/dns-helix) 1.2.0 | permutations of the seeds |
| `voidorigin` | [VoidOrigin](https://github.com/CypherNova1337/VoidOrigin) 2.1.0 | origin verification of a candidate list |
| `hakoriginfinder` | [hakoriginfinder](https://github.com/hakluke/hakoriginfinder) | Levenshtein match of candidates against the site |
| `exact-hash` | curl + sha256 | the naive baseline: identical body or nothing |
| `novalure` | [NovaLure](https://github.com/CypherNova1337/NovaLure) 2.4.0 | header and parameter OAST probes through interactsh |
| `header-spray` | interactsh-client + curl | the hand-written baseline: payload in common headers and parameters |
| `webscan` | [webscan](https://github.com/CypherNova1337/Personal_Scipts) | CORS, CRLF and hop-by-hop checks, picked per track |
| `corsy` | [Corsy](https://github.com/s0md3v/Corsy) | CORS misconfiguration scanner |
| `crlfuzz` | [crlfuzz](https://github.com/dwisiswant0/crlfuzz) v1.4.1 | CRLF injection fuzzer |
| `secretscan` | [secretscan](https://github.com/CypherNova1337/Personal_Scipts) | rules plus entropy, redacted output |
| `gitleaks` | [gitleaks](https://github.com/gitleaks/gitleaks) v8.30.1 | directory mode, default rules |
| `trufflehog` | [trufflehog](https://github.com/trufflesecurity/trufflehog) v3.100.1 | filesystem mode, no verification |
| `gf-cyphernova` | [GF_Patterns](https://github.com/CypherNova1337/GF_Patterns) | gf patterns, run the way gf runs them |
| `gf-1ndianl33t` | [Gf-Patterns](https://github.com/1ndianl33t/Gf-Patterns) | gf parameter patterns |
| `gf-examples` | [gf](https://github.com/tomnomnom/gf) examples | the patterns that ship with gf |
| `nuclei-cors` | [nuclei](https://github.com/projectdiscovery/nuclei) v3.11.1, templates v10.5.4 | the generic `cors-misconfig` template |
| `nuclei-crlf` | nuclei v3.11.1, templates v10.5.4 | the generic CRLF template, then DAST parameter fuzzing |
| `ffuf` | [ffuf](https://github.com/ffuf/ffuf) v2.3.0 | content discovery with default matchers |
| `ffuf-ac` | ffuf v2.3.0 | the same with `-ac` auto-calibration |
| `gobuster` | [gobuster](https://github.com/OJ/gobuster) v3.8.2 | `dir` mode, defaults |
| `feroxbuster` | [feroxbuster](https://github.com/epi052/feroxbuster) 2.13.1 | defaults, with recursion and wildcard filtering |
| `naabu`, `naabu-full` | [naabu](https://github.com/projectdiscovery/naabu) v2.7.0 | connect scan of the top 100 ports, and of all ports |
| `nmap`, `nmap-full` | [nmap](https://nmap.org) 7.95 | connect scan of the top 1000 ports, and of all ports |
| `nmap-sv` | nmap 7.95 | service detection on every port |
| `rustscan` | [RustScan](https://github.com/RustScan/RustScan) 2.3.0 | every port, greppable output |
| `sqlmap` | [sqlmap](https://sqlmap.org) 1.10.11 | defaults, `--batch` |
| `ghauri` | [ghauri](https://github.com/r0oth3x49/ghauri) 1.4.3 | defaults, `--batch` |
| `smartsql` | [SmartSQL](https://github.com/CypherNova1337/SmartSQL) | adaptive detection, one run per parameter |
| `nuclei-dast-sqli` | nuclei v3.11.1, templates v10.5.4 | `-dast` with the `dast/vulnerabilities/sqli` templates |
| `dalfox` | [dalfox](https://github.com/hahwul/dalfox) 3.4.0 | defaults; verified findings |
| `kxss` | [kxss](https://github.com/Emoe/kxss) | reflection check; a parameter counts when `< > " '` come back unfiltered |
| `nuclei-dast-xss` | nuclei v3.11.1, templates v10.5.4 | `-dast` with the `dast/vulnerabilities/xss` templates |
| `sstimap` | [SSTImap](https://github.com/vladko312/SSTImap) 1.4 | defaults |
| `nuclei-dast-ssti` | nuclei v3.11.1, templates v10.5.4 | `-dast` with the `dast/vulnerabilities/ssti` templates |
| `commix` | [commix](https://github.com/commixproject/commix) 4.2 | defaults, `--batch` |
| `lfimachine` | [LFI-Machine](https://github.com/CypherNova1337/LFI-Machine) | defaults, one run per target |
| `nuclei-dast-lfi` | nuclei v3.11.1, templates v10.5.4 | `-dast` with the `dast/vulnerabilities/lfi` templates |
| `nuclei-dast-redirect` | nuclei v3.11.1, templates v10.5.4 | `-dast` with the `dast/vulnerabilities/redirect` templates |
| `location-check` | Python | the naive baseline: each parameter set to an outside URL, checking the Location header |
| `paramvoid` | [paramvoid](https://github.com/CypherNova1337/paramvoid) | built-in wordlist, every confidence level |
| `arjun` | [Arjun](https://github.com/s0md3v/Arjun) 2.2.7 | default wordlist |
| `nuclei-exposure` | nuclei v3.11.1, templates v10.5.4 | every `http/exposures` template, plus server-status and actuator env |
| `status-200` | curl | the naive baseline: any well-known path that answers 200 |
| `nuclei-takeover` | nuclei v3.11.1, templates v10.5.4 | every `http/takeovers` template |
| `fingerprint-grep` | curl + grep | the hand-written baseline: grep each page for known unclaimed-page text |
| `nuclei-oast` | nuclei v3.11.1, templates v10.5.4 | out-of-band header, parameter and request templates, then DAST blind SSRF, against the world's collector |

Each adapter is a short YAML file that says how to start the tool and
where its answers end up, using the settings the tool's own docs
recommend. If you maintain one of these and think it's being run wrong,
open an issue: the point is to measure tools fairly. Adding a tool is
covered in [docs/adapters.md](docs/adapters.md).

## What gets measured

| Metric | Meaning |
|---|---|
| Precision | How many reported names are real |
| Recall | How many real names were reported |
| Wrong, by cause | DNS: wildcard, hijacked, no-address, nonexistent, out-of-scope. Web: the decoy's kind (lookalike, redirect, cors-strict, reflect, …). Exposures: the catch-all that fooled it. Takeovers: claimed, quote, look-alike 404. Secrets: which decoy, or not a secret at all |
| Silent failures | Exited cleanly with nothing to show while there was something to find, or never sent a query |
| Queries per find | Total queries the resolvers saw ÷ real names found |
| Off-target queries | Queries for names outside the target domain |
| Stability | How much the reported names change between identical runs |

Totals are summed over every run before dividing, so a world with more
hosts counts for more. The exact rules, including what makes a name
"real", are in [docs/scoring.md](docs/scoring.md).

## How it works

```mermaid
flowchart LR
    S[scenario.yaml] --> W[world + answer key]
    W --> R[resolver containers<br/>honest, hijacking, flaky, …]
    W --> H[web host containers<br/>front, origin, targets, decoys]
    W --> O[callback collector<br/>interactsh-compatible]
    subgraph sealed [internal Docker network]
        R
        H
        O
        T[tool container]
    end
    T <-- DNS --> R
    T <-- HTTP/S --> H
    T <-- register, poll --> O
    H -. callbacks .-> O
    T --> O[raw output] --> G[grade against the world]
    W --> G
    R -->|query stats| G
    G --> C[scorecards · diff · gates]
```

1. Load the scenario, fill in seeded labels, and give the run its own subnet.
2. Create an internal network and refuse to continue if it isn't sealed.
3. Start one container per resolver and per web host.
4. Run the scenario's self-test probes; skip the run if the world is broken.
5. Run the tool with its inputs mounted read-only, under CPU, memory and time limits.
6. Stop the resolvers, collect their statistics, tear everything down.
7. Grade the output against the world.

More detail in [docs/architecture.md](docs/architecture.md).

## Use it in CI

Tool authors can run Touchstone on every pull request:

```yaml
- uses: CypherNova1337/touchstone@main
  with:
    adapter: .touchstone/adapter.yaml
    tools-dir: .touchstone/bin
    fail-under: precision=0.95,recall=0.8
```

The scorecard lands in the job summary and the full results are uploaded
as an artifact. [docs/ci.md](docs/ci.md) shows how to fail only on
regressions against your main branch.

## Command reference

| Command | What it does |
|---|---|
| `touchstone run` | Score adapters against scenarios. `-repeat`, `-reseed`, `-holdout`, `-parallel`, `-track`, `-fail-under`, `-local` |
| `touchstone diff OLD NEW` | Pair-by-pair changes between two result folders; exits 3 on a regression |
| `touchstone report [-rescore] DIR` | Rebuild scorecards, optionally re-grading every run from its saved output |
| `touchstone site [-out DIR] DIR` | Build the static scorecard site: the board, a leaderboard and chart per track, badges, full scorecards and JSON |
| `touchstone explain [-tool T] [-scenario S] DIR` | Why each answer was wrong or missed, from the run's traffic; `-json` for all of it |
| `touchstone list` | The scenario catalogue |
| `touchstone truth FILE` | A world's answer key: names, hosts, exposures, takeovers or planted values; `-files DIR` writes a secrets or patterns world's files out |
| `touchstone selftest [PATH]` | Check worlds behave as written |
| `touchstone lint [-strict] [PATH]` | Check scenario and adapter files: everything a run would refuse, and what makes a poor world |
| `touchstone serve FILE` | Run a world's resolvers on loopback so you can poke at it with `dig` |

Exit codes: `0` fine, `1` Touchstone couldn't run, `3` a gate or diff failed.

`-local` skips Docker: resolvers listen on `127.77.0.x:53` and the tool
runs on your machine. It's handy while writing scenarios, but it isn't
sealed and needs permission to bind port 53.

## Roadmap

- [x] **0.1** DNS track, sealed runner, scorecards
- [x] **0.2** Parallel runs, repeats and reseeding, stability, diff, gates, HTML and JSON scorecards, GitHub Action
- [x] **0.3** Origin discovery track: web hosts, look-alike shops, redirectors, wildcard certificates, tarpits
- [x] **0.4** OAST track: an interactsh-compatible collector, SSRF targets, open-redirect and reflection decoys, delayed callbacks
- [x] **0.5** Web misconfiguration tracks (CORS, CRLF, hop-by-hop) and a secrets track: bundles, source maps, env files
- [x] **0.6** Known-answer tests for gf pattern collections
- [x] **0.7** Nuclei templates against the web and OAST worlds
- [x] **0.8** Exposure and takeover tracks, with nuclei and baseline adapters
- [x] **0.9** Holdout seeds, shuffled addresses, seeded hostnames in web worlds, and a scorecard site per release
- [x] **0.10** Traffic traces and `explain`, the scorecard board, precision/recall charts and badges, fuzzing
- [x] **0.11** Versioned file formats, published JSON Schemas, `touchstone lint`
- [x] **0.12** Content discovery, port scanning and service detection tracks
- [x] **0.13** SQL injection on a real database engine
- [x] **0.14** XSS, template injection and command injection
- [x] **0.15** Path traversal, open redirects and parameter discovery
- [ ] **0.16** Crawling, endpoint extraction, fingerprinting, JWT and GraphQL
- [ ] **1.0** Maintainer-reviewed adapters

## FAQ

**Does anything leave my machine?**
Not in Docker mode. Runs happen on internal networks with no route out
and no route to the host, and Touchstone checks both before starting a
tool.

**Is it safe to run a tool I don't trust?**
That's what it's built for. The tool can't reach the host or the
internet, can't write outside its output folder, runs without root or
capabilities, and can't trick Touchstone into reading host files.
[SECURITY.md](SECURITY.md) lists every protection and how it's tested.

**Why are some of the worlds so small?**
Each one tests a single idea. A world with five hosts and a rotating
wildcard says more about a tool than a world with five thousand hosts and
no tricks.

**Can a tool be tuned to pass?**
Not by memorizing the files. Labels, hostnames, planted values and host
addresses all come from the seed, and `-reseed` changes them every run.
Published scorecards use holdout seeds derived from a key only the
maintainer holds, so nobody can tune a tool to the exact worlds it will
be scored on.

**A tool scored badly. Is it broken?**
Maybe, or maybe the adapter runs it wrong. Each result folder keeps the
exact command, stdout, stderr and output file, so you can check.

## Security

[SECURITY.md](SECURITY.md) has the threat model: what a tool under test,
a scenario file and a results folder can and can't do, and how each
protection is checked. If you find a way around one, please report it
privately.

## License

[MIT](LICENSE)
