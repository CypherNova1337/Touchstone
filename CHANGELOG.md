# Changelog

## 0.15.0

Path traversal, open redirect and parameter discovery tracks:

- `lfi` hosts read `base + value + suffix` from a make-believe
  filesystem, as a plain file read or as PHP's `include()`, which runs
  PHP files, prints others, reads source through `php://filter` and
  refuses remote and `data:` wrappers. Filters strip `../` once, refuse
  `..`, keep the file name or allow a list; some pages decode the value a
  second time. Errors are PHP's and Node's own, a generic 404, or
  nothing. Nothing on the machine running the range is ever read.
- `redir` hosts redirect by 302, meta refresh or script, behind the
  checks people write: starts with a slash, contains the domain, host
  ends with the domain, and ones that hold, including a relative check
  that knows browsers read `/\` and `/<tab>/` as `//`.
- `params` hosts read hidden parameters that reflect, add content, change
  the status, add a header or redirect, next to pages that echo every
  parameter and pages that are never the same twice.
- Thirteen worlds, and adapters for LFI-Machine, Arjun, paramvoid,
  nuclei's LFI and redirect DAST templates, and a plain Location-header
  check as the baseline.

## 0.14.1

- SQL worlds' shop data always holds every product word, kind and
  category and a fixed set of users, whatever the seed. The seed only
  decides the order, the prices and the rest. Before, a holdout seed
  could leave a world's sample value matching nothing, so a search page
  returned no rows and boolean-blind detection had nothing to compare.
  The v0.14.0 release scorecard showed it: SmartSQL and sqlmap both
  missed `sqli/waf`'s search there, while finding it on the regular seed.

## 0.14.0

XSS, template injection and command injection tracks:

- `xss` hosts reflect a parameter into page text, double, single or
  unquoted attributes, a JS string, a link, a text area or a comment,
  with no escaping, full HTML escaping, angle brackets only, backslashed
  quotes or a once-only script-tag stripper, served as HTML, text or
  JSON. Truth follows from where the value lands and what is escaped.
- `ssti` and `cmdi` hosts are served by an app running real Jinja2, Mako
  and Tornado templates and a real shell, in a container with no network
  at all, as nobody, read-only, reached only through a Unix socket. Its
  template engines are wheels pinned by sha256. Pages show their output,
  only success or failure, or nothing; pass input as a variable or
  shell-quote it; or sit behind a blocklist or an allowlist.
- Sixteen worlds whose self-tests prove each injection: rendered
  payloads for XSS, and code execution reading the world's flag for
  templates and commands.
- Adapters for dalfox, kxss, SSTImap, commix, and nuclei's DAST templates
  for XSS, SSTI and SQL injection.
- One scorer for every injection track, by host, page and parameter,
  with reasons for wrong answers (`escaped`, `not-html`,
  `not-in-template`, `quoted-for-shell`, `allowlist` and the SQL ones).
- App pages read parameters the way PHP or Flask do: a raw `;` in a value
  is kept instead of dropping the pair, as Go's parser does.
- App pages allow 75 seconds per response, so time-based checks that
  verify with long delays can finish.
- A safe command page must put `{}` outside quotes: shell-quoting a value
  inside a quoted string undoes the quotes. commix found that one.
- `explain` now gives the scorer's reason for every wrong answer; it was
  attached after the explanation was written.

First results: dalfox and commix find everything with nothing wrong.
SSTImap misses blind Jinja2, because its Jinja2 plugin has no
time-based payload of its own and falls back to a bare Python one that a
template prints as text.

## 0.13.0

SQL injection track:

- `database` hosts are a real MariaDB (pinned by digest, unprivileged,
  read-only, data in memory) seeded with a small shop and a secrets flag.
  `sqli` hosts are apps whose endpoints paste a parameter into a query,
  showing rows, only found or not, or nothing, with verbose, generic or
  hidden errors; or bind it (`safe`), refuse quotes, sit behind a keyword
  filter, or carry parameters that go nowhere.
- Truth comes from the query: quote rejection protects a quoted value,
  not a number.
- Eight worlds whose self-tests prove each injection by pulling the
  seeded flag out with UNION or EXTRACTVALUE, and adapters for sqlmap,
  ghauri and SmartSQL.
- `explain` says how many requests reached a page and what it did with
  them: blocked, rejected, errors.
- SQL worlds start their database in Docker for `selftest` and `serve`
  too, on loopback only.

First results: ghauri finds every injection; sqlmap misses the LIKE
search behind the filter. The worlds turned up three SmartSQL bugs,
fixed on its side: a UNION false positive on parameterised pages, no
ORDER BY detection, and LIKE wildcards sent unencoded. With those fixes
it finds all of them with nothing wrong.

## 0.12.0

Content discovery track:

- `app` hosts can list hidden `paths`, directories and files, each with
  its own status; directories redirect to their slash like nginx.
- New catch-alls: `soft-404` (200 naming the path, with a fresh request
  id) and `wildcard-php`; `rate_limit` answers 429 with Retry-After.
- Seven worlds, a shared content wordlist with seeded names, and
  adapters for ffuf (with and without `-ac`), gobuster and feroxbuster.

Port scanning and service detection tracks:

- `ports` hosts listen on chosen ports with services that speak their
  protocols: OpenSSH, vsFTPd, Postfix, Dovecot (POP3, IMAP, IMAPS), nginx
  over HTTP and TLS, Redis, MySQL, and silent listeners. Every other port
  is closed.
- TCP self-test probes, connection traces and `explain` support.
- Nine worlds; adapters for naabu and nmap (default and full range),
  nmap service detection and RustScan.

Also:

- Fixed: the content and exposure scorers read whole lines, so a tool
  that prints the size or redirect after the URL scored nothing.
- The Docker range now waits for a `ports` host on its first open port
  instead of port 80.
- Fuzz test for the service emulators.

## 0.11.0

- Scenarios, adapters, `result.json` and `scorecard.json` carry a
  `format` number. A file newer than the running Touchstone is refused
  with a message to upgrade; a file without one is read as format 1.
  [docs/formats.md](docs/formats.md) says what format 1 promises.
- JSON Schemas for all four in `docs/schema`, generated from the Go types
  with their comments as descriptions, checked against the code by a
  test, and published with the scorecard site. Every shipped scenario and
  adapter names its schema on the first line, for editor checking and
  completion.
- `touchstone lint` checks scenario and adapter files: everything a run
  would refuse, plus duplicate IDs, worlds with nothing to find or no
  self-tests, hostnames that don't resolve to their host, unknown
  placeholders and missing metadata. `-strict` fails on warnings; CI uses
  it.

## 0.10.4

- The version comes from the build: the tag for release builds and
  `go install`, the git commit for a build from a checkout. No version
  number is written in the code any more.
- v0.10.3 was tagged on the commit before its changes were merged, so its
  release still shows 0.10.0 and the old holdout key. 0.10.4 carries
  everything listed under 0.10.3.

## 0.10.3

- Release builds take their version from the tag, so binaries and the
  scorecard site always show the version they were released as.
- Each release derives its own holdout key from the secret and the tag,
  so published seeds are never reused between releases.
- The README links the live scorecard.

## 0.10.0

- Traffic traces: resolvers and web hosts record every query and request
  a tool makes, with what they answered, into `range/*.trace.jsonl` (up to
  100,000 events per server).
- `touchstone explain` reads them back for every wrong or missed answer
  and says what happened: never asked, every attempt failed, got a real
  answer and left it out, believed a hijacked NXDOMAIN, never retried
  truncated answers over TCP, asked for A when the host only has AAAA,
  followed CNAMEs that loop, took a catch-all page for an exposed file,
  stopped before a delayed callback. `-json` gives everything.
- The scorecard site has a new look, a board of every tool's F1 on every
  track, a precision/recall chart per track, and SVG badges per tool and
  track for README files. Local HTML scorecards share the palette.
- Fuzz tests for the resolver, the callback collector, every web host
  role, the output and trace parsers and the scenario loader, run in CI.
- Fixed: `report -rescore` lost track of where a Docker run had moved its
  world, so origin answers were re-graded against the wrong addresses.
  Results now record the run's subnet. Results from earlier versions
  still can't be re-graded correctly in origin worlds.

## 0.9.0

- Holdout seeds: `touchstone run -holdout KEYFILE` derives every world's
  seed from a secret key, so published scores come from worlds nobody
  could have prepared for. Results and scorecards record only a
  fingerprint of the key.
- Any run with a seed other than the file's shuffles host addresses
  among the hosts, and probes follow their hosts.
- Web, exposure and takeover worlds name their hosts with seeded labels,
  so a hostname no longer gives away the answer. Labels now go up to
  `{r19}`; the first ten are unchanged.
- `touchstone site` builds a static scorecard site from a results
  folder: a leaderboard per track, a full scorecard per track and the
  JSON behind them.
- Releases now run every adapter on every world, with holdout seeds when
  the `TOUCHSTONE_HOLDOUT_KEY` secret is set, attach `scorecard.json` to
  the release and publish the site to GitHub Pages.

## 0.8.0

Exposure track:

- Hosts can expose `.git`, `.env`, `.env.example` (neutral), phpinfo,
  Apache server-status, Spring actuator env, `.DS_Store`, a listed backup
  folder and SQL dumps, each with real content and content type.
- Catch-all behaviours for every other path: single-page app, login
  wall, empty 200, `OK`, nginx-style dotfile 403, and JSON 404.
- Four worlds; adapters for nuclei's exposure templates and a status-200
  baseline. Scored per host and kind of exposure.

Takeover track:

- `service` hosts play GitHub Pages, S3, Surge and Read the Docs, with
  their real unclaimed pages for any name they haven't `claimed`; `quote`
  hosts are help articles that quote those pages. Worlds carry the
  platforms' DNS, so CNAME chains resolve as they do on the internet.
- `input.targets` lists the names handed to the tool; `{hosts}` is the
  same list as plain names.
- Four worlds; adapters for nuclei's takeover templates and a
  fingerprint-grep baseline. subzy isn't included: it fetches its
  fingerprints from GitHub on every run and won't start without them.

Also:

- Fixed: moving a world into another subnet now also moves the addresses
  its DNS self-test probes expect.
- Web hosts merge repeated slashes in paths, as nginx does by default.
- `list` and `truth` describe exposure and takeover worlds.
- CI runs both tracks with their baselines as a smoke test.

## 0.7.0

- Nuclei adapters for the CORS, CRLF and OAST tracks, with nuclei
  v3.11.1 and templates pinned at v10.5.4. Templates run with nuclei's
  own defaults, update checks off and the world's resolver; the OAST
  adapter points nuclei's interactsh client at the world's collector.
- Fixed: the `suffix` CORS policy now compares against the domain under
  test, as the real-world `endsWith("example.com")` bug does. It used to
  compare against the API's own hostname, where a matching origin like
  `evilapi.shop.test` can't be registered by anyone outside the domain.
  `cors/bypasses` gets a self-test probe for it.
- `SKIP_NUCLEI=1` leaves the nuclei build out of `install-tools.sh`.
- Fixed: a DNS server bound to a free port could fail with "address
  already in use" when the UDP port it got was taken for TCP, which made
  `selftest` fail now and then. It tries another port.

## 0.6.0

Patterns track:

- Worlds made of a category and a corpus of one-line cases, a file each,
  generated from the seed. Six parameter categories test that a pattern
  finds the name as a parameter, not inside a longer name, a path or a
  value. Eleven secret categories test real formats against example keys,
  placeholders, shortened tokens, hashes and plain English.
- Seventeen worlds. Scenarios can add their own `match`, `nomatch` and
  `neutral` lines.
- Adapters for three gf collections: GF_Patterns, 1ndianl33t's
  Gf-Patterns and the examples that ship with gf. `scripts/gfgrep.py`
  runs a pattern file exactly the way gf does, since gf finds its
  patterns through the password database, which a tool running as nobody
  doesn't have.
- `{category}` placeholder; `truth` lists a corpus and can write it out;
  `selftest` checks a corpus doesn't contradict itself.
- CI gates on GF_Patterns for the patterns track.

## 0.5.0

Web misconfiguration tracks:

- `cors`: JSON APIs with nine CORS policies, relative to their own
  hostname: reflected origins, `null`, prefix and suffix matches, a regex
  with an unescaped dot, subdomain trust, strict, and two wildcards.
  Subdomain trust and `*` with credentials score neutral.
- `crlf`: targets that copy a parameter, header or the path into a
  response header, written by hand so line breaks survive, with a
  `unicode` mode that only falls to the U+560D/U+560A trick, and a
  `crlf-safe` decoy.
- `hbh`: a backend behind a proxy that drops headers named in
  `Connection`, and `jitter` pages whose size changes on every request.
- Targets can carry a `hostname`, which `targets.txt` uses and scoring
  understands. Self-test probes can send headers and check response
  headers.
- Eight worlds, and adapters for webscan, Corsy and crlfuzz.

Secrets track:

- Worlds made only of files: minified bundles, source maps, config and
  env files, generated from the seed with thirteen kinds of secret in
  real formats (including a real RSA key) and eleven kinds of decoy.
- The tool runs with no network at all, and no range is started.
- Scoring matches values whole, in part, escaped, with whitespace
  removed, or redacted to their first and last characters and length.
- Six worlds, and adapters for secretscan, gitleaks and trufflehog.
- `touchstone truth` prints a secrets world's planted values, and
  `-files DIR` writes its files out. It also lists the hosts of web
  worlds with what each one is scored as.

Also:

- `{track}` and `{files}` placeholders. Braces in an adapter's command
  that aren't a placeholder, like a Python dict, are left alone.
- Python tools share one hash-pinned requirements file,
  `scripts/python-requirements.txt`. Tools that aren't packaged are
  fetched at an exact commit.
- CI gates on webscan for the web tracks and secretscan for secrets.

## 0.4.0

OAST track:

- An interactsh-compatible callback collector (`internal/oastd`): real
  interactsh clients register with it, get payload domains and poll for
  encrypted interactions, while it keeps its own log of every callback.
- New target roles: `ssrf` (looks up or fetches what it finds in its
  inject points, optionally after a delay), `reflect` and
  `open-redirect`. Zones can forward to the collector so DNS callbacks are
  recorded.
- Seven OAST worlds, adapters for NovaLure 2.4.0 and a header-spray
  baseline, `{targets}` and `{collector}` placeholders, and the OAST track
  in CI.

Security hardening, also in this release. Touchstone runs untrusted tools and reads files
from pull requests, so this release closes every gap found in a review
of both:

- **Fixed: a tool could reach services on the host.** Internal Docker
  networks still gave the host an address on the bridge. Networks are
  now created with `inhibit_ipv4`, and Touchstone refuses to run if the
  host has an address on a run's network anyway.
- Tool containers run as `nobody` with every capability dropped,
  `no-new-privileges`, a read-only root filesystem, a small `/tmp`, and
  memory, swap, CPU and process limits. Range containers keep only the
  right to bind low ports.
- A tool's output file is opened with `O_NOFOLLOW` and must be a regular
  file, so a symlink in `/out` can't make Touchstone read a host file.
  Output, stdout and stderr are capped at 64 MB.
- Strict validation of everything in scenario and adapter files that can
  reach a path, container name or shell command; wordlists must live
  inside the repository; local-mode paths are shell-quoted.
- `report -rescore` refuses paths in `result.json` that leave the
  current folder. Markdown scorecards escape scenario text.
- Web hosts have read, write and idle timeouts and a header size limit.
- Go 1.27.5 toolchain (go 1.26 minimum) and updated dependencies:
  `govulncheck` now reports nothing, down from 46 standard-library and
  11 package vulnerabilities.
- Images pinned by digest, massdns pinned to a commit, Python packages
  installed with `--require-hashes`, GitHub Actions pinned to commit SHAs,
  read-only workflow permissions.
- CI runs `govulncheck` and `scripts/sandbox-check.sh`, which runs a fake
  tool that tries every escape above and fails the build if one works.
- SECURITY.md now documents the threat model.

- dns-helix adapter and install script moved to 1.2.0.
- `touchstone run` checks that Docker is reachable before starting, instead
  of recording every run as an error.

## 0.3.0

- Origin-discovery track. Worlds now hold web hosts as well as
  resolvers: a CDN-style front, the real origin, and decoys that are
  look-alike shops on the same template, unrelated sites, redirectors,
  default pages, boxes carrying the target's wildcard certificate,
  tarpits, closed ports and dead addresses. Origins can be name-only,
  HTTPS-only or redirect `/` elsewhere, and sites can change on every
  request.
- Ten origin scenarios, from `origin/basic` to `origin/hard-mode`.
- Adapters for VoidOrigin, hakoriginfinder and a naive exact-hash
  baseline.
- Wrong origin answers are graded by what the host really is, and
  HTTP requests count toward queries per find and silent-failure checks.
- Self-tests can probe web hosts (`url`, `status`, `contains`, `missing`).
- Zone records can point at a host by name (`value: "@edge"`), so worlds
  keep working when parallel runs move them to another subnet.
- `touchstone serve` also runs a world's web hosts (`-http-port`,
  `-https-port`), and `touchstone list` shows origin worlds.
- Fix: stability compared runs by address, which differ between
  parallel workers. Hosts are now compared by name.

## 0.2.0

- Parallel runs with `-parallel N`. Each run gets its own /24 from
  `-subnet-pool` so the sealed networks never overlap.
- `-repeat N` and `-reseed`: repeat every pair, optionally with fresh
  seeded labels each time. Scorecards show the recall range across runs
  and a stability score for runs that shared a seed.
- `-fail-under precision=...,recall=...,f1=...` exits 3 when a tool falls short.
- `touchstone diff OLD NEW` lists what got better or worse between two
  result folders and exits 3 on regressions.
- Scorecards are now written as Markdown, HTML and JSON.
- Resolvers count off-target queries: names outside the domain under test.
- `touchstone list` prints the scenario catalogue.
- A GitHub Action (`action.yml`) for running Touchstone in a tool's own CI.
- New scenarios: `dns/ipv6-only` and `dns/nodata-and-loops`.
- Self-test probes are tagged and no longer counted as tool traffic.

## 0.1.0

- DNS track: twelve scenarios covering wildcards, misbehaving resolvers
  and CNAME chains.
- Sealed Docker runner, local runner, scorer and Markdown scorecard.
- Adapters for massdns, puredns, shuffledns, dnsx, alterx with dnsx, and
  dns-helix.
