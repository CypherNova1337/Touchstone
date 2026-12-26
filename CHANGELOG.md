# Changelog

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
- `-fail-under precision=…,recall=…,f1=…` exits 3 when a tool falls short.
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
