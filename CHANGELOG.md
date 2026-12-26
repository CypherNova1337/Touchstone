# Changelog

## Unreleased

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
