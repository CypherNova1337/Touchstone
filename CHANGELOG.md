# Changelog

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
