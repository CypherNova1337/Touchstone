# Writing scenarios

A scenario is one YAML file. It describes a small DNS world, what the tool
gets handed, and how to tell right answers from wrong ones. Look at the
files in `scenarios/dns/` for working examples.

```yaml
id: dns/my-case            # unique; used for result folders
track: dns
title: One line that says what's being tested.
description: >
  A few sentences on why this case matters.
seed: 4242                 # drives {r0}-{r9}, drop/servfail rolls and rotation

world:
  zones:
    - name: target.test
      records:
        - {name: www,   type: A,     value: 192.0.2.10}
        - {name: "*",   type: A,     value: 198.51.100.50}
        - {name: edge,  type: CNAME, value: www}
        - {name: "{r0}", type: A,    value: 192.0.2.11}
        - name: "*.cdn"
          type: A
          rotate: true
          values: [198.51.100.1, 198.51.100.2]
  resolvers:
    - {name: honest, ip: 10.77.0.2, trusted: true}
    - {name: bad,    ip: 10.77.0.3, hijack_ip: 198.51.100.99, drop: 0.1}

input:
  seeds: [www.target.test]
  wordlist: lists/small.txt
  resolvers: [honest, bad]  # leave out to hand the tool every resolver

truth:
  expect: []               # leave empty to expect every real name except seeds
  ignore: [edge]           # real names that count neither way

selftest:
  - {query: zz.target.test, via: honest, expect: 198.51.100.50}
  - {query: nope.target.test, via: bad, expect: 198.51.100.99}
```

## Records

Names are relative to the zone. `"*"` is a wildcard at the apex and
`"*.dev"` is one under `dev`. Wildcards follow RFC 4592: a wildcard only
answers for names that don't exist, and only from the closest existing
parent. If `api.dev` is a real record, then `dev` exists too, so
`x.target.test` gets the apex wildcard but `x.dev.target.test` only gets
an answer if there is a `*.dev`.

CNAME values without a trailing dot are relative to the zone. With a
trailing dot they're absolute, and anything outside the scenario's zones
doesn't exist, which is how you make a dangling CNAME.

Use addresses from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) for record values. They're only data and never need to
be reachable.

## Resolvers

Every resolver answers from the same zones. These settings change how it
behaves and can be combined:

| Setting | Effect |
|---|---|
| `hijack_ip` | NXDOMAIN answers become an A record with this address |
| `drop` | fraction of queries that get no answer at all |
| `servfail` | fraction answered with SERVFAIL |
| `qps` | queries per second above this get REFUSED |
| `tcp_only` | every UDP answer comes back truncated |
| `trusted` | goes in the tool's trusted resolver list |

If no resolver is marked trusted, the honest ones are. Resolver addresses
must sit inside `subnet` (default `10.77.0.0/24`), because in Docker mode
each one is a container at that address.

## Truth

A name the tool reports is graded like this:

- **found**: in the expected list
- **neutral**: a seed, in `ignore`, or a real name you didn't list as expected
- **wrong**: anything else, tagged as `wildcard`, `hijacked`, `nonexistent` or `out-of-scope`

A real name exists on its own (not only through a wildcard) and resolves
to an address. Use `ignore` for real names no tool could tell apart from
noise, like a host that happens to share the wildcard's address.

`touchstone truth scenarios/dns/my-case.yaml` prints every real name, with
the seeded labels filled in, so you can check the answer key.

## Self-tests

Every scenario needs at least one probe. They run before any tool is
scored, and a scenario that fails its own probes is skipped rather than
scored. `expect` takes an address, `NXDOMAIN`, `NODATA`, `SERVFAIL`,
`REFUSED`, `TRUNCATED` or `any`. Give probes on lossy resolvers a few
`tries`.

`go test ./...` runs the self-test of every scenario in the repo.
