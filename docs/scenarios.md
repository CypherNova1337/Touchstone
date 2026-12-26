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

## Origin worlds

An origin world adds a website and the servers that might be hosting it.
The tool gets the public URL and a list of candidate IPs, and has to say
which of them is the real origin behind the front.

```yaml
id: origin/my-case
track: origin
title: One line that says what's being tested.
seed: 2200
world:
  site: {name: Harbor Supply, dynamic: false}
  zones:
    - name: target.test
      records:
        - {name: www, type: A, value: "@edge"}   # "@host" means that host's address
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: edge,   ip: 10.77.0.10, role: front}
    - {name: origin, ip: 10.77.0.51, role: origin, vhost_only: true}
    - {name: shop,   ip: 10.77.0.52, role: lookalike, site: Canyon Goods}
    - {name: lb,     ip: 10.77.0.53, role: default, cert: ["*.target.test"]}
input:
  domain: www.target.test
  candidates: []        # leave out to hand over every host except the front
truth:
  origins: []           # leave out to expect every host with role origin
selftest:
  - {url: "https://www.target.test/", via: origin, status: 200, contains: Harbor Supply}
  - {url: "https://10.77.0.51/",      via: origin, status: 200, contains: Welcome to nginx}
```

Pages are generated from the site name, so every world has its own
believable shop. Two shops with different names share all of their
markup and differ only in words and prices.

### Host roles

| Role | Serves |
|---|---|
| `front` | the site, for any Host header; what the domain resolves to |
| `origin` | the site |
| `lookalike` | another shop (`site:`) on the same template |
| `unrelated` | a blog with different markup altogether |
| `redirect` | a 301 for everything, to `redirect_to` (default: the public URL) |
| `default` | an nginx welcome page |
| `closed` | nothing; connections are refused |
| `dead` | nothing at all; the address doesn't answer |

### Host options

| Option | Effect |
|---|---|
| `vhost_only` | the site only for the right Host header; a default page otherwise |
| `root_redirect` | `/` redirects here (e.g. `/en/`), where the site lives |
| `https_only` | plain HTTP redirects to HTTPS |
| `no_https` | no HTTPS listener |
| `cert` | names on the TLS certificate (front and origin default to the domain) |
| `delay` | wait this long before answering, e.g. `20s` |

Every host is its own container at its own address, listening on 80 and
443 with a fresh self-signed certificate. HTTP probes in `selftest` are
sent to the `via` host with the URL's host name as the Host header and
TLS server name, and redirects are not followed.

## OAST worlds

An OAST world adds a callback collector and targets that may or may not
call back. The tool gets a list of target URLs and the collector's URL,
and has to say which targets really make server-side requests.

```yaml
id: oast/my-case
track: oast
seed: 3200
world:
  site: {name: Juniper Market}
  zones:
    - name: shop.test
      records:
        - {name: www, type: A, value: 192.0.2.10}
    - name: oast.test
      forward: "@collector"          # resolvers pass these queries to the collector
  resolvers:
    - {name: honest, ip: 10.77.0.2}
  hosts:
    - {name: collector, ip: 10.77.0.9,  role: collector, domain: oast.test}
    - {name: app,       ip: 10.77.0.20, role: ssrf, inject: ["header:X-Forwarded-For"]}
    - {name: login,     ip: 10.77.0.21, role: open-redirect, path: "/login?next=/home", inject: ["param:next"]}
input:
  domain: shop.test
selftest:
  - {url: "http://shop.test/", via: app, status: 200}
```

The collector speaks the interactsh protocol, so `interactsh-client -s
http://oast.test` works against it unchanged. It answers DNS for its
domain, records HTTP and DNS callbacks for registered sessions, and keeps
its own log of every callback for the results.

### Target roles

| Role | What it does with its inject points |
|---|---|
| `ssrf` | looks up any hostname it finds and, with `callback: http`, fetches it |
| `reflect` | echoes the values back in the page and never calls out |
| `open-redirect` | redirects the visitor to the URL it was given |
| `default` | ignores everything |

### Target options

| Option | Effect |
|---|---|
| `inject` | where input is read: `header:Name` or `param:name` (`header:Host` reads the Host header) |
| `path` | path and query in the target URL handed to the tool, so tools see the parameter |
| `callback` | `http` (default) or `dns` for a lookup without a connection |
| `callback_delay` | call back this long after the request, up to `2m` |

DNS callbacks reach the collector through the world's resolver, so their
source address is the resolver's, just as on the internet. Each target
makes at most 2,000 callbacks per run, 32 at a time.
