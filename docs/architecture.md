# Architecture

Touchstone has three jobs: build a world, run a tool in it, and grade
what the tool says. Each lives in its own package so they can be tested
on their own.

```mermaid
flowchart LR
    S[scenario.yaml] -->|load, seed, remap| W[zone.World]
    W --> R1[dnsd: honest]
    W --> R2[dnsd: hijack]
    W --> R3[dnsd: flaky]
    subgraph net [internal Docker network, one per run]
        R1
        R2
        R3
        T[tool container]
    end
    T -- queries --> R1 & R2 & R3
    T -->|output file| P[score.Parse]
    W -->|answer key| G[score.Score]
    P --> G
    R1 & R2 & R3 -->|query stats| X[runner.Result]
    G --> X
    X --> C[report: md, html, json, diff]
```

## Packages

| Package | What it owns |
|---|---|
| `internal/scenario` | The YAML format, seeded labels (`{r0}`–`{r9}`), validation, and moving a world into another subnet |
| `internal/zone` | The answer key. Records, RFC 4592 wildcard matching from the closest encloser, CNAME chains, empty non-terminals, and which names are real |
| `internal/dnsd` | A resolver serving one world over UDP and TCP, with hijacking, packet loss, SERVFAIL, rate limits and forced truncation layered on top |
| `internal/webd` | Web hosts: generated shops, look-alikes, redirectors, default pages, tarpits, per-host TLS certificates, SSRF targets, CORS policies, raw CRLF responses and hop-by-hop backends |
| `internal/oastd` | The callback collector for OAST worlds: the interactsh register/poll protocol with RSA-OAEP and AES-CTR, DNS and HTTP listeners, and its own log of every callback |
| `internal/corpus` | Patterns worlds: seeded one-line cases per category, matches and near misses |
| `internal/secrets` | Secrets worlds: seeded secrets and decoys in real formats, and the bundles, source maps and env files they are planted in |
| `internal/world` | Starts a whole world in one process, for self-tests, the test suite and `touchstone serve` |
| `internal/selftest` | Probes that prove a world behaves as written before anything is scored |
| `internal/adapter` | The per-tool YAML: command template, output format, version |
| `internal/runner` | Sealed Docker runs and local runs, limits, timeouts, raw output capture |
| `internal/score` | Output parsing, normalization and grading, including matching redacted and escaped secrets |
| `internal/report` | Aggregation across runs, stability, scorecards and diffs |

## One run, step by step

1. **Load.** The scenario is read, `{rN}` tokens in it and in its
   wordlist become labels derived from `seed + seed-offset`, and the
   resolver addresses move into the run's subnet if one was assigned.
2. **Network.** `docker network create --internal` with the scenario's
   subnet, and with Docker told not to give the host an address on it.
   The runner reads the network back and refuses to continue if it isn't
   internal or if the host has an address in that subnet.
3. **Resolvers and hosts.** One container per resolver
   (`touchstone serve-dns`) and one per listening web host
   (`touchstone serve-web`), each from a read-only mount of the binary,
   at the exact address the scenario names. A `dead` host gets no
   container, so its address never answers.
4. **Self-test.** A short-lived container on the same network waits for
   every resolver's TCP port and sends the scenario's probes. Probes
   carry a private EDNS option so the resolvers leave them out of their
   counts. A failing probe stops the run; the tool is never scored on a
   broken world.
5. **Tool.** The adapter's command runs in its own container as `nobody`,
   with no capabilities, a read-only filesystem, the inputs mounted
   read-only, `/out` and a small `/tmp` writable, 2 CPUs, 2 GB of memory,
   512 processes and the adapter's timeout. Its resolver is set to the trusted one, so a
   tool that ignores `-r` still can't escape the world.
6. **Collect.** Resolvers get SIGTERM and write their query statistics.
   Everything is removed, including the network.
7. **Score.** Output is parsed and every name is graded against the
   world itself, not a hand-written list, so the answer key can't drift
   from what the resolvers actually served.

## Parallel runs

Docker won't create two networks with overlapping subnets. With
`-parallel N`, each worker takes its own /24 out of `-subnet-pool`
(default `10.201.0.0/16`) and every scenario it runs is moved into that
/24 with host numbers kept, so `10.77.0.3` becomes `10.201.4.3` on
worker 4. The world itself is untouched; record values never live on
the network.

## Determinism

Everything random in a world comes from its seed: the labels, which
queries a lossy resolver drops, and which address a rotating wildcard
hands out. Two runs with the same seed see the same world. What's left
over is the tool's own randomness and timing, which is exactly what the
stability score measures.
