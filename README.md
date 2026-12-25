# touchstone

A touchstone is the dark stone people used to rub gold against to see if it
was real. This one does that for recon tools.

Recon tools fail quietly. A subdomain brute-forcer that misses wildcard
DNS will happily hand you 500 hostnames that don't exist. One that can't
handle a dropped packet just finds less, and nothing tells you. Comparing
tools by how many names they find on a live target rewards the noisy ones.

touchstone builds small, fake worlds where the right answer is known, runs a
tool against them, and scores what it reports. Every run happens on a
sealed Docker network, so nothing leaves your machine and results come
out the same every time.

The first track is DNS: brute force and permutation tools against
wildcards (flat, nested and rotating), resolvers that hijack NXDOMAIN,
drop packets, rate-limit, return SERVFAIL or only work over TCP, and CNAME
chains.

## Quick start

Needs Go 1.22+ and Docker.

```sh
git clone https://github.com/CypherNova1337/touchstone
cd touchstone
CGO_ENABLED=0 go build -o touchstone ./cmd/touchstone
./scripts/install-tools.sh          # builds the tools the adapters use into tools/bin

./touchstone run -tool adapters -scenario scenarios
```

That runs every adapter against every scenario and writes
`results/<date-time>/scorecard.md`. Each run also keeps the tool's raw
output, stdout, stderr and the resolvers' query counts next to its
`result.json`, so you can always check a score by hand.

Some other things you can do:

```sh
./touchstone run -tool adapters/puredns.yaml -scenario scenarios/dns/02-wildcard-apex.yaml
./touchstone selftest scenarios                      # check every scenario does what it says
./touchstone truth scenarios/dns/03-wildcard-nested.yaml   # the answer key
sudo ./touchstone serve scenarios/dns/12-hard-mode.yaml    # poke at a world with dig
./touchstone report results/2026-12-25-dns           # rebuild a scorecard
```

On macOS, build a linux copy for the range containers and point at it:
`GOOS=linux CGO_ENABLED=0 go build -o touchstone-linux ./cmd/touchstone`, then
add `-range-binary ./touchstone-linux` to `run`.

`-local` skips Docker: resolvers listen on 127.77.0.x port 53 and the tool
runs straight on your machine. It's handy while writing scenarios, but
it isn't sealed and needs root (or CAP_NET_BIND_SERVICE) for port 53.

## How a run works

1. The scenario is loaded and seeded labels like `{r0}` are filled in.
2. An internal Docker network is created (touchstone refuses to go on if it
   isn't internal), and each resolver starts as its own container at the
   address the scenario gives it.
3. The scenario's self-test probes run. If the world doesn't behave as
   written, the tool isn't scored.
4. The tool runs in a container on the same network with its input files
   mounted, under CPU, memory and time limits.
5. The resolvers write their query counts, everything is torn down, and
   the output is scored.

## What gets measured

- **Precision**: how many of the reported names are real.
- **Recall**: how many of the real names were reported.
- **Wrong answers**, split by why: wildcard noise, hijacked NXDOMAIN,
  names that don't exist, or names outside the target.
- **Silent failures**: the tool exited cleanly and reported nothing even
  though there was something to find, or never sent a single query.
- **Queries per find**: total queries the resolvers saw, divided by real
  names found.

Seeds and names in a scenario's `ignore` list never count either way.

## Layout

```
cmd/touchstone/     CLI
internal/zone/    the DNS world: records, wildcards, CNAMEs
internal/dnsd/    resolver server and its misbehaviours
internal/runner/  docker and local modes
internal/score/   output parsing and grading
internal/report/  scorecards
scenarios/        one YAML file per world
adapters/         one YAML file per tool
lists/            wordlists used by scenarios
docs/             how to write scenarios and adapters
```

## Adding to it

- New world: [docs/scenarios.md](docs/scenarios.md)
- New tool: [docs/adapters.md](docs/adapters.md)

If you maintain one of the tools here and think its adapter doesn't use
it the way it's meant to be used, open an issue. The point is to measure
tools fairly, not to make anyone look bad.

## Roadmap

- **0.1** DNS track (this release)
- **0.2** origin discovery and OAST callback correlation
- **0.3** web misconfigurations (CORS, CRLF, hop-by-hop) and secrets in JS bundles
- **0.4** known-answer tests for pattern files, and a GitHub Action so tool
  authors can run touchstone in CI
- **1.0** stable scenario format and a first public scorecard

## License

MIT
