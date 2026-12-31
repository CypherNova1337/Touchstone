# Writing adapters

An adapter tells touchstone how to start a tool and where to find its answers.
Check one with `touchstone lint` before running it; [formats.md](formats.md)
covers the schema and what the format number promises.

```yaml
# yaml-language-server: $schema=https://cyphernova1337.github.io/Touchstone/schema/adapter-1.json
format: 1
name: puredns
version: v2.1.1
homepage: https://github.com/d3mondev/puredns
tracks: [dns]
notes: Default settings, with the scenario's honest resolver passed as trusted.
run: >
  puredns bruteforce {wordlist} {domain} -q
  -r {resolvers} --resolvers-trusted {trusted} --bin {tools}/massdns
  -w {out}/found.txt
output: {file: found.txt, format: lines}
timeout: 5m
```

`run` goes through `sh -c`, so pipes and `&&` work. Placeholders:

| Placeholder | What it is |
|---|---|
| `{domain}` | the domain under test |
| `{seeds}` | file of known hostnames, one per line |
| `{wordlist}` | file of words, one per line |
| `{resolvers}` | file of resolver IPs the tool should use |
| `{trusted}` | file of resolver IPs that are known to be honest |
| `{resolver}` | the first trusted resolver, for tools that take one IP |
| `{out}` | writable folder; the working directory |
| `{in}` | folder holding the input files |
| `{tools}` | folder of tool binaries, also on `PATH` |
| `{url}` | origin worlds: the public URL, `https://<domain>/` |
| `{candidates}` | origin worlds: file of candidate IPs, one per line |
| `{targets}` | OAST and web worlds: file of target URLs, one per line |
| `{collector}` | OAST worlds: the callback server's URL, for `interactsh-client -s` |
| `{track}` | the scenario's track, for tools that pick a check per run |
| `{files}` | secrets and patterns worlds: the folder holding the world's files |
| `{hosts}` | exposure and takeover worlds: file of target hostnames, one per line |
| `{category}` | patterns worlds: the category under test, like `redirect` or `aws-keys` |

## Output

`format: lines` takes the first whitespace-separated field of each line,
so `www.target.test. A 192.0.2.1` and `www.target.test [A] [192.0.2.1]`
both work. For origin worlds the answers are addresses, and URLs like
`https://10.77.0.51:443/` are reduced to the address. `format: jsonl` reads one JSON object per line and takes the
key named in `field`. Leave `file` out to read the tool's stdout instead.

Names are lowercased, and trailing dots, schemes, ports and paths are
dropped before scoring, so tools don't lose points for formatting.

Secrets worlds are the exception: each line, or the JSON `field`, is
kept whole, since the answer is the secret itself. `field` can be a
dotted path like `evidence.match`. Redacted output such as
`AKIA...MNOP (len 20)` is matched by its ends and length.

## Where the tool runs

By default the command runs in the base image (`debian:bookworm-slim`)
with `tools/bin` mounted at `/opt/tools` and on `PATH`. Build static
linux binaries into `tools/bin` (see `scripts/install-tools.sh`). If a
tool needs its own environment, set `image:` to an image that has it.

With `-local`, the command runs on your machine instead, with `tools/bin`
put first on `PATH`.

## Being fair

Use the settings a careful user would pick from the tool's own docs, and
say so in `notes`. If you maintain a tool and think its adapter is wrong,
open an issue or send a fix. Once you've checked it, set
`maintainer_reviewed: true`; scorecards mark unreviewed adapters.
