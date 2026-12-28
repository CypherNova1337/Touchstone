# Security

Touchstone runs other people's tools, reads scenario and adapter files
that may arrive in pull requests, and reads result folders that may come
from someone else. All three are treated as untrusted.

## Reporting a problem

Please report anything below that doesn't hold privately, through
GitHub's **Report a vulnerability** button on this repository, rather
than in a public issue.

## What a tool under test can't do

In Docker mode, every tool runs in its own container on its own network,
and each of these is enforced, not just configured:

| Protection | How |
|---|---|
| No internet | the network is created `--internal`, and Touchstone reads it back and refuses to run if it isn't |
| No network at all for file-only worlds | secrets worlds start no range, and the tool runs with `--network none` |
| No route to the host | Docker is told not to give the host an address on the network (`inhibit_ipv4`), and Touchstone refuses to run if the host has one anyway |
| Not root | runs as `nobody` (65534) |
| No privileges | every capability dropped, `no-new-privileges` |
| Can't change the system | read-only root filesystem; only `/out` and a 256 MB `/tmp` are writable |
| Can't change its inputs or tools | `/in` and `/opt/tools` are mounted read-only |
| Can't exhaust the machine | 2 CPUs, 2 GB of memory with no swap, 512 processes, and the adapter's timeout |
| Can't fill the disk through output | stdout, stderr and the output file are each cut off at 64 MB |
| Can't make Touchstone read host files | the output file must be a plain file name, is opened with `O_NOFOLLOW`, and must be a regular file, so a symlink planted in `/out` is refused |

`scripts/sandbox-check.sh` proves this on every CI run: it runs a fake
tool that tries to reach the host and the internet, write outside `/out`,
run as root, use capabilities and plant a symlink, and fails the build if
any of it works.

The resolvers, web hosts and the callback collector run Touchstone's own
binary, also with every capability dropped except binding ports below
1024, on a read-only filesystem with process and memory limits. They are
written to survive a hostile tool: every server has read, write and idle
timeouts and header limits; the collector caps sessions (64), stored
interactions (5,000 per session) and request bodies (64 KB) and only
accepts RSA keys of 2048 to 8192 bits; an SSRF target makes at most
2,000 callbacks per run, 32 at a time, and only to hostnames. CRLF
targets write their responses by hand, since that is the bug they
play, and copy at most 2 KB of input into them.

Exposed files in exposure worlds (`.env`, `.git/config`, SQL dumps)
carry made-up credentials and internal addresses that exist nowhere.
Template and command injection worlds run real code execution on
purpose, so the app that does it runs in its own container with no
network (`--network none`), as nobody, with every capability dropped, a
read-only root filesystem, and process, memory and CPU limits. Its only
connection is a Unix socket to the world's web server. Each request is
handled in a forked child with a time limit, and commands are killed
after 25 seconds. Its template engines are wheels pinned by sha256.

A SQL world's database is MariaDB from an image pinned by digest, run
as its unprivileged user with every capability dropped, a read-only root
filesystem, its data in memory, and memory and process limits. The app in
front of it runs at most 16 queries at once, each with a 30-second
limit, so a scanner's SLEEP payloads queue rather than pile up. The
database account is part of the world, not a secret.

The planted secrets are random values in real formats. None of them
work anywhere, and the private key is generated from the scenario's seed.

## What a scenario or adapter file can't do

Everything that ends up in a container name, a file path or a shell
command is validated when the file loads:

- scenario IDs, tracks, resolver names and host names have strict
  patterns, so none of them can climb out of the results folder;
- domains, record names, seeds, CNAME targets and certificate names must
  be valid DNS names, and A/AAAA values must be addresses of that family,
  so nothing shell-shaped reaches an adapter's command line;
- addresses must sit inside the scenario's subnet, be unique, and avoid
  the network, gateway and broadcast addresses;
- hostnames and header names that end up in HTTP traffic are checked,
  so a scenario can't inject its own headers into a response;
- generated file names are plain names (one leading dot allowed, for
  `.env`), sizes are capped at 8 MB, and only known secret and decoy
  kinds are accepted;
- corpus categories come from a fixed list, and listed lines are single
  lines of up to 4 KB;
- wordlists are read from inside the repository only;
- adapter names become folder names and are checked; output files must
  be a plain name inside `{out}`; images can't smuggle in flags.

In local mode, paths substituted into commands are shell-quoted.

## What a results folder can't do

`touchstone report -rescore` re-reads saved output using paths stored in
each `result.json`. It refuses scenario paths that leave the current
folder and output names that aren't plain file names. Scorecards escape
everything that came from scenario files: HTML through Go's
`html/template`, Markdown table cells explicitly.

## Fuzzing

Everything that reads input Touchstone doesn't control is fuzz-tested:
the resolver (any DNS message a tool can send), the callback collector's
API, every web host role, the output and trace parsers, and the scenario
loader. CI fuzzes each of them on every push.

Traces from a results folder are read without following links, as
regular files only, with a size and event cap.

## Holdout keys

The holdout key is read from a file, never from the command line, and
Touchstone warns if other users can read it. It is used only to derive
seeds; results and scorecards carry a 12-character fingerprint of it. In
the release workflow each release gets its own key, an HMAC of the tag
under a repository secret; it is written to a file only the runner user
can read and deleted as soon as the run ends. Tools never see it, and the
secret itself is never written anywhere.

## Supply chain

- Go dependencies are pinned in `go.sum` and checked with `govulncheck`
  in CI, against a current, supported Go release.
- Container images are pinned by digest.
- Tools in `scripts/install-tools.sh` are pinned to a version or commit,
  and tools fetched from git are checked out at an exact commit; Python
  packages are installed with `--require-hashes`.
- GitHub Actions are pinned to commit SHAs, and workflows default to
  read-only permissions.

## Local mode is not sealed

`-local` runs the tool directly on your machine, with your user's
permissions and your network. Use it to write scenarios, not to run
tools you don't trust.
