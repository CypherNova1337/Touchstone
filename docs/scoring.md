# Scoring

## What counts as real

A name is **real** when it exists in the zone on its own, not only
through a wildcard, and resolves to at least one A or AAAA address,
directly or through CNAMEs that stay inside the scenario's zones.

That rules out:

- names that only answer because of a `*` record,
- empty non-terminals: names that exist only because something sits
  below them, and answer NOERROR with no records,
- CNAMEs that dangle or loop,
- anything a hijacking resolver made up.

## How each reported name is graded

Output is normalized first: lowercased, trailing dot removed, and any
scheme, port, path or leading `*.` stripped. Duplicates count once.

| Grade | When |
|---|---|
| **found** | in the expected set |
| **neutral** | a seed, listed in `truth.ignore`, or real but not expected |
| **wrong: wildcard** | under the domain, only exists through a wildcard |
| **wrong: no-address** | in the zone, but never reaches an address: an empty non-terminal, a looping CNAME, or a dangling one not listed in `ignore` |
| **wrong: hijacked** | under the domain, doesn't exist, and a resolver in the tool's list rewrites NXDOMAIN |
| **wrong: nonexistent** | under the domain and doesn't exist |
| **wrong: out-of-scope** | not under the domain at all |

The expected set is `truth.expect` if the scenario gives one, otherwise
every real name under the domain except the seeds.

## Origin worlds

Every reported address is looked up among the world's hosts:

| Grade | When |
|---|---|
| **found** | an origin that was among the candidates |
| **neutral** | not an address at all (a hostname the tool echoed back) |
| **wrong: lookalike, unrelated, redirect, default, closed, dead** | the host's role |
| **wrong: shared-cert** | a non-origin carrying a certificate for the domain |
| **wrong: tarpit** | a non-origin that answers slowly |
| **wrong: front** | the CDN front itself |
| **wrong: out-of-scope** | an address that wasn't a candidate |

Hosts are recorded by name rather than address in `reported_names`, so
stability still works when parallel runs put them on different subnets.
Queries per find counts DNS queries and HTTP requests together.

## OAST worlds

Graded like origin worlds, by host: a target with role `ssrf` is
expected, and any other target reported is wrong, named after its role
(`open-redirect`, `reflect`, `default`). Reporting an open redirect as a
server-side callback is the classic mistake this catches: the scanner
followed the redirect and called its own payload.

Collector sessions and polls count as contact with the range for the
silent-failure check, and toward queries per find.

## Web misconfiguration worlds

Also graded by host, matched by address or by the hostname the target
was handed to the tool under (`targets.txt` lists hostnames when a host
has one). Each host counts once however many findings name it.

| Track | Expected | Neutral |
|---|---|---|
| `cors` | `reflect`, `null`, `prefix`, `suffix`, `unescaped-dot` | `subdomain` (a real weakness, but it needs a takeover or XSS on a subdomain first), `wildcard-creds` (browsers refuse `*` with credentials) |
| `crlf` | `crlf` hosts | none |
| `hbh` | `hbh` hosts | none |

Wrong answers are named after the host's role, or `cors-<policy>` for a
CORS host whose policy is safe: `cors-strict` for a server that only
echoes its own origin, `cors-wildcard` for a public API with `*` and no
credentials. Hosts listed in `truth.ignore` are neutral too.

## Secrets worlds

There are no hosts or resolvers, only files, and the tool runs with no
network at all. Every reported string is compared with every planted
value. It matches when it is:

- the value, or a longer string that contains it,
- a piece of it at least 16 characters long, like one line of a key,
- the value written the way it appears in the file, escaped once inside
  a JavaScript string or twice inside a source map,
- the same after removing whitespace and escaped newlines,
- a redacted form like `AKIA...MNOP (len 20)`: the same first and last
  characters, and the same length.

One report can match several values, such as an AWS key ID printed
together with its secret. Each value counts once.

| Grade | When |
|---|---|
| **found** | a planted secret |
| **neutral** | a `stripe-test` key: whether a test-mode key is worth reporting is a policy choice |
| **wrong: decoy-<kind>** | a planted decoy: AWS's documented example keys, placeholders, publishable keys, hashes, UUIDs, integrity attributes, data URIs |
| **wrong: not-a-secret** | anything else |

The silent-failure check here only asks whether the tool reported
nothing while there was something to find.

## Patterns worlds

Every reported line is reduced to the case file it names
(`case-0042.txt`), and each case counts once. A case that should match is
found; a decoy is wrong, named after its kind (`decoy-collision`,
`decoy-path`, `decoy-aws-example`, `decoy-prose`, ...); anything that
names no case is `not-a-case`.

Recall in parameter categories is measured against a deliberately short
list of names. A collection that lists more names loses nothing for it,
since extra names don't appear in the corpus.

## Exposure worlds

Reported URLs are reduced to a host and a path, with repeated slashes
merged. A path that serves an exposure the host really has is found, once
per kind however many of its paths are reported; `env-example` is
neutral. Anything else on a known host is wrong, named after the host's
catch-all (`catch-all-spa`, `catch-all-ok`, ...) or `not-exposed`.

## Takeover worlds

Each reported name is resolved through the world's zones. It is found
when it lands on a hosting platform that hasn't claimed it, and wrong
otherwise: `claimed`, `quote`, `catch-all-json-404`, the host's role, or
`out-of-scope` for names that weren't targets.

## Content discovery worlds

Reported URLs are reduced to a host and a path; `/admin`, `/admin/` and
`//admin` are the same place, and only the first field of a line counts,
so `/admin [Size: 42]` works. A hidden path is found once; the site root
scores neither way; anything else is wrong, named after the host's
catch-all or `not-there`.

## Port and service worlds

Answers are `host:port`, `host port` or `host:port/tcp`, by address or
hostname. In `ports` worlds an open port is found and a closed one is
wrong (`closed`). In `services` worlds the service name has to match
too, after mapping what scanners call things (`ssl|http` is `https`); a
wrong name is wrong as `is-<service>`, and ports that only accept and say
nothing score neither way.

## Injection worlds

SQL, XSS, template and command injection worlds are graded the same way.
Answers are a URL and the parameter, `http://shop.test/item?id=3 id`; a
URL alone counts when it has a single parameter. A parameter that really
is injectable is found; anything else is wrong, with a reason:

| Reason | Track | Meaning |
|---|---|---|
| `parameterized` | sqli | the query binds the parameter |
| `rejects-quotes` | sqli | quotes are refused and the value sits inside them |
| `escaped` | xss | every character needed to break out where the value lands is escaped |
| `not-html` | xss | the reflection is served as text or JSON |
| `not-in-template` | ssti | the value is passed to the template as a variable |
| `quoted-for-shell` | cmdi | the value is shell-quoted before the command runs |
| `allowlist` | cmdi | only letters, digits and `. _ / -` are accepted |
| `parameter-goes-nowhere` | all | one of the page's other parameters |
| `parameter-not-named` | all | a URL with several parameters, reported without saying which |
| `rejects-traversal` | lfi | `..` is refused and the value is appended to a directory |
| `basename` | lfi | only the file name is kept |
| `redirects-on-site` | redir | the page only ever sends you somewhere on the site |
| `visible-parameter` | params | the parameter is already in the target URL |
| `echoes-everything` | params | the page prints every parameter back, whatever its name |
| `not-read` | params | the page never reads it |
| `no-such-page` | all | not a page in the world |

## Metrics

| Metric | Definition |
|---|---|
| Precision | found ÷ (found + wrong) |
| Recall | found ÷ expected |
| F1 | harmonic mean of the two |
| Silent failure | the tool exited 0 and reported nothing while there was something to find, or the resolvers never saw a single query from it |
| Queries per find | queries the resolvers received ÷ names found |
| Off-target queries | queries for names outside the domain under test |
| Stability | mean Jaccard similarity of the reported names between every pair of runs that used the same seed |

Totals are **micro-averaged**: found, wrong and expected are summed over
every run and scenario before dividing. A world with 20 real names counts
twice as much as one with 10, which matches how a tool behaves on a real
target better than averaging per-scenario percentages.

Precision is shown as `-` when a tool reported nothing at all. That's
not 0% precision (it made no mistakes) and not 100% (it made no claims).
A `-fail-under precision=...` gate treats it as a failure.

## Repeats and seeds

`-repeat 3` runs every pair three times with the same seed. Any change
between those runs comes from the tool, since the world is identical,
and shows up as stability below 1 and a recall range.

`-repeat 3 -reseed` gives every run new labels. Use it to make sure a
tool isn't tuned to the public scenario files; stability isn't measured
across different seeds.

Any run whose seed differs from the file's also deals the hosts'
addresses out again, so an origin or target can't be remembered by its
address. Web, exposure and takeover worlds name their hosts with seeded
labels too.

`-holdout KEYFILE` derives each world's seed from HMAC-SHA256 of the key
and the world's ID. The same key always gives the same worlds, so a run
can be repeated, but without the key nobody can produce them in advance.
Results record a short fingerprint of the key, never the key. Use a new
key for every published run: once results are out, their seeds can be
read from them. The release workflow does this on its own: it derives
each release's key from the `TOUCHSTONE_HOLDOUT_KEY` secret and the tag,
so one secret gives every release fresh seeds.

## Diffs

`touchstone diff OLD NEW` compares pair by pair, using per-run averages,
so folders with different repeat counts still line up. It flags:

- recall dropping by more than `-tolerance` (default 0),
- wrong answers per run going up by more than half a name,
- a new silent failure or a new error.

Any of those exits with status 3.
