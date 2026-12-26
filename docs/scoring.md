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

Precision is shown as `–` when a tool reported nothing at all. That's
not 0% precision (it made no mistakes) and not 100% (it made no claims).
A `-fail-under precision=…` gate treats it as a failure.

## Repeats and seeds

`-repeat 3` runs every pair three times with the same seed. Any change
between those runs comes from the tool, since the world is identical,
and shows up as stability below 1 and a recall range.

`-repeat 3 -reseed` gives every run new labels. Use it to make sure a
tool isn't tuned to the public scenario files; stability isn't measured
across different seeds.

## Diffs

`touchstone diff OLD NEW` compares pair by pair, using per-run averages,
so folders with different repeat counts still line up. It flags:

- recall dropping by more than `-tolerance` (default 0),
- wrong answers per run going up by more than half a name,
- a new silent failure or a new error.

Any of those exits with status 3.
