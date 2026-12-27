# File formats

Touchstone reads two kinds of file you write, scenarios and adapters, and
writes two kinds you may read with your own tools, `result.json` and
`scorecard.json`. Each carries a `format` number, and each has a JSON
Schema generated from the code that reads or writes it:

| File | Schema |
|---|---|
| Scenario | [`scenario-1.json`](schema/scenario-1.json) |
| Adapter | [`adapter-1.json`](schema/adapter-1.json) |
| `result.json` | [`result-1.json`](schema/result-1.json) |
| `scorecard.json` | [`scorecard-1.json`](schema/scorecard-1.json) |

The same files are published with the scorecard site, under
`https://cyphernova1337.github.io/Touchstone/schema/`.

## What stays the same

A file that is valid format 1 keeps loading, and keeps meaning the same
thing, in every later Touchstone. Within format 1:

- scenarios and adapters may gain new optional keys. A file that uses
  one won't load in a Touchstone older than the key, which says so, but
  a file that doesn't use it loads everywhere;
- results and scorecards may gain new fields. Read them as you would
  any API response: ignore what you don't know;
- nothing is removed or renamed, and no value changes meaning.

Anything that would break one of those rules is format 2, and Touchstone
goes on reading format 1 next to it. A file with a format number higher
than the running Touchstone knows is refused with a message to upgrade,
never half-read.

A file without a `format` key is read as format 1. `touchstone lint`
asks for one anyway, so the file keeps saying which version it was
written for.

## Editor support

Put the schema on the first line and editors that understand YAML
(VS Code with the Red Hat YAML extension, JetBrains IDEs, Neovim with
yaml-language-server) check the file and complete keys and values as you
type:

```yaml
# yaml-language-server: $schema=https://cyphernova1337.github.io/Touchstone/schema/scenario-1.json
format: 1
id: dns/my-case
```

Every scenario and adapter in this repository starts that way.

## Checking files

```sh
touchstone lint scenarios/my-case.yaml adapters/mytool.yaml
touchstone lint -strict              # every scenario and adapter; warnings fail too
```

`lint` loads each file exactly as a run would, so anything a run would
refuse is an error, with the reason. It also warns about files that load
but make a poor world or adapter: no self-test probes, nothing to find,
an ID that doesn't match its track or folder, a hostname that doesn't
resolve to its host, a duplicate ID, an unknown placeholder in a command,
or a missing version, homepage or timeout. CI runs `lint -strict` on
everything in the repository.
