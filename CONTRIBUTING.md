# Contributing

The two things that make Touchstone better are new worlds and fair adapters.

## A new scenario

1. Copy the closest file in `scenarios/dns/` and change it. The format is
   in [docs/scenarios.md](docs/scenarios.md).
2. `touchstone truth your-file.yaml` to check the answer key.
3. `touchstone selftest your-file.yaml` until it passes.
4. Run a couple of tools against it. If every tool gets 100%, it isn't
   testing anything yet; if every tool gets 0%, the truth is probably wrong.

Each scenario should test one idea, explain in its description why that
idea matters in the real world, and use documentation address ranges for
record values.

## An adapter

See [docs/adapters.md](docs/adapters.md). Use the settings the tool's own
docs recommend, say what you chose in `notes`, and pin the version in
`scripts/install-tools.sh`.

## Code

`make check` runs formatting, vet, the race-enabled tests and every
scenario's self-test. That's what CI runs too.
