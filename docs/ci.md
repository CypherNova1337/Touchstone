# Running Touchstone in your tool's CI

If you maintain a recon tool, Touchstone can run on every pull request
and fail the build when your tool starts reporting junk or missing hosts
it used to find.

## 1. Add an adapter to your repository

Copy the closest one from [`adapters/`](../adapters) into your repo,
for example `.touchstone/adapter.yaml`, and point `run` at your binary.
[adapters.md](adapters.md) has the details.

## 2. Add a workflow

```yaml
name: touchstone

on: [pull_request]

jobs:
  score:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      - name: Build a static linux binary
        run: mkdir -p .touchstone/bin && CGO_ENABLED=0 go build -o .touchstone/bin/mytool .
      - uses: CypherNova1337/touchstone@main
        with:
          adapter: .touchstone/adapter.yaml
          tools-dir: .touchstone/bin
          track: dns
          repeat: '2'
          fail-under: precision=0.95,recall=0.8
```

The scorecard shows up in the job summary, and the full results folder,
raw output included, is uploaded as the `touchstone-results` artifact.

## 3. Catch regressions instead of absolute scores

Thresholds are blunt. To fail only when something gets worse, keep the
results of your main branch and compare against them:

```yaml
      - uses: CypherNova1337/touchstone@main
        id: ts
        with:
          adapter: .touchstone/adapter.yaml
          tools-dir: .touchstone/bin
      - uses: actions/download-artifact@v4
        with:
          name: touchstone-baseline
          path: baseline
      - run: $RUNNER_TEMP/touchstone diff -tolerance 0.02 baseline ${{ steps.ts.outputs.results }}
```

`diff` exits 3 on a regression, which fails the step.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | everything ran and passed |
| 1 | Touchstone itself couldn't run (bad flags, Docker missing, broken scenario) |
| 3 | a `-fail-under` threshold or a `diff` regression failed |
