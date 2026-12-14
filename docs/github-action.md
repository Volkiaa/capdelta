# GitHub Action reference

This page documents every input, output, and step of the capdelta GitHub Action. Back to the [README](../README.md).

## Action inputs

| Input           | Default               | Behavior                                                                       |
| --------------- | --------------------- | ------------------------------------------------------------------------------ |
| `github-token`  | `${{ github.token }}` | Reads repository contents, posts the PR comment, and uploads reports           |
| `lockfile-path` | `package-lock.json`   | One repository-relative npm `package-lock.json`                                |
| `fail-on`       | `CRITICAL`            | Inclusive threshold: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, or `none`    |
| `base-ref`      | PR base SHA           | Optional base Git ref override, resolved to an immutable commit                |
| `config-path`   | empty                 | Optional `.capdelta.yml` path, read from the base commit, not from the PR head |
| `strict`        | `false`               | Fails the Action when any changed content remains unanalyzed                   |
| `intel-url`     | empty                 | Optional shared intelligence feed URL (https, or http on loopback only)        |

## Action outputs

| Output             | Behavior                                                                         |
| ------------------ | -------------------------------------------------------------------------------- |
| `status`           | `no-op`, `passed`, or `failed`, matching the gate, operational, and strict state |
| `artifact-id`      | GitHub artifact ID for the complete JSON report                                  |
| `highest-severity` | Highest observed severity, or `none`                                             |
| `strict-failed`    | `true` when `strict` found unanalyzed content, otherwise `false`                 |

## Workflow permissions

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write
```

`contents: read` is required in every workflow. `pull-requests: write` lets the
Action post or update the sticky comment, and `security-events: write` lets it
upload SARIF to code scanning. When a write is refused, the Action warns and
keeps the JSON artifact and job summary instead of failing on the report
delivery.

## What the Action does

1. takes the no-op path when the configured lockfile did not change;
2. retrieves the base lockfile, head lockfile, and base config through the GitHub Contents API at immutable base/head commits (falling back to the checked-out lockfile only for fork PRs when the API returns 403/404);
3. uploads the complete schema-v5 JSON report as the `capdelta-report` artifact (or `capdelta-report-<slug>` for non-default `lockfile-path`); `summary.gateSeverity` holds exactly what `fail-on` evaluates
   (unsuppressed findings, lockfile findings, and integrity mismatches), while
   `summary.bySeverity` keeps every capability and signal finding, suppressed
   ones included;
4. uploads SARIF 2.1.0 to code scanning when permissions permit; tarball
   integrity mismatches appear as `CAPDELTA-INTEGRITY-MISMATCH` results located
   at the configured `lockfile-path`, with no line, since the package itself
   was not analyzed;
5. creates or updates a 60,000-character-capped sticky summary comment scoped per `lockfile-path`; and
6. applies `fail-on` only after report delivery, and fails the job for an
   operational failure (ADR-018) even under `fail-on: none`.

Both the base and head lockfiles are fetched through the Contents API at their immutable PR SHAs (`context.baseSha` and `context.headSha`), so `fetch-depth: 1` is enough and default merge-commit checkouts cannot leak base-branch drift. For fork PRs where the head repository is inaccessible (403/404), the Action falls back to reading the checked-out head lockfile. The CLI's `--repo` mode likewise fetches both sides through the Contents API and needs no checkout at all.

## Example workflow

```yaml
name: capdelta

on:
  pull_request:
    paths:
      - package-lock.json

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: Volkiaa/capdelta@a8edaf8bd6d0bc5787833c29e0f3d5cb4292116f # v0.1.0
        with:
          github-token: ${{ github.token }}
          fail-on: CRITICAL
```

Pin the Action to a reviewed full commit SHA rather than a mutable branch or
tag. The example pin above is the repository's currently dogfooded immutable
Action revision; review and update it deliberately when adopting a newer one.

## Fork and Dependabot pull requests

A pull request from a fork runs with a read-only token. capdelta then writes the
same inert summary to the job summary, retains the JSON artifact, and relies on
the job conclusion for status; it skips the comment, SARIF, and other writes it
cannot perform and says so in a warning. Every other pull request, Dependabot
included, attempts the writes and degrades to the job summary when the token
lacks a permission (ADR-020). Never work around this with
`pull_request_target` while checking out untrusted PR-head code.

If dependency updates can auto-merge, make the capdelta job a required status
check so a bump cannot merge before the configured gate runs.

## Monorepos with several lockfiles

`lockfile-path` names exactly one lockfile per job. Run a matrix, one job per
npm workspace, so each lockfile gets its own report, SARIF upload, and gate:

```yaml
jobs:
  review:
    strategy:
      fail-fast: false
      matrix:
        lockfile:
          - package-lock.json
          - packages/app/package-lock.json
          - packages/api/package-lock.json
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: Volkiaa/capdelta@a8edaf8bd6d0bc5787833c29e0f3d5cb4292116f # v0.1.0
        with:
          github-token: ${{ github.token }}
          lockfile-path: ${{ matrix.lockfile }}
          fail-on: CRITICAL
```

Each `lockfile-path` gets its own artifact name (`capdelta-report-<slug>`) and its own scoped sticky comment marker, so matrix jobs can review multiple lockfiles in parallel without overwriting each other's comments or artifacts. Each job still applies `fail-on` to its own lockfile.

## Intelligence feed

`intel-url` queries a compatible HTTP intelligence feed for artifacts confirmed malicious. It sends only the artifact digest; a confirmed match adds a CRITICAL lockfile finding, and an unreachable service becomes a warning. Like the CLI flag, it is an input only and is never read from `.capdelta.yml` (ADR-015, ADR-041).

## Shallow clones

The Action fetches lockfiles via the GitHub Contents API, so `fetch-depth: 1` is enough. When you also drive the CLI in the same workflow, set `fetch-depth: 0` on `actions/checkout`; the CLI resolves `--base` with `git rev-parse`, which fails in a shallow clone that does not contain the base commit.
