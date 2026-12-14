# capdelta

Review what an npm dependency gained between two lockfiles.

[![CI](https://github.com/Volkiaa/capdelta/actions/workflows/ci.yml/badge.svg)](https://github.com/Volkiaa/capdelta/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Volkiaa/capdelta/badge)](https://scorecard.dev/viewer/?uri=github.com/Volkiaa/capdelta)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Traditional vulnerability scanners ask whether a version is already known to be
vulnerable. capdelta asks a different question: **what can the new version do
that the old version could not?** A newly added install script, process launch,
network client, secret-file read, or dynamic-code primitive is review-worthy
before a CVE exists.

> **Status: v0.1.0.** Published as an npm CLI (`npx capdelta`) and GitHub Action.
> Static-only analysis — no dependency code is ever executed.
> See [docs/eval/2026-10-24/README.md](docs/eval/2026-10-24/README.md) for measured false-positive and recall baselines.

## Quick start

Requirements: Node.js 22 or newer, npm, and Git (for local `--base` mode). Run directly with `npx capdelta` (the GitHub modes read `GITHUB_TOKEN` to avoid the API rate limit):

```bash
# A GitHub pull request, without cloning it
npx capdelta --repo owner/name --pr 42

# Two branches of a GitHub repository
npx capdelta --repo owner/name --base main --head feature

# Your working tree against a Git base revision
npx capdelta --base main

# Two lockfiles on disk, with no Git (--new-lockfile alone is first-run mode)
npx capdelta --old-lockfile old-package-lock.json --new-lockfile package-lock.json

# Machine-readable output in a file
npx capdelta --base main --format json --output report.json
```

Every mode accepts `--format text|json|sarif`, `--output <path>`, `--lockfile
<path>` for a non-default lockfile, and `--config <path>` for the allowlist.
The full reference for flags, exit codes, allowlists, and unanalyzable
exceptions is in [docs/cli.md](docs/cli.md).

## GitHub Action

Pin the Action to a reviewed full commit SHA rather than a mutable branch or
tag:

```yaml
on:
  pull_request:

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

The Action retrieves the base lockfile and policy through the GitHub Contents
API at an immutable base commit, uploads the JSON report as an artifact and
SARIF when permissions allow, and keeps one sticky summary comment per pull
request. Fork pull requests run read-only, so the Action falls back to the job
summary and artifact. Every input, output, permission, fork behavior, and
monorepo matrix is in [docs/github-action.md](docs/github-action.md).

## What capdelta detects today

capdelta analyzes every direct and transitive npm package whose resolved
lockfile artifact changed. Removed packages are ignored. A newly added package
has no baseline, so its complete capability set is reported.

The manifest layer detects additions or behavior changes to `preinstall`,
`install`, and `postinstall` registry hooks, `prepare` hooks, command
entrypoints from `bin`, `dependencies` and `optionalDependencies` (including npm alias swaps), and runtime constraints from `engines`.
The static JavaScript layer parses `.js`, `.mjs`, `.cjs`, extensionless Node scripts, and published `.ts`/`.mts`/`.cts` sources and detects
`PROCESS` (child processes), `NET` (`http`, `https`, `http2`, sockets, `fetch`, WebSocket, `XMLHttpRequest`, `sendBeacon`),
`FS_READ`, `FS_WRITE`, `FS_SENSITIVE` (including `fs/promises` reads/writes near `.npmrc`, `.env`, `.ssh/`,
cloud credentials), `ENV`, `DYNAMIC_CODE` (`eval`, `Function`, `vm`, `data:` imports), `NATIVE`
(addons, `node-gyp`, `process.binding`, WebAssembly), and `UNKNOWN` (dynamic imports, `createRequire`, or calls the bounded
resolver cannot identify honestly). Resolution covers literal imports and one
immutable `const` alias hop; capdelta does not pretend to perform general
JavaScript dataflow. Lockfile-level facts are surfaced too: same-version
integrity changes, downgrades, unanalyzable git/file/link sources, private
registries, malformed entries, and first-run additions.

## Severity means review priority

capdelta reports capability gains, not a malware verdict.

| Priority     | Current examples                                                                                                                                                                  |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **CRITICAL** | Registry install hook added/changed; `NET`, `PROCESS`, `ENV`, or `FS_SENSITIVE` in install code; `NET` plus secret access; `DYNAMIC_CODE` or `NATIVE`; tarball integrity mismatch |
| **HIGH**     | `NET`, `PROCESS`, or `FS_SENSITIVE` gain; integrity changed while version stayed the same                                                                                         |
| **MEDIUM**   | `ENV` or `FS_WRITE` gain                                                                                                                                                          |
| **LOW**      | `FS_READ`, `UNKNOWN`, command entrypoint, or dependency gain                                                                                                                      |
| **INFO**     | Runtime-constraint change, git-only hook, downgrade, or other review context                                                                                                      |

Within each package, findings are ordered from CRITICAL through INFO in JSON and
all reports. Every capability finding includes escaped, length-bounded
`file:line` evidence and a snippet, and copy says “review this change,” never
“malware detected.” CRITICAL and HIGH changes carry `Why:` and `Check:` reviewer
lines in the text report, the PR comment, and SARIF rule help.

## Security model

capdelta assumes an attacker can publish a new version of a legitimate npm
package through account takeover, a malicious maintainer, or a compromised
release pipeline. Lockfiles, manifests, tarballs, package names, URLs, report
snippets, and JavaScript source are attacker-controlled input.

- package code is never imported, evaluated, or executed—not even in tests;
- tarballs are verified against lockfile SHA-512 integrity before parsing;
- extraction rejects absolute paths, traversal, links, unsupported entries,
  invalid npm layouts, and resource-limit violations;
- parsing runs statically under source-size and worker deadlines, and lockfile
  symlinks are rejected and reads are capped;
- Git and child processes are shell-free, time-bounded, and forcibly detached
  if termination cannot be confirmed;
- report, terminal, Markdown, JSON, and SARIF strings are escaped or serialized
  and truncated; and malformed or unavailable data remains visible.

Private registries and mirrors are not authenticated in v0.1. Any host other
than `registry.npmjs.org` is skipped and flagged. A package capdelta cannot
analyze fails the default gate until a person reviews it (ADR-016), and a
transient fetch or filesystem failure fails the run loudly (ADR-018, ADR-019).
Known evasions, including no-delta and slow-roll attacks, are documented in
[docs/cli.md](docs/cli.md) and the [architecture decisions](docs/adr/).

## Optional intelligence feed

`--intel-url` (and the Action's `intel-url` input) queries an external threat-intelligence HTTP endpoint (`GET /v1/findings?ecosystem=npm&digest=...`) for artifacts confirmed malicious. The
lookup sends only the artifact digest, can only make the gate stricter, and
turns a service outage into a warning. The setting is never read from
`.capdelta.yml` (ADR-015, ADR-041).

## Dependencies and project

capdelta currently has eight direct runtime dependencies: `@actions/artifact`, `@actions/core`, `@actions/github`, `acorn`, `acorn-walk`, `amaro`, `jsonc-parser`, and `tar`. The `@actions/*` packages are bundled into `dist/action` and listed in the release SBOM. `npm run check:deps` counts all eight against the limit of fewer than 10, and CI fails at 10. Transitive runtime packages are reported by the check but are not the gate.

The authoritative architecture and roadmap remain in
[docs/PLAN.md](docs/PLAN.md), with decisions in [docs/adr/](docs/adr/); session
handoffs are recorded in [docs/SESSIONS.md](docs/SESSIONS.md). See
[CONTRIBUTING.md](CONTRIBUTING.md) for the design-first workflow and inert
fixture rules, and report suspected vulnerabilities privately according to
[SECURITY.md](SECURITY.md).

Apache-2.0. See [LICENSE](LICENSE).
