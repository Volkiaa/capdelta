# Diff a lockfile bump and read the text report

When `package-lock.json` differs from a base revision, capdelta fetches the
changed packages' tarballs, compares what their code can do, and prints a text
report before it picks an exit code.

## Sub-features

- `bump-changed` detects that the working-tree lockfile differs from `--base`.
- `bump-report` names each changed package and its added capabilities.
- `bump-exit` exits 1 when a finding reaches the default `--fail-on CRITICAL`.
- `repo-pr` analyzes a pull request through the GitHub API with `--repo` and
  `--pr`, without a clone.
- `named-lockfile` diffs the lockfile named by `--lockfile` instead of the
  default `package-lock.json`.
- `local-pair` compares two lockfiles on disk with `--old-lockfile` and
  `--new-lockfile`, with no Git repository.
- `report-file` writes `--format sarif` (or `json`) to the path in `--output`
  instead of stdout.
- `version` prints `capdelta <version>` for `--version` and exits 0.

## How to get to it (user POV)

- Change a dependency and run `npm install --package-lock-only` so only the
  lockfile moves.
- Run `node dist/cli.js --base <ref>` from the directory holding
  `package-lock.json`.
- For a GitHub review without a clone, run
  `GITHUB_TOKEN=… node dist/cli.js --repo owner/name --pr <number>`. `--pr`
  resolves the base and head commits and the changed files; without it, `--base`
  and `--head` name the two refs and either defaults to the repository default
  branch.
- For a lockfile below the current directory, add
  `--lockfile packages/app/package-lock.json`.
- For two files on disk, run
  `node dist/cli.js --old-lockfile old.json --new-lockfile package-lock.json`.
  `--new-lockfile` alone is first-run mode.
- For a file report, add `--format sarif --output report.sarif` (or
  `--format json --output report.json`); stdout stays empty and the gate
  message still goes to stderr.

## Driving it with verify-capdelta

Preconditions: `bin/doctor` exits 0, and `CAPDELTA_VERIFY_RUN_ID` is set.

- **Create the bump.** Run `R="$(.claude/skills/verify-capdelta/bin/scenario esbuild 0.0.12 0.0.13)"`. The printed repo has `esbuild` 0.0.13 in the working tree and 0.0.12 at `HEAD`.
- **Diff it.** Run `.claude/skills/verify-capdelta/bin/drive --repo "$R" --name diff-default -- --base HEAD`. `<label>.out` contains `Package: "esbuild" ("npm") "0.0.12" -> "0.0.13"` and `[CRITICAL] "postinstall" registry install hook added`; `<label>.exit` is `1`.
- **Read the gate line.** `<label>.err` contains `capdelta: 2 finding(s) at or above CRITICAL (highest: CRITICAL)`.
- **Drive the version.** Run `.claude/skills/verify-capdelta/bin/drive --repo "$R" --name version -- --version`. `<label>.out` is `capdelta 0.0.0` and `<label>.exit` is `0`.
- **Drive a report file.** Re-run the same scenario with `--name report-file -- --base HEAD --format sarif --output report.sarif`. `<label>.out` is empty, `<label>.exit` is `1`, and `report.sarif` holds `"version": "2.1.0"`.
- **Drive the local pair.** Run `node dist/cli.js --old-lockfile "$R/old.json" --new-lockfile "$R/package-lock.json" --format json`, after copying the base lockfile out of the scenario repo with `git -C "$R" show HEAD:package-lock.json > "$R/old.json"`. The JSON report names the same esbuild change.
- **Drive repo mode.** Run `node dist/cli.js --repo <owner>/<name> --pr <number> --format json` against a public repository with a lockfile change; without `GITHUB_TOKEN` a 403 refusal names the variable to set. `--head` is only valid with `--repo`, and `--pr` cannot be combined with `--head` or `--base`.

## Gotchas

- `esbuild@0.0.13` adds `postinstall: node install.js`, so the report has a
  CRITICAL finding. Observed against the real registry on 2026-10-16.
- capdelta fetches only from `registry.npmjs.org`; a non-npmjs host is skipped
  without network access.
- The report is written before the exit code, so a failing gate still leaves a
  full report.
- GitHub repo mode needs network access and a token for anything beyond a few
  requests; `--lockfile` is repository-relative there, while
  `--old-lockfile` and `--new-lockfile` are paths on disk.
