# Default-gate misses, measured 2026-12-01

Why the default `--fail-on CRITICAL` gate misses 8 of the 14 synthetic attacks in
[the 2026-10-24 evaluation](../2026-10-24/README.md), and what each candidate
change would catch. The analysis is in
[ADR-0049](../../adr/0049-catch-high-severity-attacks-at-the-default-gate.md).
Nothing here is a decision.

## What was run

The corpus is `docs/eval/2026-10-24/corpus.json` unchanged: the 222 benign pairs
and the 2 real malicious pairs keep their `pair`, and the 14
`synthetic-reconstruction` entries keep their id, source, label and held-out
flag. Only each synthetic entry's precomputed `resultOverride` was recomputed on
current main (`50d8caf`), because `eval run` replays a stored override for those
entries and skips them entirely (`scripts/eval-corpus.ts:84-106`). The recompute
loads each fixture tarball into memory and calls `analyzeChangedPackages`,
`buildRunReport` and `evaluateSeverityGate`, the same path
`computeSyntheticOverride` uses (`scripts/eval-build-corpus.ts:452`). No package
code is installed or executed.

- `baseline-results.json`: the 224 real-registry pairs, written by
  `npx tsx scripts/eval-corpus.ts run` on main at `50d8caf`, node v24.22.2,
  2026-12-01T21:32Z to 21:39Z.
- `recomputed-synthetic-overrides.json`: the 14 recomputed overrides. They equal
  the overrides already in `docs/eval/2026-10-24/corpus.json`, so the eval record
  reproduces on main.
- `baseline-report.md`: `eval report` over the two files above.
- `synthetic-findings.json`: every finding, signal and shape each of the 14
  attacks emits, with evidence locations, at the baseline.
- `candidate-<letter>-results.json`: the same 224 real-registry pairs measured
  with one candidate change applied. The synthetic side for a candidate is
  `gateSeverity` from that candidate's fixture run, recorded in the ADR table
  and in the proof file.
- `all-attacks-baseline.json` and `all-attacks-candidate-<letter>.json`: the
  `gateSeverity` profile of all 20 reconstruction attack scenarios with that
  candidate applied, so a reader can check that no count fell:

  ```sh
  node -e 'const b=require("./all-attacks-baseline.json"),a=require("./all-attacks-candidate-a.json");
  for(const x of a.summary){const y=b.summary.find(y=>y.name===x.name);
  for(const s of ["CRITICAL","HIGH","MEDIUM","LOW","INFO"])
  if(x.gateSeverity[s]!==y.gateSeverity[s])console.log(x.name,s,y.gateSeverity[s],"->",x.gateSeverity[s])}'
  ```

- `candidate-e-at-high.json`: candidate E changes the gate threshold, not any
  finding, so it re-gates the stored reports instead of re-running them. The
  threshold is a pure function of `summary.gateSeverity`
  (`src/core/run-severity.ts:550-564`).

## Baseline

| Group                    | Entries | Fail the CRITICAL gate |
| ------------------------ | ------: | ---------------------: |
| benign, real registry    |     222 |                      2 |
| malicious, real registry |       2 |                      0 |
| malicious, synthetic     |      14 |                      6 |

The two benign failures are `benign:m5:bcrypt:5.1.1->6.0.0` and
`benign:m5:sqlite3:5.1.6->5.1.7`, both changed registry install hooks. Both
already carry CRITICAL, so they are unaffected by every candidate below.

The 8 synthetic attacks that pass the gate, with the highest severity they
reach, are `manifest-directory` (NONE) and seven at HIGH: `template-boundary`,
`escaped-url`, `underscore-label`, `file-kinds`, `ipv4-octal-hex`,
`net-existing`, `fs-read-existing`.

## Reproduce

```sh
npm ci --ignore-scripts && npm run build
npx tsx scripts/eval-corpus.ts run docs/eval/2026-10-24/corpus.json /tmp/run.json
```

`run` fetches the 224 real pairs from the live registry, so a later run can
differ if a release or a lockfile pair changed. The measurement above is pinned
by the `identity` block in `baseline-results.json`.

The 14 synthetic values are not re-run by that command, and `npm run eval:build`
is not the way to refresh them here: it re-probes the registry and reselects the
benign pairs. The overrides are produced by running each fixture through the
in-memory fetch shim in `computeSyntheticOverride`
(`scripts/eval-build-corpus.ts:452`) and taking `summary.gateSeverity` plus
`hasUnanalyzedContent` from the result;
`recomputed-synthetic-overrides.json` is that output. The overlays in
`docs/eval/2026-10-24/corpus.json` are then replaced for the report step.

## Benign large sample (issue #270)

`benign-large-corpus.json`, `benign-large-results.json` and
`benign-large-contexts.json` measure option A of the ADR on 451 benign bumps from
98 of 100 watchlist packages (seed `capdelta-endpoint-evidence-2026-12-01`). The
sample, commands and counts are in the ADR's "Evidence for option A" section.
They are a separate corpus from the 224 pairs above and do not replace them.
