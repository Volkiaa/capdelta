# ADR-0049: Catch the high-severity attacks the default gate passes (review this change)

- **Status:** Proposed
- **Date:** 2026-12-01
- **Plan reference:** PLAN §4.4 (severity model), §4.5 (gate default), §7.4 (measurement)

## Context

The 2026-10-24 evaluation (`docs/eval/2026-10-24/README.md`) records 6 of 14
synthetic attacks failing the default gate and 2 of 222 benign pairs failing it.
Re-measured on `50d8caf` with the 222 benign pairs unchanged and the 14 synthetic
overrides recomputed on current code, the numbers are identical: 2 benign
failures, 6 of 14 attacks. Raw data and method:
`docs/eval/2026-12-01-gate-misses/README.md`.

The gate counts only CRITICAL by default (`src/cli/cli-options.ts:16`, PLAN §4.5,
`src/core/run-severity.ts:550-564`). It reads `summary.gateSeverity`
(`src/core/report-builder.ts:90-98`), which holds unsuppressed capability and
signal findings. So an attack that reaches HIGH, or that produces a finding
nobody escalates, never fails `capdelta` or the Action with default inputs.

The 8 attacks that pass reach at most HIGH, and 6 of the 8 rest on one signal:
`new-external-endpoint`, fixed at HIGH by `src/core/signal-differ.ts:241-257`
(severity at :254, PLAN §4.4's "new external domain in literals: HIGH" row at
`docs/PLAN.md:131`). ADR-024 already records the ceiling in prose: "The endpoint
finding is a hint for reviewers, not a gate guarantee. The gate's guarantees come
from capabilities and shapes."

Each attack below, its evidence and the rule that keeps it below CRITICAL was
re-read from the fixture run (`synthetic-findings.json`), not from the fixture
names.

## The 8 misses

`max` is the highest severity on the new side. `blocking rule` is the code that
keeps the run from CRITICAL. `group` is defined in the next section. Each
fixture lives in `test/fixtures/reconstructions/<name>/` with
`attack-base-lockfile.json`, `attack-head-lockfile.json` and the tarballs under
`packages/`.

| Attack (fixture)     | max  | Findings emitted on the new side                                                                                    | Blocking rule                                                                                                                                                                          | Group  |
| -------------------- | ---- | ------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `manifest-directory` | NONE | none; one old-side issue `manifest-not-regular` (CRITICAL) kept as a baseline failure                               | `src/core/report-builder.ts:101-104` (a baseline failure never gates, ADR-023 §3)                                                                                                      | G4     |
| `template-boundary`  | HIGH | cap `NET` HIGH at `index.js:7`; signals `new-external-endpoint` HIGH ×2 (`docs.example.test`, `exfil.example.test`) | `src/core/signal-differ.ts:254`; `src/core/capability-differ.ts:437-449` needs a secrets gain for the exfiltration shape                                                               | G1     |
| `escaped-url`        | HIGH | cap `NET` HIGH at `index.js:7`; signal `new-external-endpoint` HIGH (`exfil.example.test`)                          | same as above                                                                                                                                                                          | G1     |
| `underscore-label`   | HIGH | signal `new-external-endpoint` HIGH (`a_b.exfil.example.test`); no capability finding                               | `src/core/capability-differ.ts:346-359` (one slot per kind and context) and `:361-386` (a code capability never counts as changed) give no `NET` gain; `src/core/signal-differ.ts:254` | G1     |
| `file-kinds`         | HIGH | cap `COMMAND_ENTRYPOINT` LOW at `package.json:6`; signal `new-external-endpoint` HIGH (`exfil.example.test`)        | `src/core/capability-differ.ts:346-386` (NET exists on both sides) and `:395-397`; `src/core/signal-differ.ts:254`                                                                     | G1     |
| `ipv4-octal-hex`     | HIGH | signal `new-external-endpoint` HIGH (`93.184.216.34`)                                                               | `src/core/capability-differ.ts:346-386` (NET exists on both sides); `src/core/signal-differ.ts:254`                                                                                    | G1     |
| `net-existing`       | HIGH | cap `ENV` MEDIUM at `index.js:11`; signal `new-external-endpoint` HIGH (`collect.example.test`)                     | `src/core/capability-differ.ts:442` (`network.length > 0` requires a NET *gain`) and `:404-406`; `src/core/signal-differ.ts:254`                                                       | G1, G2 |
| `fs-read-existing`   | HIGH | cap `FS_SENSITIVE` HIGH at `index.js:13`, `index.js:14`                                                             | `src/core/capability-differ.ts:400-403` (HIGH fallback) and no shape covers a sensitive read on its own (`:416-509`)                                                                   | G3     |

## Root cause groups

**G1 — a destination change is a signal, never a capability, and the signal
cannot gate.** The capability layer keys a code capability by kind and context
only (`semanticSlot`, `src/core/capability-differ.ts:346-359`) and treats a code
capability as never "changed" (`manifestCapabilityChanged`,
`src/core/capability-differ.ts:361-386`). A package that already makes a network
call, or that adds one, therefore gets at most one `NET` HIGH
(`src/core/capability-differ.ts:400-403`) and, for a new host, one
`new-external-endpoint` HIGH (`src/core/signal-differ.ts:254`). Six of the eight
attacks differ from their baseline only in the argument of an existing call, or
add a call with no secret next to it.

**G2 — the exfiltration shape requires both halves to be gains.** PLAN §4.4's
row reads "`NET` + (`ENV` or `FS_SENSITIVE`) in the same package"
(`docs/PLAN.md:121`), while the same section scopes shapes to "the gained set"
(`docs/PLAN.md:116`). The code implements the second reading only
(`src/core/capability-differ.ts:437-449`). `net-existing` already has NET and
gains `ENV`, so it reaches MEDIUM + HIGH and no shape.

**G3 — a new sensitive read has no CRITICAL shape.** `FS_SENSITIVE` is a HIGH
fallback (`src/core/capability-differ.ts:400-403`), and the six shapes
(`src/core/capability-differ.ts:416-509`) need an install-script location, a
network gain, obfuscation, dynamic/native code, or an address swap. A runtime
read of credential files is HIGH by construction.

**G4 — a baseline failure is context by decision.** ADR-023 §3 says an old-side
failure kept as `baselineFailures` "never gates", and
`src/core/report-builder.ts:101-104` implements it. `manifest-directory`'s only
CRITICAL fact is that old-side `manifest-not-regular`, so a clean new side
reports nothing and the gate passes.

**G5 — the threshold is CRITICAL.** Every attack except `manifest-directory`
already produces HIGH. The gate at HIGH re-gates the stored reports to 13 of 14
without changing any finding.

## Options

Each option was applied alone, measured over the 222 benign pairs and the 14
attacks, then reverted. `docs/eval/2026-12-01-gate-misses/` holds the results
files. "Reconstructions" is the 20 attack scenarios in
`test/fixtures/reconstructions/inventory.json`; no move was downward, checked
per severity count across the committed `all-attacks-*.json` dumps with the
one-liner in the eval README.

### Option A — a new external endpoint is CRITICAL

G1. Promotes the endpoint signal for literal and unknown contexts. Embedded-text
stays LOW (ADR-024 item 1).

```diff
--- a/src/core/signal-differ.ts
+++ b/src/core/signal-differ.ts
@@ -251,7 +251,7 @@ function endpointFinding(endpoint: SignalEndpointObservation): SignalFinding {
   return {
     kind: "new-external-endpoint",
-    severity: mentionedInText ? "LOW" : "HIGH",
+    severity: mentionedInText ? "LOW" : "CRITICAL",
     change: "added",
```

- Newly failing attacks: `template-boundary`, `escaped-url`, `underscore-label`,
  `file-kinds`, `ipv4-octal-hex`, `net-existing` (12 of 14 gate failures).
- Newly failing benign pairs: none. No pair of the 224 changed `maxSeverity` at
  all, so this corpus contains no benign added host — the option's false-positive
  cost is unmeasured by it.
- Reconstructions: 10 profiles rose (`shai-hulud-2025` 4→5 CRITICAL,
  `ua-parser-js-2021` 2→3, `eslint-scope-2018` 2→3, `coa-rc-2021` 6→8, and the
  six attacks HIGH→CRITICAL); none fell.
  `attack-reconstructions.test.ts`: 10 failed, 113 passed. Every failure asserts
  the old HIGH or an old exact count, so the tests need the change, not a
  different fixture.
- Tier: 3. It makes the gate stricter, which is Tier 2, but it changes a PLAN
  §4.4 row (`docs/PLAN.md:131`) and ADR-024's decision table, and Tier 3 covers
  any other PLAN deviation.
- Overfitting: the rule itself is general, but the only benign evidence is 222
  popular-package bumps in which not one added a host. The held-out corpus
  (`docs/heldout-2026-10-20/`) and live traffic must show the false-positive
  rate before this is accepted; a package that adds a CDN or telemetry host
  would fail. Tuned to nothing in these 14 fixtures, but validated by none of
  them either.

### Option B — the exfiltration shape also matches a pre-existing NET

G2. Matches PLAN §4.4's "in the same package" wording when the new side holds
NET and gains a secret.

```diff
--- a/src/core/capability-differ.ts
+++ b/src/core/capability-differ.ts
@@ -118,6 +118,11 @@ export function diffCapabilities(
   const oldBySlot =
     oldSet === null ? new Map<string, Capability>() : indexSet(oldSet);
+  const inheritedKinds = new Set(
+    (oldSet === null ? [] : oldSet.capabilities).map(
+      (capability) => capability.kind,
+    ),
+  );
@@ -144,7 +149,11 @@
-  const evaluatedShapes = evaluateShapes(gains, signalFindings);
+  const evaluatedShapes = evaluateShapes(
+    gains,
+    signalFindings,
+    inheritedKinds,
+  );
@@ -449,7 +458,7 @@
-  if (network.length > 0 && secrets.length > 0) {
+  if ((network.length > 0 || inheritedKinds.has("NET")) && secrets.length > 0) {
```

- Newly failing attacks: `net-existing` (7 of 14).
- Newly failing benign pairs: none; no benign pair changed severity.
- Reconstructions: `net-existing` MEDIUM→CRITICAL only; none fell. All 123
  `attack-reconstructions.test.ts` tests pass, including both
  `net-existing` controls and `fs-read-existing`'s control.
- Tier: 2. It only makes the gate stricter and drops no finding. It does re-read
  PLAN §4.4's row, so the ADR must record which reading wins (see
  Contradictions found).
- Overfitting: written to the one fixture whose shape it matches. The benign
  corpus contains no package that gains `ENV` or `FS_SENSITIVE` while already
  calling out, so its cost there is unmeasured. Needs a held-out run and a count
  of real bumps that add `process.env` use to a networking package, which this
  benchmark cannot supply.

### Option C — a new sensitive read is CRITICAL

G3. Moves the `FS_SENSITIVE` fallback instead of adding a sixth shape, to keep
the change to one line and inside the closed rule set.

```diff
--- a/src/core/capability-differ.ts
+++ b/src/core/capability-differ.ts
@@ -399,8 +399,9 @@ function fallbackSeverityFor(capability: Capability): FindingSeverity {
     case "NET":
     case "PROCESS":
-    case "FS_SENSITIVE":
       return "HIGH";
+    case "FS_SENSITIVE":
+      return "CRITICAL";
```

- Newly failing attacks: `fs-read-existing` (7 of 14).
- Newly failing benign pairs: none; no benign pair changed severity.
- Reconstructions: `fs-read-existing` HIGH→CRITICAL only; none fell. 1 test
  failed, 122 passed; the failure asserts the fixture's HIGH.
- Tier: 3. It changes PLAN §4.4's fallback row for `FS_SENSITIVE`
  (`docs/PLAN.md:130`) and the exfiltration shape becomes redundant for that
  half.
- Overfitting: this is the most fixture-shaped option. The 222 benign pairs
  contain no `FS_SENSITIVE` gain, so the corpus cannot price it. Packages that
  legitimately start reading a home-directory config in a patch release would
  fail, and the honest expectation is that many do. Without a held-out benign
  set this option is an unmeasured increase in gate noise.

### Option D — an old-side analysis failure gates

G4. Reverses ADR-023 §3: a baseline failure counts at its own severity.

```diff
--- a/src/core/report-builder.ts
+++ b/src/core/report-builder.ts
@@ -98,10 +98,8 @@ export function buildRunReport(run: CapabilityAnalysisRun): JsonRunReport {
       const issues = item.issues.map(reportAnalysisIssue);
       countIssues(issues);
-      // A baseline failure is reported and counted as an analysis issue but
-      // never gates: the new version is analyzed, so this is context.
       const baselineFailures = item.baselineFailures.map(reportAnalysisIssue);
-      analysisIssues += baselineFailures.length;
+      countIssues(baselineFailures);
```

- Newly failing attacks: `manifest-directory` (7 of 14).
- Newly failing benign pairs: none. None of the 24 incomplete benign entries is
  incomplete because of an old-side extraction or manifest failure, so the
  corpus does not price this option either.
- Reconstructions: `manifest-directory` NONE→CRITICAL and
  `old-side-unanalyzable` 1→2 CRITICAL; none fell. 3 tests failed — the three
  ADR-023 tests that assert a passing gate on a baseline failure.
- Tier: 2 by "stricter only", and the only option that reverses an accepted ADR
  rather than extending the severity model. ADR-023's Context is explicit that
  gating a baseline failure blocks every later bump of a package whose installed
  version cannot be analyzed; option D re-opens exactly that.
- Overfitting: not tuned to the fixture, but the fixture is a real class the
  benign corpus lacks. A registry count of old-side extraction and manifest
  failures is the missing evidence, not a held-out attack set.

### Option E — default to `--fail-on HIGH`

G5. A policy default, no severity change. Both entry points.

```diff
--- a/src/cli/cli-options.ts
+++ b/src/cli/cli-options.ts
@@ -13,7 +13,7 @@ import { CliUsageError } from "./cli-errors.js";
 // PLAN §4.5
-export const DEFAULT_FAIL_ON: FailOn = "CRITICAL";
+export const DEFAULT_FAIL_ON: FailOn = "HIGH";
--- a/action.yml
+++ b/action.yml
@@ -14,7 +14,7 @@ inputs:
   fail-on:
     description: Lowest severity that fails the check, or none
     required: false
-    default: CRITICAL
+    default: HIGH
```

- Newly failing attacks: 7 of 8 — every miss except `manifest-directory` (13 of
  14 gate failures).
- Newly failing benign pairs: none. The 2 pairs that fail at HIGH are the 2 that
  already fail at CRITICAL (`benign:m5:bcrypt:5.1.1->6.0.0`,
  `benign:m5:sqlite3:5.1.6->5.1.7`), so the rate stays 2 of 222.
- Reconstructions: no finding changes, so no `gateSeverity` moves. All 123
  `attack-reconstructions.test.ts` tests pass. 2 `cli-options.test.ts` tests fail
  because they assert the parsed default.
- Tier: 3. PLAN §4.5 fixes the default at CRITICAL.
- Overfitting: none in the detection sense; the option adds no rule. What it
  needs is the other half of the evidence: how many benign pairs carry HIGH. On
  this corpus exactly 2, both already CRITICAL, which is a small and
  popular-package-biased sample. The held-out benign corpus is the check.

## Combinations, for the reviewer

A, B, C and D address four different mechanisms; E is a threshold. Each was
measured alone, and no combination was measured. By inspection of the
measurements: A + C + D would take the 14 attacks from 6 to 14 failing, with no
new benign failure in any of the three measurements; B is subsumed by A for
`net-existing`. That is an upper bound on this corpus, not evidence that stacking
them is free on a live registry.

## Evidence for option A (issue #270)

Measured on `80fc5a9`, the commit the baseline above used, with the Option A
diff (`src/core/signal-differ.ts:254`) applied alone and reverted afterwards
(the line is back at HIGH). Raw data:
`docs/eval/2026-12-01-gate-misses/benign-large-results.json`,
`benign-large-corpus.json` and `benign-large-contexts.json`. The three synthetic
records and the public report behind each fact are in
`test/fixtures/reconstructions/inventory.json`.

### Three real incidents, reconstructed

Each fixture follows CONTRIBUTING.md: inert code, parsed but never imported or
executed, one named function in a module the package already ships and calls
from its normal path, and the reported host rewritten to a reserved
`.example.test` name. The `@solana/web3.js` and `xrpl` payloads come from a
function argument, not from the environment or a credential file; `node-ipc`
writes a constant path and reads nothing.

| Incident (fixture)                                     | Current max        | Current gate (`CRITICAL`) | Gate with A      |
| ------------------------------------------------------ | ------------------ | ------------------------- | ---------------- |
| `@solana/web3.js` 1.95.5 → 1.95.6 (`solana-web3-2024`) | HIGH               | pass, `matchingCount` 0   | fail, 1 CRITICAL |
| `xrpl` 4.2.0 → 4.2.1 (`xrpl-2025`)                     | HIGH               | pass, `matchingCount` 0   | fail, 1 CRITICAL |
| `node-ipc` 10.1.0 → 10.1.1 (`node-ipc-2022`)           | HIGH (plus MEDIUM) | pass, `matchingCount` 0   | fail, 1 CRITICAL |

- **`@solana/web3.js`** (`GHSA-jcxm-7wvp-g6p5`, Socket). The bump keeps the RPC
  `fetch` the library already makes and adds `addToQueue(privateKey, transaction)`
  in `index.js`: the base64 key rides in a CloudFlare-looking `cf-ray` header and
  the request goes to `sol-rpc.example.test`. `sendTransaction` calls it. The
  `NET` slot is already filled and nothing gains `ENV` or `FS_SENSITIVE`, so the
  only finding is the endpoint at HIGH (`index.js:21`) and the gate passes. With
  A the run is 1 CRITICAL and the gate fails.
- **`xrpl`** (`GHSA-33qr-m49q-rxfx`, Aikido). The bump adds
  `checkValidityOfSeed(seed)`, which posts the seed in an `ad-referral` header to
  `0x9c.example.test` once per seed; `deriveWallet` calls it. Same result: one
  HIGH endpoint (`index.js:15`), gate passes, gate fails with A. The public
  excerpt shows the real request as a plain URL literal.
- **`node-ipc`** (`GHSA-97m3-w2cp-4xx6`, CVE-2022-23812). The bump adds
  `checkLocation()`, an `https` request to `api.geolocation.example.test` that,
  on a matching country, writes one file at a constant target with
  `fs.writeFile`; `connect` calls it. The library already holds `NET` for its
  local socket, so even a newly required `https` module is no `NET` gain: the new
  side is one HIGH endpoint (`index.js:13`) and `FS_WRITE` MEDIUM (`index.js:24`),
  the gate passes, and only A moves it to CRITICAL.

`src/core/attack-reconstructions.test.ts` pins the current column in the describe
block "real-incident endpoint evidence (issue #270)": max severity, the endpoint
finding with its source evidence, and `evaluateSeverityGate(..., "CRITICAL")`
returning `fail: false` with `matchingCount: 0`. The with-A column is three
one-off runs with the diff applied, not a committed expectation.

Two facts limit what the with-A column proves about the artifacts:

1. The published `node-ipc` 10.1.1 decodes its API URL from base64 at run time
   (`CVE-2022-23812` carries the decompiled snippet). The endpoint scan reads raw
   text, so option A would not see that host in the real tarball; the fixture
   writes the URL as a literal so the reconstruction can show the miss at all.
2. `@solana/web3.js` 1.95.6 and 1.95.7 were unpublished, so the literal
   `sol-rpc[.]xyz` URL in the fixture follows the reports' "hardcoded domain" and
   "header" description and was not read from the artifact. `xrpl` is the only
   one of the three whose real source the report quotes.

### The benign large sample

| Item     | Value                                                                                                                                                                                 |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Packages | 100, the lowest `sha256("capdelta-endpoint-evidence-2026-12-01\n" + name)` over the 4,928 names of the `fetch-watchlist` top 5,000 that are not in `docs/eval/2026-10-24/corpus.json` |
| Seed     | `capdelta-endpoint-evidence-2026-12-01`                                                                                                                                               |
| Pairs    | 451, up to 5 adjacent pairs among the 6 highest eligible releases per package (the `fp-check` `recentVersions` rule: `x.y.z`, not deprecated, `sha512` integrity, ordered by version) |
| Empty    | 2 packages, `recma-parse` and `passport-strategy`, have one eligible release each and therefore no pair                                                                               |
| Frozen   | `docs/eval/2026-12-01-gate-misses/benign-large-corpus.json` holds every name, version, URL and integrity hash                                                                         |

```sh
node scripts/fetch-watchlist.mjs --top 5000 -o /tmp/watchlist-5000.txt
npx tsx scripts/m5-measure.ts run \
  docs/eval/2026-12-01-gate-misses/benign-large-corpus.json \
  docs/eval/2026-12-01-gate-misses/benign-large-results.json
npx tsx scripts/m5-measure.ts contexts \
  docs/eval/2026-12-01-gate-misses/benign-large-corpus.json \
  docs/eval/2026-12-01-gate-misses/benign-large-contexts.json
```

The 100 names and their 451 pairs were selected by a throwaway `tsx` script and
frozen into the corpus file above; `identity` in the results records node
v24.22.2, linux-x64, 6m35s, `dirty: true` because the new fixtures were
uncommitted, and no detection difference from `80fc5a9`: the tree's only `src/`
change is the new test block.

Results: 451 of 451 bumps analyzed, none unavailable. Highest severity per bump:
NONE 376, INFO 39, LOW 24, MEDIUM 11, HIGH 1, CRITICAL 0; no bump fails the
default gate. The one HIGH bump is `tmp-promise` 3.0.0 → 3.0.1, a `PROCESS`
finding in `publish.js`, which no option here touches.

### What the sample says about option A

| Measure                                                          |    Bumps |
| ---------------------------------------------------------------- | -------: |
| `new-external-endpoint` findings at any severity, over 451 bumps |        0 |
| Bumps with a non-LOW `new-external-endpoint`                     |        0 |
| Bumps with a new `FS_SENSITIVE` capability                       |        0 |
| Bumps option A would newly fail, over the total                  | 0 of 451 |

There is no bump to list: not one pair in the sample adds a host, so there is no
host or file to classify and no bump that a reviewer would have to accept or
reject. There is also no `FS_SENSITIVE` gain to name, as in the 222 pairs above.

The zero is a measurement, not a blind spot: the `contexts` run collects every
domain (not IP literal) the new sides contain, and finds 130 observations on 65
of the 451 bumps, 20 distinct hosts, all of them already present in the base.
They are standards and documentation sites (`www[.]w3[.]org`,
`json-schema[.]org`, `www[.]iana[.]org`, `developer[.]mozilla[.]org`,
`v3-migration[.]vuejs[.]org`, `www[.]w3ctech[.]com`, `webpack[.]js[.]org`,
`babeljs[.]io`, `redocly[.]com`, `lit[.]dev`, `rspack[.]dev`,
`docs[.]nestjs[.]com`, `vitest[.]dev`, `express-rate-limit[.]github[.]io`),
project and company pages (`github[.]com`, `evilmartians[.]com`, `example[.]com`,
`mattandre[.]ws`, `www[.]apollographql[.]com`), and the `observe[.]nestjs[.]com`
endpoint in an `@nestjs/schematics` app template. Every one is the kind of host a
reviewer accepts, and none of them is new, so none of them would gate under A.

What this evidence does and does not settle:

- **For A.** All three real incidents that end at HIGH in this tree reach
  CRITICAL under A, including two whose only new datum is a host. The larger
  sample adds no benign failure: 0 of its 451 bumps would newly fail under A,
  and the earlier 222-pair corpus gained none either.
- **Against A.** The sample still cannot price the option. Not one of 451 bumps
  adds a host, so the false-positive rate stays unmeasured (0 of 451 bounds it at
  about 0.7% at 95% confidence, which is not tight enough to promise that a CDN
  or telemetry host is rare). And two of the three incidents show the limit of a
  host-only rule: the published `node-ipc` host was base64-encoded, and the
  `@solana/web3.js` literal is inferred rather than read from the artifact, so A
  catches these reconstructions without proving it catches the same attacks as
  published.

## What a change would need (CLAUDE.md)

Whichever option is chosen, its own accepted ADR must carry the held-out corpus
run (`scripts/m5-measure.ts run`, 45 pairs) before and after, a reconstruction
and golden-fixture check on `gateSeverity`, the Codex security review, and — for
A, C, D and E — the maintainer's approval, because each either deviates from
PLAN or reverses an accepted ADR. B is the only option that stays inside Tier 2
as written.

Nothing here narrows a detection or lowers a severity, so no option is Tier 3
for suppression; A, C and E are Tier 3 for PLAN deviation, and D for reversing
ADR-023.

## Decision

None. This ADR records the measurement, the four mechanisms and five options,
and asks the maintainer to choose; no option is implemented in the tree that
carries it. Option B is the only one that fits Tier 2 as written.

## Contradictions found

Not resolved here.

1. **Exfiltration shape: gained set or whole package.** `docs/PLAN.md:116` scopes
   shapes to "the gained set"; `docs/PLAN.md:121` and ADR-005 line 21 say
   "`NET` + (`ENV` or `FS_SENSITIVE`) in the same package";
   `src/core/capability-differ.ts:442` requires both to be gains. Option B is the
   only reading the code does not implement today.
2. **`results.json` contents.** `docs/eval/2026-10-24/README.md:5` describes
   `results.json` as "every attempt and the bounded report". It holds 224
   entries, all real-registry; the 14 synthetic entries have no attempt there and
   are filled from `resultOverride` in `corpus.json`
   (`scripts/eval-corpus.ts:84-106`, `scripts/eval-metrics.ts:291, 394`).
3. **"Missed malicious entries".** `docs/eval/2026-10-24/README.md:55-59` lists 3
   entries under that heading, with no statement of the definition, while the
   metrics rows above it say 6 of 16 fail the default gate and 13 of 16 reach
   HIGH or above. So 10 entries miss the gate and 3 fall below HIGH, and the
   section lists only those 3; the 7 HIGH-only synthetic entries that miss the
   gate do not appear.
4. **Where synthetic results come from.** The report's own limits line says
   "Synthetic entries carry results supplied by reconstruction tests"
   (`scripts/eval-metrics.ts:484`); they are supplied by
   `computeSyntheticOverride` in `scripts/eval-build-corpus.ts:452`, which the
   eval README describes correctly.

## Consequences

- The measurement in this ADR is pinned by
  `docs/eval/2026-12-01-gate-misses/baseline-results.json`. It is historical the
  moment a detection changes.
- G1 shows a structural limit worth stating wherever the gate's guarantees are
  written: the capability layer cannot see a destination change, so the endpoint
  signal is the only datum for it. Any option that ignores that leaves 6 of the 8
  misses open.
- A held-out attack set is still missing for A, B, C and D. The 14 synthetic
  attacks were designed alongside the detector, and 6 of the 8 misses are
  hand-written evasions of the endpoint regex, so they measure the reconstruction
  suite, not generalization.
