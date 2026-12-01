# ADR-0050: Make a newly gained sensitive read CRITICAL (review this change)

- **Status:** Accepted (maintainer, 2026-12-01)
- **Date:** 2026-12-01
- **Plan reference:** PLAN §4.4 (severity model), ADR-0049 option C, GitHub issue #269

## Context

The default gate counts only CRITICAL (`src/cli/cli-options.ts:16`, PLAN §4.5).
A package that gains an `FS_SENSITIVE` capability without also gaining `NET`,
`ENV`, an install-script location, or one of the other shape conditions reaches
only HIGH through the per-capability fallback in `fallbackSeverityFor`
(`src/core/capability-differ.ts:389-411`). No shape covers a new sensitive read
on its own (`src/core/capability-differ.ts:417-515`), so the default gate passes
it. ADR-0049 measured this as G3 and recorded option C: move the fallback
instead of adding a sixth shape.

The maintainer approved option C on 2026-12-01 as a Tier 3 change under
CLAUDE.md "Autonomy", because it changes PLAN §4.4's fallback row.

## Decision

`fallbackSeverityFor` returns CRITICAL for `FS_SENSITIVE`. `NET` and `PROCESS`
stay HIGH, and the closed shape set is unchanged:

```diff
     case "NET":
     case "PROCESS":
-    case "FS_SENSITIVE":
       return "HIGH";
+    case "FS_SENSITIVE":
+      return "CRITICAL";
```

A newly gained sensitive read is the secret half of the exfiltration shape on
its own. The secret-exfiltration shape remains for a package that gains both
halves, but a sensitive read no longer needs the network half to reach the
default gate.

## Evidence

- **Held-out corpus before and after.** `scripts/m5-measure.ts run` over the 45
  pairs in `docs/heldout-2026-10-20/corpus-heldout.json`, before the source
  change in `docs/eval/2026-12-01-gate-misses/heldout-before-c.json` and after it
  in `docs/eval/2026-12-01-gate-misses/heldout-after-c.json`. Zero pairs changed
  `gateSeverity`, zero findings changed, and no pair that passed the default
  gate now fails it. New findings labelled: attack 0, noise 0, unknown 0.
- **Reconstructions.** `src/core/attack-reconstructions.test.ts` passes. The only
  scenario whose counts moved is `fs-read-existing`: `gateSeverity` CRITICAL
  0 → 1 and HIGH 1 → 0, so the default gate now fails there. No other
  reconstruction moved, and no count moved down.
- **Golden fixtures.** `src/core/reporter.golden.test.ts` passes (32 tests). No
  `expected-*` file changed, because no golden case gains `FS_SENSITIVE`. The
  `runtime-process` row label in `test/fixtures/golden/cases.json` now names
  `NET` or `PROCESS`, matching the split rows in PLAN §4.4.
- **Unit tests.** `src/core/capability-differ.test.ts` gains one test that a lone
  `FS_SENSITIVE` gain produces one CRITICAL capability finding and one CRITICAL
  in `summary.gateSeverity`, and one that an `FS_SENSITIVE` capability already
  present on the old side produces no new CRITICAL finding. The platform
  baseline test's stepwise sequence moves its sensitive-read step from HIGH to
  CRITICAL; its cumulative count stays 3 CRITICAL.
- **Real CLI drive.** `.claude/skills/verify-capdelta/bin/fs-sensitive-drive`
  runs the built CLI on the `fs-read-existing` reconstruction lockfiles with the
  default gate. It prints `max severity CRITICAL` and `exit 1`.
- **Action bundle.** `npm run package:action` run after the change, and
  `dist/action/` updated with the stricter fallback. The full verification
  command passes: 1517 tests, 8 direct runtime dependencies, docs and skill
  checks, and a fresh Action bundle.

## Alternatives rejected

- **Add a sixth shape for a lone sensitive read.** The shape set is closed
  (PLAN §4.4), and one fallback line expresses the same severity without adding
  a rule a later change could match differently.
- **Leave the fallback at HIGH.** That is the measured miss: the default gate
  still passes `fs-read-existing`, and any package that only adds a credential
  read stays below the gate.
- **Raise the default threshold to HIGH (ADR-0049 option E).** It re-gates every
  existing HIGH finding, far beyond the sensitive-read behavior this change
  targets, and it changes PLAN §4.5.

## Consequences

A package that legitimately starts reading a home-directory config or another
credential path in a patch release now fails the default gate. The 45 held-out
pairs contain no `FS_SENSITIVE` gain, so that corpus cannot price the new noise;
the cost is unmeasured by it, as ADR-0049 recorded for option C. No detection is
narrowed and no severity is lowered.

To revert: move `FS_SENSITIVE` back under the `NET`/`PROCESS` HIGH case in
`fallbackSeverityFor`, merge the two PLAN §4.4 fallback rows back into
"`NET`, `PROCESS`, or `FS_SENSITIVE` added | HIGH", and restore the
`fs-read-existing` reconstruction expectation, the `runtime-process` golden row
label, and the two unit-test expectations to HIGH. Revisit if real benign
sensitive-read gains make the default gate noisy, or if a held-out corpus shows
the change does not catch a sensitive-read miss.
