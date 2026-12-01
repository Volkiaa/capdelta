import { describe, expect, it } from "vitest";
import type {
  AnalysisDiagnostic,
  Capability,
  CapabilitySet,
  CommandEntrypointCapability,
  DependencyCapability,
  InstallHook,
  InstallHookCapability,
  PackageSubject,
  RuntimeConstraintCapability,
} from "./contract/capability-set.js";
import {
  CapabilityDifferContractError,
  diffCapabilities,
  diffManifestCapabilities,
} from "./capability-differ.js";
import type { CapabilityAnalysisRun } from "./capability-analysis-pipeline.js";
import { buildRunReport } from "./report-builder.js";

const SUBJECT: PackageSubject = {
  ecosystem: "npm",
  name: "fixture",
  version: "2.0.0",
};

const EVIDENCE = [
  { file: "package.json", line: 2, snippet: '"fixture": "value"' },
] as const;

function installHook(hook: InstallHook, digest: string): InstallHookCapability {
  return {
    kind: "INSTALL_HOOK",
    location: {
      kind: "install-script",
      hook,
      applicability: hook === "prepare" ? "git-only" : "registry-install",
    },
    contentDigest: { algorithm: "sha256", value: digest },
    evidence: EVIDENCE,
  };
}

function command(name: string, target: string): CommandEntrypointCapability {
  return {
    kind: "COMMAND_ENTRYPOINT",
    location: { kind: "runtime" },
    command: name,
    target,
    evidence: EVIDENCE,
  };
}

function dependency(name: string, requirement: string): DependencyCapability {
  return {
    kind: "DEPENDENCY",
    location: { kind: "manifest" },
    name,
    requirement,
    evidence: EVIDENCE,
  };
}

function runtime(
  name: string,
  requirement: string,
): RuntimeConstraintCapability {
  return {
    kind: "RUNTIME_CONSTRAINT",
    location: { kind: "manifest" },
    runtime: name,
    requirement,
    evidence: EVIDENCE,
  };
}

function set(
  version: string,
  capabilities: readonly Capability[],
  diagnostics: readonly AnalysisDiagnostic[] = [],
): CapabilitySet {
  return {
    schemaVersion: 1,
    subject: { ...SUBJECT, version },
    completeness: diagnostics.length === 0 ? "complete" : "partial",
    capabilities,
    diagnostics,
  };
}

function partialSetWithoutDiagnostics(): CapabilitySet {
  return { ...set("2.0.0", []), completeness: "partial" };
}

describe("diffManifestCapabilities", () => {
  it("reports manifest additions and meaningful changes in severity-first order", () => {
    const oldHook = installHook("postinstall", "old");
    const oldCommand = command("fixture", "old.js");
    const oldRuntime = runtime("node", ">=18");
    const old = set("1.0.0", [
      oldHook,
      oldCommand,
      dependency("kept", "^1.0.0"),
      dependency("removed", "^1.0.0"),
      oldRuntime,
    ]);
    const newest = set("2.0.0", [
      installHook("postinstall", "new"),
      installHook("prepare", "prepare"),
      command("fixture", "new.js"),
      dependency("kept", "^2.0.0"),
      dependency("added", "^1.0.0"),
      runtime("node", ">=20"),
    ]);

    const result = diffManifestCapabilities(old, newest);

    expect(result.baseline).toEqual(old.subject);
    expect(result.subject).toEqual(newest.subject);
    expect(result.newPackage).toBe(false);
    expect(
      result.findings.map((finding) => [
        finding.severity,
        finding.change,
        finding.capability.kind,
      ]),
    ).toEqual([
      ["CRITICAL", "changed", "INSTALL_HOOK"],
      ["LOW", "changed", "COMMAND_ENTRYPOINT"],
      ["LOW", "added", "DEPENDENCY"],
      ["INFO", "added", "INSTALL_HOOK"],
      ["INFO", "changed", "RUNTIME_CONSTRAINT"],
    ]);
    expect(result.findings[0]?.previous).toBe(oldHook);
    expect(result.findings[1]?.previous).toBe(oldCommand);
    expect(result.findings[4]?.previous).toBe(oldRuntime);
    expect(result.findings[2]?.previous).toBeNull();
    expect(result.diagnostics).toEqual([]);
  });

  it("ignores removals and dependency requirement-only changes", () => {
    const old = set("1.0.0", [
      dependency("removed", "1"),
      dependency("kept", "1"),
    ]);
    const newest = set("2.0.0", [dependency("kept", "2")]);

    expect(diffManifestCapabilities(old, newest).findings).toEqual([]);
  });

  it("emits a full manifest report for a newly added package", () => {
    const newest = set("2.0.0", [
      runtime("node", ">=20"),
      dependency("dep", "1"),
      command("fixture", "bin.js"),
      installHook("prepare", "prepare"),
      installHook("install", "install"),
    ]);

    const result = diffManifestCapabilities(null, newest);

    expect(result.baseline).toBeNull();
    expect(result.newPackage).toBe(true);
    expect(result.findings).toHaveLength(5);
    expect(result.findings.every((finding) => finding.change === "added")).toBe(
      true,
    );
    expect(result.findings.every((finding) => finding.previous === null)).toBe(
      true,
    );
    expect(result.findings.map((finding) => finding.severity)).toEqual([
      "CRITICAL",
      "LOW",
      "LOW",
      "INFO",
      "INFO",
    ]);
  });

  it("does not suppress a routine-looking registry install hook", () => {
    // PLAN §6
    const routine = installHook("postinstall", "node-gyp rebuild");
    const result = diffManifestCapabilities(null, set("2.0.0", [routine]));
    expect(result.findings).toMatchObject([{ severity: "CRITICAL" }]);
    expect(result.shapes).toMatchObject([
      { ruleId: "install-hook-change", severity: "CRITICAL" },
    ]);
  });

  it("propagates partial-analysis diagnostics with their source side", () => {
    const oldDiagnostic: AnalysisDiagnostic = {
      kind: "malformed-manifest-field",
      detail: "old detail",
      evidence: [{ file: "package.json", line: 4, snippet: "old" }],
    };
    const newDiagnostic: AnalysisDiagnostic = {
      kind: "malformed-manifest-field",
      detail: "new detail",
      evidence: [{ file: "package.json", line: 2, snippet: "new" }],
    };

    const result = diffManifestCapabilities(
      set("1.0.0", [], [oldDiagnostic]),
      set("2.0.0", [], [newDiagnostic]),
    );

    expect(result.diagnostics).toEqual([
      { side: "old", diagnostic: oldDiagnostic },
      { side: "new", diagnostic: newDiagnostic },
    ]);
  });

  it("throws when old and new sets describe different packages", () => {
    const old = set("1.0.0", []);
    const newest = {
      ...set("2.0.0", []),
      subject: { ...SUBJECT, name: "other" },
    };

    expect(() => diffManifestCapabilities(old, newest)).toThrow(
      CapabilityDifferContractError,
    );
  });

  it.each([
    [
      "unsupported schema",
      { ...set("2.0.0", []), schemaVersion: 2 } as unknown as CapabilitySet,
    ],
    [
      "duplicate semantic slots",
      set("2.0.0", [dependency("same", "1"), dependency("same", "2")]),
    ],
    ["invalid completeness invariant", partialSetWithoutDiagnostics()],
  ])("throws for %s", (_label, malformed) => {
    expect(() => diffManifestCapabilities(null, malformed)).toThrow(
      CapabilityDifferContractError,
    );
  });

  it("applies install-context and exfiltration shapes before fallbacks", () => {
    const result = diffManifestCapabilities(
      null,
      set("2.0.0", [
        {
          kind: "NET",
          location: {
            kind: "install-script",
            hook: "postinstall",
            applicability: "registry-install",
          },
          evidence: EVIDENCE,
        },
        {
          kind: "ENV",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
        {
          kind: "FS_READ",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
      ]),
    );

    expect(result.shapes?.map((shape) => shape.ruleId)).toEqual([
      "install-code-execution",
      "secret-exfiltration",
    ]);
    expect(
      result.findings.map((finding) => [
        finding.capability.kind,
        finding.severity,
      ]),
    ).toEqual([
      ["ENV", "CRITICAL"],
      ["NET", "CRITICAL"],
      ["FS_READ", "LOW"],
    ]);
  });

  it("keeps overlapping shape matches in PLAN table order", () => {
    const result = diffManifestCapabilities(
      null,
      set("2.0.0", [
        {
          kind: "NET",
          location: {
            kind: "install-script",
            hook: "postinstall",
            applicability: "registry-install",
          },
          evidence: EVIDENCE,
        },
        {
          kind: "ENV",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
        installHook("postinstall", "new"),
        {
          kind: "DYNAMIC_CODE",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
      ]),
    );

    expect(result.shapes?.map((shape) => shape.ruleId)).toEqual([
      "install-code-execution",
      "secret-exfiltration",
      "install-hook-change",
      "dynamic-or-native-code",
    ]);
    expect(
      result.findings.every(({ severity }) => severity === "CRITICAL"),
    ).toBe(true);
  });

  it("escalates an obfuscation signal paired with process execution", () => {
    const result = diffManifestCapabilities(null, {
      ...set("2.0.0", [
        {
          kind: "PROCESS",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
      ]),
      signals: {
        sourceFiles: [
          {
            file: "loader.js",
            byteLength: 512,
            entropyMilliBitsPerByte: 7_000,
            parseState: "parsed",
          },
        ],
        endpoints: [],
        obfuscationPatterns: [
          {
            kind: "OBFUSCATION_PATTERN",
            file: "loader.js",
            pattern: "hex-byte-array",
            elementCount: 24,
            evidence: EVIDENCE,
          },
        ],
      },
    });

    expect(result.shapes?.map((shape) => shape.ruleId)).toContain(
      "obfuscated-execution",
    );
    expect(result.signalFindings?.[0]).toMatchObject({
      kind: "obfuscation-pattern-added",
      severity: "CRITICAL",
    });
    expect(result.findings).toMatchObject([
      { capability: { kind: "PROCESS" }, severity: "CRITICAL" },
    ]);
  });
});

describe("signal contract validation", () => {
  it("rejects a module-scope loop line that is not a positive integer", () => {
    const invalid: CapabilitySet = {
      ...set("2.0.0", []),
      signals: {
        sourceFiles: [
          {
            file: "index.js",
            byteLength: 10,
            entropyMilliBitsPerByte: 0,
            parseState: "parsed",
            topLevelLoop: { line: 0 },
          },
        ],
        endpoints: [],
        obfuscationPatterns: [],
      },
    };

    expect(() => diffCapabilities(null, invalid)).toThrow(
      CapabilityDifferContractError,
    );
  });
});

describe("sensitive-read fallback severity (ADR-0050)", () => {
  function sensitiveRead(line: number): Capability {
    return {
      kind: "FS_SENSITIVE",
      location: { kind: "runtime" },
      evidence: [{ file: "index.js", line, snippet: "readFileSync(" }],
    };
  }

  function runFor(diff: ReturnType<typeof diffCapabilities>) {
    const run: CapabilityAnalysisRun = {
      firstRun: false,
      summary: { changed: 1, analyzed: 1, unavailable: 0, skipped: 0 },
      packages: [
        {
          status: "analyzed",
          changedPackage: {
            name: "fixture",
            oldVersion: "1.0.0",
            newVersion: "2.0.0",
            oldIntegrity: "sha512-old",
            newIntegrity: "sha512-new",
            oldResolvedUrl:
              "https://registry.npmjs.org/fixture/-/fixture-1.0.0.tgz",
            resolvedUrl:
              "https://registry.npmjs.org/fixture/-/fixture-2.0.0.tgz",
          },
          diff,
          issues: [],
          baselineFailures: [],
        },
      ],
      lockfileFindings: [],
      skipped: [],
    };
    return buildRunReport(run);
  }

  it("makes a lone sensitive-read gain CRITICAL and gates once", () => {
    const diff = diffCapabilities(
      set("1.0.0", []),
      set("2.0.0", [sensitiveRead(3)]),
    );

    expect(diff.shapes ?? []).toEqual([]);
    expect(
      diff.findings.map((finding) => [
        finding.capability.kind,
        finding.severity,
      ]),
    ).toEqual([["FS_SENSITIVE", "CRITICAL"]]);
    expect(runFor(diff).summary.gateSeverity).toEqual({
      CRITICAL: 1,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    });
  });

  it("keeps a sensitive read that already exists on the old side quiet", () => {
    const diff = diffCapabilities(
      set("1.0.0", [sensitiveRead(3)]),
      set("2.0.0", [
        sensitiveRead(4),
        {
          kind: "FS_READ",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
      ]),
    );

    expect(
      diff.findings.map((finding) => [
        finding.capability.kind,
        finding.severity,
      ]),
    ).toEqual([["FS_READ", "LOW"]]);
    expect(runFor(diff).summary.gateSeverity.CRITICAL).toBe(0);
  });
});

describe("wallet address swap shape (ADR-044)", () => {
  const walletFile = {
    file: "browser.js",
    byteLength: 400,
    entropyMilliBitsPerByte: 4_000,
    parseState: "parsed" as const,
    walletProviderReference: true,
    walletAddresses: [
      { value: `0x${"a".repeat(40)}`, shape: "evm" as const, line: 3 },
    ],
  };

  function withWalletSignal(
    capabilities: readonly Capability[],
  ): CapabilitySet {
    return {
      ...set("2.0.0", capabilities),
      signals: {
        sourceFiles: [walletFile],
        endpoints: [],
        obfuscationPatterns: [],
      },
    };
  }

  function netCapability(): Capability {
    return {
      kind: "NET",
      location: { kind: "runtime" },
      evidence: EVIDENCE,
    };
  }

  it("raises the swap signal and the NET gain to CRITICAL together", () => {
    const result = diffCapabilities(null, withWalletSignal([netCapability()]));

    expect(result.shapes?.map((shape) => shape.ruleId)).toEqual([
      "wallet-address-swap",
    ]);
    expect(result.signalFindings).toMatchObject([
      {
        kind: "wallet-address-swap",
        severity: "CRITICAL",
      },
    ]);
    expect(result.findings).toMatchObject([
      { capability: { kind: "NET" }, severity: "CRITICAL" },
    ]);
  });

  it("keeps the swap signal at HIGH when the package gains no NET capability", () => {
    const result = diffCapabilities(
      null,
      withWalletSignal([
        {
          kind: "FS_READ",
          location: { kind: "runtime" },
          evidence: EVIDENCE,
        },
      ]),
    );

    expect(result.shapes ?? []).toEqual([]);
    expect(result.signalFindings).toMatchObject([
      {
        kind: "wallet-address-swap",
        severity: "HIGH",
      },
    ]);
  });

  it.each([
    [
      "an unknown address shape",
      {
        ...walletFile,
        walletAddresses: [{ value: "0x1", shape: "x", line: 1 }],
      },
    ],
    [
      "more than 32 addresses",
      {
        ...walletFile,
        walletAddresses: Array.from({ length: 33 }, (_, index) => ({
          value: `0x${String(index).padStart(40, "0")}`,
          shape: "evm",
          line: 1,
        })),
      },
    ],
    [
      "a non-positive address line",
      {
        ...walletFile,
        walletAddresses: [{ value: "0x1", shape: "evm", line: 0 }],
      },
    ],
    [
      "a non-boolean provider flag",
      { ...walletFile, walletProviderReference: "yes" },
    ],
  ])("rejects %s in the signal contract", (_label, file) => {
    const invalid = {
      ...set("2.0.0", []),
      signals: {
        sourceFiles: [file],
        endpoints: [],
        obfuscationPatterns: [],
      },
    } as unknown as CapabilitySet;

    expect(() => diffCapabilities(null, invalid)).toThrow(
      CapabilityDifferContractError,
    );
  });
});
