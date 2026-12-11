import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { PackageSubject } from "../contract/capability-set.js";
import {
  ManifestCapabilityExtractorConfigurationError,
  ManifestCapabilityExtractorContractError,
  extractNpmManifestCapabilities,
} from "./manifest-capability-extractor.js";

const SUBJECT: PackageSubject = {
  ecosystem: "npm",
  name: "@scope/fixture",
  version: "2.0.0",
};

async function withManifest<T>(
  manifest: string | Uint8Array | null,
  run: (root: string) => Promise<T>,
): Promise<T> {
  const root = await mkdtemp(join(tmpdir(), "capdelta-manifest-test-"));
  try {
    if (manifest !== null)
      await writeFile(join(root, "package.json"), manifest);
    return await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

function digest(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

describe("extractNpmManifestCapabilities", () => {
  it("extracts a complete, deterministic manifest capability set with exact evidence", async () => {
    const manifest = [
      "{",
      '  "name": "@scope/fixture",',
      '  "version": "2.0.0",',
      '  "scripts": {',
      '    "postinstall": "echo test",',
      '    "prepare": "echo prepare"',
      "  },",
      '  "bin": "bin/cli.js",',
      '  "dependencies": {',
      '    "left-pad": "^1.0.0"',
      "  },",
      '  "engines": {',
      '    "node": ">=20"',
      "  }",
      "}",
    ].join("\n");

    const result = await withManifest(manifest, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );

    expect(result).toEqual({
      status: "analyzed",
      set: {
        schemaVersion: 1,
        subject: SUBJECT,
        completeness: "complete",
        capabilities: [
          {
            kind: "COMMAND_ENTRYPOINT",
            location: { kind: "runtime" },
            command: "fixture",
            target: "bin/cli.js",
            evidence: [
              {
                file: "package.json",
                line: 8,
                snippet: '"bin": "bin/cli.js",',
              },
            ],
          },
          {
            kind: "DEPENDENCY",
            location: { kind: "manifest" },
            name: "left-pad",
            requirement: "^1.0.0",
            evidence: [
              {
                file: "package.json",
                line: 10,
                snippet: '"left-pad": "^1.0.0"',
              },
            ],
          },
          {
            kind: "INSTALL_HOOK",
            location: {
              kind: "install-script",
              hook: "postinstall",
              applicability: "registry-install",
            },
            contentDigest: {
              algorithm: "sha256",
              value: digest("echo test"),
            },
            evidence: [
              {
                file: "package.json",
                line: 5,
                snippet: '"postinstall": "echo test",',
              },
            ],
          },
          {
            kind: "INSTALL_HOOK",
            location: {
              kind: "install-script",
              hook: "prepare",
              applicability: "git-only",
            },
            contentDigest: {
              algorithm: "sha256",
              value: digest("echo prepare"),
            },
            evidence: [
              {
                file: "package.json",
                line: 6,
                snippet: '"prepare": "echo prepare"',
              },
            ],
          },
          {
            kind: "RUNTIME_CONSTRAINT",
            location: { kind: "manifest" },
            runtime: "node",
            requirement: ">=20",
            evidence: [
              {
                file: "package.json",
                line: 13,
                snippet: '"node": ">=20"',
              },
            ],
          },
        ],
        diagnostics: [],
      },
    });
  });

  it("returns a partial set and flags every malformed relevant field", async () => {
    const manifest = JSON.stringify(
      {
        name: SUBJECT.name,
        version: SUBJECT.version,
        scripts: { install: 42, postinstall: "echo test" },
        bin: { fixture: "bin.js", broken: false },
        dependencies: [],
        engines: { node: 20 },
      },
      null,
      2,
    );

    const result = await withManifest(manifest, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );

    expect(result.status).toBe("analyzed");
    if (result.status !== "analyzed") throw new Error("expected analysis");
    expect(result.set.completeness).toBe("partial");
    expect(
      result.set.capabilities.map((capability) => capability.kind),
    ).toEqual(["COMMAND_ENTRYPOINT", "INSTALL_HOOK"]);
    expect(
      result.set.diagnostics.map((diagnostic) => diagnostic.detail),
    ).toEqual([
      "scripts.install must be a string",
      "bin.broken must be a string",
      "dependencies must be an object",
      "engines.node must be a string",
    ]);
    expect(
      result.set.diagnostics.every((item) => item.evidence.length > 0),
    ).toBe(true);
  });

  it("preserves an npm alias target for report cross-linking", async () => {
    const manifest = JSON.stringify({
      name: SUBJECT.name,
      version: SUBJECT.version,
      dependencies: { wrapper: "npm:@scope/real-package@^1.0.0" },
    });
    const result = await withManifest(manifest, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );
    expect(result.status).toBe("analyzed");
    if (result.status !== "analyzed") throw new Error("expected analysis");
    expect(result.set.capabilities[0]).toMatchObject({
      kind: "DEPENDENCY",
      name: "wrapper",
      targetName: "@scope/real-package",
    });
  });

  it("collects optionalDependencies once, letting dependencies win", async () => {
    const manifest = JSON.stringify({
      name: SUBJECT.name,
      version: SUBJECT.version,
      dependencies: { shared: "^1.0.0" },
      optionalDependencies: { shared: "^2.0.0", native: "^3.0.0" },
    });
    const result = await withManifest(manifest, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );
    expect(result.status).toBe("analyzed");
    if (result.status !== "analyzed") throw new Error("expected analysis");
    expect(
      result.set.capabilities
        .filter((capability) => capability.kind === "DEPENDENCY")
        .map((capability) => [capability.name, capability.requirement]),
    ).toEqual([
      ["native", "^3.0.0"],
      ["shared", "^1.0.0"],
    ]);
  });

  it("records routine install commands without any suppression metadata", async () => {
    // PLAN §6
    const manifest = JSON.stringify({
      name: SUBJECT.name,
      version: SUBJECT.version,
      scripts: {
        postinstall: "node-gyp rebuild",
        install: "husky install",
        preinstall: "patch-package",
        prepare: "node-gyp rebuild && echo extra",
      },
    });
    const result = await withManifest(manifest, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );
    expect(result.status).toBe("analyzed");
    if (result.status !== "analyzed") throw new Error("expected analysis");
    const hooks = result.set.capabilities.filter(
      (capability) => capability.kind === "INSTALL_HOOK",
    );
    expect(hooks.map((capability) => capability.location.hook)).toEqual([
      "install",
      "postinstall",
      "preinstall",
      "prepare",
    ]);
    for (const hook of hooks) {
      expect(Object.keys(hook).sort()).toEqual([
        "contentDigest",
        "evidence",
        "kind",
        "location",
      ]);
    }
  });

  it.each([
    ["comments", '{"name":"@scope/fixture",/* no */"version":"2.0.0"}'],
    ["trailing commas", '{"name":"@scope/fixture","version":"2.0.0",}'],
    ["non-object root", "[]"],
    [
      "duplicate keys",
      '{"name":"@scope/fixture","version":"2.0.0","scripts":{"install":"echo test","install":"echo other"}}',
    ],
  ])(
    "rejects %s instead of accepting ambiguous JSON",
    async (_label, manifest) => {
      const result = await withManifest(manifest, (root) =>
        extractNpmManifestCapabilities({ root }, SUBJECT),
      );
      expect(result.status).toBe("unavailable");
      if (result.status !== "unavailable") throw new Error("expected failure");
      expect(["manifest-invalid-json", "manifest-invalid-root"]).toContain(
        result.failure.kind,
      );
      expect(result.failure.evidence).not.toBeNull();
    },
  );

  it("rejects invalid UTF-8, missing, and oversized manifests loudly", async () => {
    const invalidUtf8 = await withManifest(new Uint8Array([0xff]), (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );
    expect(invalidUtf8).toMatchObject({
      status: "unavailable",
      failure: { kind: "manifest-invalid-json" },
    });

    const missing = await withManifest(null, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );
    expect(missing).toMatchObject({
      status: "unavailable",
      failure: { kind: "manifest-missing", evidence: null },
    });

    const oversized = await withManifest("{}", (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT, {
        maxManifestBytes: 1,
      }),
    );
    expect(oversized).toMatchObject({
      status: "unavailable",
      failure: { kind: "manifest-too-large" },
    });
  });

  it("reports a package.json that is not a regular file as manifest-not-regular", async () => {
    // the severity-null read error (ADR-019).
    const notAFile = await withManifest(null, async (root) => {
      await mkdir(join(root, "package.json"));
      return extractNpmManifestCapabilities({ root }, SUBJECT);
    });
    expect(notAFile).toMatchObject({
      status: "unavailable",
      failure: {
        kind: "manifest-not-regular",
        detail: "package.json is not a regular file",
      },
    });
  });

  it.skipIf(process.getuid?.() === 0 || process.platform === "win32")(
    "reports a regular but unreadable package.json as manifest-unreadable",
    async () => {
      // A mode-000 regular file is not a not-regular failure: lstat accepts it,
      // and only the read fails. Root bypasses the permission bits, and Windows
      // does not apply POSIX mode bits, so skip both.
      const unreadable = await withManifest("{}", async (root) => {
        await chmod(join(root, "package.json"), 0o000);
        return extractNpmManifestCapabilities({ root }, SUBJECT);
      });
      expect(unreadable).toMatchObject({
        status: "unavailable",
        failure: { kind: "manifest-unreadable" },
      });
    },
  );

  it("bounds evidence snippets while retaining the relevant source", async () => {
    const manifest = JSON.stringify({
      name: SUBJECT.name,
      version: SUBJECT.version,
      scripts: { postinstall: "echo test" },
      padding: "x".repeat(500),
    });
    const result = await withManifest(manifest, (root) =>
      extractNpmManifestCapabilities({ root }, SUBJECT),
    );

    expect(result.status).toBe("analyzed");
    if (result.status !== "analyzed") throw new Error("expected analysis");
    const hook = result.set.capabilities.find(
      (capability) => capability.kind === "INSTALL_HOOK",
    );
    expect(hook?.evidence[0].snippet).toContain("postinstall");
    expect(hook?.evidence[0].snippet.length).toBeLessThanOrEqual(240);
  });

  it("rejects a manifest whose identity differs from the lockfile subject", async () => {
    const result = await withManifest(
      '{"name":"other","version":"2.0.0"}',
      (root) => extractNpmManifestCapabilities({ root }, SUBJECT),
    );
    expect(result).toMatchObject({
      status: "unavailable",
      failure: { kind: "identity-mismatch" },
    });
  });

  it("returns a typed unavailable result when analysis is aborted", async () => {
    const controller = new AbortController();
    controller.abort();
    const result = await withManifest(
      '{"name":"@scope/fixture","version":"2.0.0"}',
      (root) =>
        extractNpmManifestCapabilities({ root }, SUBJECT, {
          signal: controller.signal,
        }),
    );

    expect(result).toMatchObject({
      status: "unavailable",
      failure: { kind: "analysis-aborted" },
    });
  });

  it("throws typed errors for caller configuration and handoff contract bugs", async () => {
    await expect(
      extractNpmManifestCapabilities({ root: "relative" }, SUBJECT),
    ).rejects.toBeInstanceOf(ManifestCapabilityExtractorContractError);

    await withManifest("{}", async (root) => {
      await expect(
        extractNpmManifestCapabilities({ root }, SUBJECT, {
          maxManifestBytes: 0,
        }),
      ).rejects.toBeInstanceOf(ManifestCapabilityExtractorConfigurationError);
    });
  });

  it("rejects a null signal with the configuration error", async () => {
    await withManifest("{}", async (root) => {
      const result = extractNpmManifestCapabilities({ root }, SUBJECT, {
        signal: null as unknown as AbortSignal,
      });
      await expect(result).rejects.toBeInstanceOf(
        ManifestCapabilityExtractorConfigurationError,
      );
      await expect(result).rejects.toThrow("signal must implement AbortSignal");
    });
  });

  it("rejects a signal-like object without removeEventListener with the configuration error", async () => {
    await withManifest("{}", async (root) => {
      const result = extractNpmManifestCapabilities({ root }, SUBJECT, {
        signal: {
          aborted: false,
          addEventListener: () => undefined,
        } as unknown as AbortSignal,
      });
      await expect(result).rejects.toBeInstanceOf(
        ManifestCapabilityExtractorConfigurationError,
      );
      await expect(result).rejects.toThrow("signal must implement AbortSignal");
    });
  });
});
