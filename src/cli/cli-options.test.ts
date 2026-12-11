import { describe, expect, it } from "vitest";
import { CliUsageError } from "./cli-errors.js";
import {
  CLI_HELP,
  parseCliArguments,
  type CliArguments,
} from "./cli-options.js";

function defaults(overrides: Partial<CliArguments> = {}): CliArguments {
  return {
    help: false,
    version: false,
    base: null,
    repo: null,
    head: null,
    pr: null,
    lockfilePath: "package-lock.json",
    oldLockfilePath: null,
    newLockfilePath: null,
    outputPath: null,
    format: "text",
    configPath: null,
    failOn: "CRITICAL",
    strict: false,
    intelUrl: null,
    ...overrides,
  };
}

describe("CLI options", () => {
  it("parses the base and optional report format", () => {
    expect(parseCliArguments(["--base", "main"])).toEqual(
      defaults({ base: "main" }),
    );
    expect(
      parseCliArguments(["--format", "json", "--base", "origin/main"]),
    ).toEqual(defaults({ base: "origin/main", format: "json" }));
    expect(parseCliArguments(["--base", "main", "--format", "sarif"])).toEqual(
      defaults({ base: "main", format: "sarif" }),
    );
  });

  it("parses the GitHub repository modes", () => {
    expect(parseCliArguments(["--repo", "owner/name", "--pr", "42"])).toEqual(
      defaults({ repo: "owner/name", pr: 42 }),
    );
    expect(
      parseCliArguments([
        "--repo",
        "https://github.com/owner/name",
        "--base",
        "main",
        "--head",
        "feature",
        "--lockfile",
        "packages/app/package-lock.json",
      ]),
    ).toEqual(
      defaults({
        repo: "https://github.com/owner/name",
        base: "main",
        head: "feature",
        lockfilePath: "packages/app/package-lock.json",
      }),
    );
  });

  it("parses a local lockfile pair with or without a baseline", () => {
    expect(
      parseCliArguments([
        "--old-lockfile",
        "old.json",
        "--new-lockfile",
        "head.json",
        "--output",
        "report.json",
      ]),
    ).toEqual(
      defaults({
        oldLockfilePath: "old.json",
        newLockfilePath: "head.json",
        outputPath: "report.json",
      }),
    );
    expect(parseCliArguments(["--new-lockfile", "head.json"])).toEqual(
      defaults({ newLockfilePath: "head.json" }),
    );
  });

  it("parses an intelligence feed URL", () => {
    expect(
      parseCliArguments([
        "--base",
        "main",
        "--intel-url",
        "https://intel.example",
      ]),
    ).toMatchObject({ intelUrl: "https://intel.example" });
  });

  it("parses a case-insensitive --fail-on threshold", () => {
    expect(
      parseCliArguments(["--base", "main", "--fail-on", "high"]),
    ).toMatchObject({ failOn: "HIGH" });
    expect(
      parseCliArguments(["--fail-on", "none", "--base", "main"]),
    ).toMatchObject({ failOn: "none" });
  });

  it("accepts help and version without a comparison mode", () => {
    expect(parseCliArguments(["--help"])).toEqual(defaults({ help: true }));
    expect(parseCliArguments(["--version"])).toEqual(
      defaults({ version: true }),
    );
    expect(CLI_HELP).toContain("capdelta --repo <owner/name|url>");
    expect(CLI_HELP).toContain("--version");
  });

  it.each([
    { argv: ["--base"], message: "--base requires a Git revision" },
    { argv: ["--base", ""], message: "--base requires a Git revision" },
    {
      argv: ["--base", "main", "--base", "HEAD"],
      message: "--base may only be provided once",
    },
    { argv: ["--repo"], message: "--repo requires owner/name or a GitHub URL" },
    { argv: ["--head"], message: "--head requires a Git ref" },
    { argv: ["--pr"], message: "--pr requires a pull request number" },
    { argv: ["--pr", "0"], message: "--pr must be a positive integer" },
    { argv: ["--pr", "1.5"], message: "--pr must be a positive integer" },
    { argv: ["--pr", "abc"], message: "--pr must be a positive integer" },
    { argv: ["--output"], message: "--output requires a path" },
    { argv: ["--old-lockfile"], message: "--old-lockfile requires a path" },
    { argv: ["--new-lockfile", ""], message: "--new-lockfile requires a path" },
    {
      argv: ["--lockfile"],
      message: "--lockfile requires a path",
    },
    {
      argv: ["--lockfile", "/abs/package-lock.json"],
      message: "--lockfile must be a normalized relative POSIX path",
    },
    {
      argv: ["--lockfile", "packages/../package-lock.json"],
      message: "--lockfile must be a normalized relative POSIX path",
    },
    {
      argv: ["--lockfile", "a.json", "--lockfile", "b.json"],
      message: "--lockfile may only be provided once",
    },
    { argv: ["--format"], message: "--format must be text, json, or sarif" },
    {
      argv: ["--format", "yaml"],
      message: "--format must be text, json, or sarif",
    },
    { argv: ["--config"], message: "--config requires a path" },
    { argv: ["--config", ""], message: "--config requires a path" },
    {
      argv: ["--strict", "--strict"],
      message: "--strict may only be provided once",
    },
    {
      argv: ["--format", "text", "--format", "json"],
      message: "--format may only be provided once",
    },
    { argv: ["--unknown"], message: 'unknown argument "--unknown"' },
    { argv: ["--fail-on"], message: "--fail-on requires a severity or none" },
    {
      argv: ["--fail-on", "--strict"],
      message: "--fail-on requires a severity or none",
    },
    {
      argv: ["--fail-on", "urgent"],
      message: "--fail-on must be CRITICAL, HIGH, MEDIUM, LOW, INFO, or none",
    },
    {
      argv: ["--fail-on", "HIGH", "--fail-on", "LOW"],
      message: "--fail-on may only be provided once",
    },
    { argv: ["--intel-url"], message: "--intel-url requires a URL" },
    {
      argv: [
        "--intel-url",
        "https://one.example",
        "--intel-url",
        "https://two.example",
      ],
      message: "--intel-url may only be provided once",
    },
  ])("rejects invalid usage: $message", ({ argv, message }) => {
    expect(() => parseCliArguments(argv)).toThrow(new CliUsageError(message));
  });

  it.each([
    {
      argv: ["--old-lockfile", "old.json"],
      message: "--old-lockfile requires --new-lockfile",
    },
    {
      argv: ["--new-lockfile", "head.json", "--base", "main"],
      message:
        "--base cannot be combined with --old-lockfile or --new-lockfile",
    },
    {
      argv: ["--new-lockfile", "head.json", "--repo", "owner/name"],
      message:
        "--repo cannot be combined with --old-lockfile or --new-lockfile",
    },
    {
      argv: [
        "--new-lockfile",
        "head.json",
        "--repo",
        "owner/name",
        "--head",
        "feature",
      ],
      message:
        "--repo cannot be combined with --old-lockfile or --new-lockfile",
    },
    {
      argv: ["--head", "feature"],
      message: "--head requires --repo",
    },
    {
      argv: ["--pr", "42"],
      message: "--pr requires --repo",
    },
    {
      argv: ["--repo", "owner/name", "--pr", "42", "--head", "feature"],
      message: "--pr cannot be combined with --head",
    },
    {
      argv: ["--repo", "owner/name", "--pr", "42", "--base", "main"],
      message: "--pr cannot be combined with --base",
    },
  ])("rejects invalid combinations: $message", ({ argv, message }) => {
    expect(() => parseCliArguments(argv)).toThrow(new CliUsageError(message));
  });
});
