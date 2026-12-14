import {
  parseFailOn,
  SeverityGateConfigurationError,
  type FailOn,
} from "../core/run-severity.js";
import { isNormalizedRelativePosixPath } from "../core/repository-path.js";
import { CliUsageError } from "./cli-errors.js";

/**
 * BSD sysexits EX_USAGE; strict incomplete-analysis failures use exit 2.
 * Severity-gate failures and operational errors share exit 1; stderr names
 * the cause.
 */
export const USAGE_ERROR_EXIT_CODE = 64;
export const STRICT_ANALYSIS_EXIT_CODE = 2;
// PLAN §4.5
export const DEFAULT_FAIL_ON: FailOn = "CRITICAL";
export const DEFAULT_LOCKFILE_PATH = "package-lock.json";

export type CliFormat = "text" | "json" | "sarif";

export const CLI_HELP = [
  "Usage:",
  "  capdelta --base <ref> [options]",
  "  capdelta --repo <owner/name|url> [--base <ref>] [--head <ref> | --pr <number>] [options]",
  "  capdelta --new-lockfile <path> [--old-lockfile <path>] [options]",
  "  capdelta --version",
  "",
  "Compare an npm lockfile with a Git base revision, a GitHub repository, or",
  "another local lockfile.",
  "",
  "Options:",
  "  --base <ref>           Git revision used as the baseline; with --repo, the",
  "                         base branch (default: the repository default branch)",
  "  --repo <owner/name>    Analyze a GitHub repository through the REST API",
  "                         without cloning (owner/name or a GitHub URL)",
  "  --head <ref>           Head ref or SHA for --repo mode (default: the",
  "                         repository default branch)",
  "  --pr <number>          Pull request number for --repo mode; resolves the",
  "                         base and head SHAs and the changed files",
  "  --lockfile <path>      Lockfile to diff, relative to the working directory",
  "                         or repository root (default: package-lock.json)",
  "  --old-lockfile <path>  Baseline lockfile read directly from disk; requires",
  "                         --new-lockfile",
  "  --new-lockfile <path>  Current lockfile read directly from disk; without",
  "                         --old-lockfile this is first-run mode",
  "  --format <format>      Report format: text, json, or sarif (default: text)",
  "  --output <path>        Write the report to a file instead of stdout",
  "  --config <path>        Allowlist config, read from the base commit in Git",
  "                         and GitHub modes (default: .capdelta.yml)",
  "  --intel-url <url>      Query a shared intelligence feed for artifacts",
  "                         reviewers confirmed malicious (https, or http on",
  "                         localhost, 127.0.0.1, [::1])",
  "  --fail-on <severity>   Exit 1 at or above CRITICAL, HIGH, MEDIUM, LOW, INFO,",
  "                         or never with none (default: CRITICAL)",
  "  --strict               Exit 2 when any content is unanalyzed; takes",
  "                         precedence over --fail-on",
  "  --version              Print the capdelta version and exit",
  "  --help                 Show this help",
  "",
].join("\n");

export interface CliArguments {
  help: boolean;
  version: boolean;
  base: string | null;
  repo: string | null;
  head: string | null;
  pr: number | null;
  lockfilePath: string;
  oldLockfilePath: string | null;
  newLockfilePath: string | null;
  outputPath: string | null;
  format: CliFormat;
  configPath: string | null;
  failOn: FailOn;
  strict: boolean;
  intelUrl: string | null;
}

interface FlagDefinition {
  takesValue: boolean;
  apply(args: CliArguments, value: string | undefined): void;
}

const FLAGS = new Map<string, FlagDefinition>([
  [
    "--help",
    {
      takesValue: false,
      apply: (args) => {
        args.help = true;
      },
    },
  ],
  [
    "--version",
    {
      takesValue: false,
      apply: (args) => {
        args.version = true;
      },
    },
  ],
  [
    "--strict",
    {
      takesValue: false,
      apply: (args) => {
        args.strict = true;
      },
    },
  ],
  [
    "--base",
    {
      takesValue: true,
      apply: (args, value) => {
        args.base = requireValue("--base", value, "a Git revision");
      },
    },
  ],
  [
    "--repo",
    {
      takesValue: true,
      apply: (args, value) => {
        args.repo = requireValue("--repo", value, "owner/name or a GitHub URL");
      },
    },
  ],
  [
    "--head",
    {
      takesValue: true,
      apply: (args, value) => {
        args.head = requireValue("--head", value, "a Git ref");
      },
    },
  ],
  [
    "--pr",
    {
      takesValue: true,
      apply: (args, value) => {
        args.pr = parsePrNumber(value);
      },
    },
  ],
  [
    "--lockfile",
    {
      takesValue: true,
      apply: (args, value) => {
        args.lockfilePath = parseLockfilePath("--lockfile", value);
      },
    },
  ],
  [
    "--old-lockfile",
    {
      takesValue: true,
      apply: (args, value) => {
        args.oldLockfilePath = requireValue("--old-lockfile", value, "a path");
      },
    },
  ],
  [
    "--new-lockfile",
    {
      takesValue: true,
      apply: (args, value) => {
        args.newLockfilePath = requireValue("--new-lockfile", value, "a path");
      },
    },
  ],
  [
    "--output",
    {
      takesValue: true,
      apply: (args, value) => {
        args.outputPath = requireValue("--output", value, "a path");
      },
    },
  ],
  [
    "--format",
    {
      takesValue: true,
      apply: (args, value) => {
        args.format = parseFormat(value);
      },
    },
  ],
  [
    "--config",
    {
      takesValue: true,
      apply: (args, value) => {
        args.configPath = requireValue("--config", value, "a path");
      },
    },
  ],
  [
    "--fail-on",
    {
      takesValue: true,
      apply: (args, value) => {
        args.failOn = parseFailOnArgument(value);
      },
    },
  ],
  [
    "--intel-url",
    {
      takesValue: true,
      apply: (args, value) => {
        args.intelUrl = requireValue("--intel-url", value, "a URL");
      },
    },
  ],
]);

export function parseCliArguments(argv: readonly string[]): CliArguments {
  const args: CliArguments = {
    help: false,
    version: false,
    base: null,
    repo: null,
    head: null,
    pr: null,
    lockfilePath: DEFAULT_LOCKFILE_PATH,
    oldLockfilePath: null,
    newLockfilePath: null,
    outputPath: null,
    format: "text",
    configPath: null,
    failOn: DEFAULT_FAIL_ON,
    strict: false,
    intelUrl: null,
  };
  const seen = new Set<string>();

  let skipValue = false;
  for (const [index, argument] of argv.entries()) {
    if (skipValue) {
      skipValue = false;
      continue;
    }
    const definition = FLAGS.get(argument);
    if (definition === undefined) {
      throw new CliUsageError(`unknown argument ${JSON.stringify(argument)}`);
    }
    if (seen.has(argument)) {
      throw new CliUsageError(`${argument} may only be provided once`);
    }
    seen.add(argument);
    definition.apply(args, argv[index + 1]);
    skipValue = definition.takesValue;
  }

  validateCombinations(args);
  return args;
}

function validateCombinations(args: CliArguments): void {
  if (args.oldLockfilePath !== null && args.newLockfilePath === null) {
    throw new CliUsageError("--old-lockfile requires --new-lockfile");
  }
  if (args.oldLockfilePath !== null || args.newLockfilePath !== null) {
    for (const [flag, present] of [
      ["--base", args.base !== null],
      ["--repo", args.repo !== null],
      ["--head", args.head !== null],
      ["--pr", args.pr !== null],
    ] as const) {
      if (present) {
        throw new CliUsageError(
          `${flag} cannot be combined with --old-lockfile or --new-lockfile`,
        );
      }
    }
  }
  if (args.head !== null && args.repo === null) {
    throw new CliUsageError("--head requires --repo");
  }
  if (args.pr !== null && args.repo === null) {
    throw new CliUsageError("--pr requires --repo");
  }
  if (args.pr !== null && args.head !== null) {
    throw new CliUsageError("--pr cannot be combined with --head");
  }
  if (args.pr !== null && args.base !== null) {
    throw new CliUsageError("--pr cannot be combined with --base");
  }
}

function requireValue(
  flag: string,
  value: string | undefined,
  noun: string,
): string {
  if (value === undefined || value.length === 0 || value.startsWith("--")) {
    throw new CliUsageError(`${flag} requires ${noun}`);
  }
  return value;
}

function parseLockfilePath(flag: string, value: string | undefined): string {
  const path = requireValue(flag, value, "a path");
  if (!isNormalizedRelativePosixPath(path)) {
    throw new CliUsageError(`${flag} must be a normalized relative POSIX path`);
  }
  return path;
}

function parsePrNumber(value: string | undefined): number {
  const raw = requireValue("--pr", value, "a pull request number");
  if (!/^[1-9][0-9]*$/u.test(raw)) {
    throw new CliUsageError("--pr must be a positive integer");
  }
  const number = Number(raw);
  if (!Number.isSafeInteger(number)) {
    throw new CliUsageError("--pr must be a positive integer");
  }
  return number;
}

function parseFormat(value: string | undefined): CliFormat {
  if (value === "text" || value === "json" || value === "sarif") {
    return value;
  }
  throw new CliUsageError("--format must be text, json, or sarif");
}

function parseFailOnArgument(value: string | undefined): FailOn {
  if (value === undefined || value.startsWith("--")) {
    throw new CliUsageError("--fail-on requires a severity or none");
  }
  try {
    return parseFailOn(value);
  } catch (error: unknown) {
    if (error instanceof SeverityGateConfigurationError) {
      throw new CliUsageError(
        "--fail-on must be CRITICAL, HIGH, MEDIUM, LOW, INFO, or none",
      );
    }
    throw error;
  }
}
