import { readFile, writeFile } from "node:fs/promises";
import { resolve, sep } from "node:path";
import {
  analyzeChangedPackages,
  hasUnanalyzedContent,
  type CapabilityAnalysisRun,
} from "../core/capability-analysis-pipeline.js";
import {
  emptyCapdeltaConfig,
  parseCapdeltaConfig,
  type CapdeltaConfig,
} from "../core/capdelta-config.js";
import { isRecord } from "../core/guards.js";
import { diffNpmLockfiles } from "../core/npm/lockfile-differ.js";
import {
  IntelClientConfigurationError,
  lookupIntel,
  validateIntelUrl,
} from "../core/intel-client.js";
import { intelMatches } from "../core/intel-match.js";
import {
  readRegularFile,
  readRegularFileOperation,
  type ReadRegularFileResult,
} from "../core/read-regular-file.js";
import {
  buildRunReport,
  formatJsonRunReport,
  formatTextRunReport,
  type JsonRunReport,
} from "../core/reporter.js";
import {
  evaluateSeverityGate,
  hasOperationalFailure,
  operationalFailureCount,
  operationalFailureMessage,
} from "../core/run-severity.js";
import { renderSarifReport } from "../core/sarif-reporter.js";
import {
  CliOperationalError,
  CliUsageError,
  decodeUtf8,
  terminalSafeError,
  terminalSafeText,
} from "./cli-errors.js";
import {
  CLI_HELP,
  parseCliArguments,
  STRICT_ANALYSIS_EXIT_CODE,
  USAGE_ERROR_EXIT_CODE,
  type CliArguments,
} from "./cli-options.js";
import {
  inspectGitLockfileChange,
  pathChanged,
  readGitBaseFile,
  readGitBaseLockfile,
} from "./git-lockfile-retriever.js";
import {
  parseGitHubRepo,
  readGitHubLockfiles,
  resolveGitHubBranchPair,
  resolveGitHubPr,
  type GitHubBranchPairTarget,
  type GitHubClientOptions,
} from "./github-lockfile-retriever.js";

export { CliError, CliOperationalError, CliUsageError } from "./cli-errors.js";

const DEFAULT_CONFIG_PATH = ".capdelta.yml";
const DEFAULT_MAX_LOCKFILE_BYTES = 50 * 1024 * 1024;
const MAX_CONFIG_BYTES = 256 * 1024;

export interface CliRuntime {
  cwd: string;
  stdout(value: string): void;
  stderr(value: string): void;
  fetchImpl?: typeof fetch;
  /** ADR-018 test seam: injectable backoff, so retry tests never wait. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  maxLockfileBytes?: number;
  /**
   * ADR-019 test seam: replaces the analysis pipeline so entry-point tests can
   * inject the environmental stage failures (a residual filesystem error, an
   * unreadable manifest) that inert bytes cannot reproduce. Production never
   * sets it.
   */
  analyze?: typeof analyzeChangedPackages;
}

interface AnalysisOutcome {
  run: CapabilityAnalysisRun;
  report: JsonRunReport;
  lockfilePath: string;
}

export async function executeCli(
  argv: readonly string[],
  runtime: CliRuntime,
): Promise<number> {
  try {
    const args = parseCliArguments(argv);
    if (args.help) {
      runtime.stdout(CLI_HELP);
      return 0;
    }
    if (args.version) {
      runtime.stdout(`capdelta ${await readPackageVersion()}\n`);
      return 0;
    }
    const intelUrl =
      args.intelUrl === null ? null : validateIntelUrl(args.intelUrl).href;
    const outcome = await analyzeTarget(args, intelUrl, runtime);
    // Unchanged lockfile: the PLAN §2 fast path has nothing to gate.
    if (outcome === null) return 0;

    // The report is already delivered; gate, strict, and operational failure
    // only pick the exit.
    await deliverReport(outcome, args, runtime);
    return decideExit(outcome, args, runtime);
  } catch (error: unknown) {
    // A service URL the operator typed is a usage error, not a check result.
    const exitCode =
      error instanceof CliUsageError ||
      error instanceof IntelClientConfigurationError
        ? USAGE_ERROR_EXIT_CODE
        : 1;
    runtime.stderr(
      `capdelta: ${
        error instanceof IntelClientConfigurationError
          ? terminalSafeText(error.message)
          : terminalSafeError(error)
      }\n`,
    );
    if (error instanceof CliUsageError) runtime.stderr(`\n${CLI_HELP}`);
    return exitCode;
  }
}

async function analyzeTarget(
  args: CliArguments,
  intelUrl: string | null,
  runtime: CliRuntime,
): Promise<AnalysisOutcome | null> {
  if (args.newLockfilePath !== null) {
    return analyzeLocalFiles(args, args.newLockfilePath, intelUrl, runtime);
  }
  if (args.repo !== null) {
    return analyzeGitHubRepository(args, args.repo, intelUrl, runtime);
  }
  if (args.base !== null) {
    return analyzeGitCheckout(args, args.base, intelUrl, runtime);
  }
  throw new CliUsageError(
    "one of --base, --repo, or --new-lockfile is required",
  );
}

async function analyzeGitCheckout(
  args: CliArguments,
  base: string,
  intelUrl: string | null,
  runtime: CliRuntime,
): Promise<AnalysisOutcome | null> {
  const maxLockfileBytes = resolveMaxLockfileBytes(runtime.maxLockfileBytes);
  const inspection = await inspectGitLockfileChange(
    base,
    runtime.cwd,
    {},
    args.lockfilePath,
  );
  if (!inspection.changed) return null;

  const [baseText, headText] = await Promise.all([
    readGitBaseLockfile(
      inspection.commit,
      runtime.cwd,
      maxLockfileBytes,
      args.lockfilePath,
    ),
    readHeadLockfile(runtime.cwd, args.lockfilePath, maxLockfileBytes),
  ]);
  const config = await readBaseConfig(
    inspection.commit,
    runtime,
    args.configPath ?? DEFAULT_CONFIG_PATH,
    args.configPath === null,
  );
  return analyzeLockfiles({
    oldLockfile:
      baseText === null
        ? null
        : parseLockfile(baseText, "base", args.lockfilePath),
    headLockfile: parseLockfile(headText, "head", args.lockfilePath),
    config,
    intelUrl,
    lockfilePath: args.lockfilePath,
    runtime,
  });
}

async function analyzeLocalFiles(
  args: CliArguments,
  newLockfilePath: string,
  intelUrl: string | null,
  runtime: CliRuntime,
): Promise<AnalysisOutcome> {
  const maxLockfileBytes = resolveMaxLockfileBytes(runtime.maxLockfileBytes);
  const oldLockfilePath = args.oldLockfilePath;
  const [oldText, headText] = await Promise.all([
    oldLockfilePath === null
      ? Promise.resolve(null)
      : readLocalLockfile(
          resolve(runtime.cwd, oldLockfilePath),
          `baseline lockfile ${oldLockfilePath}`,
          maxLockfileBytes,
        ),
    readLocalLockfile(
      resolve(runtime.cwd, newLockfilePath),
      `head lockfile ${newLockfilePath}`,
      maxLockfileBytes,
    ),
  ]);
  const config = await readLocalConfig(
    runtime.cwd,
    args.configPath ?? DEFAULT_CONFIG_PATH,
    args.configPath === null,
  );
  return analyzeLockfiles({
    oldLockfile:
      oldText === null || oldLockfilePath === null
        ? null
        : parseLockfile(oldText, "base", oldLockfilePath),
    headLockfile: parseLockfile(headText, "head", newLockfilePath),
    config,
    intelUrl,
    lockfilePath: args.lockfilePath,
    runtime,
  });
}

async function analyzeGitHubRepository(
  args: CliArguments,
  repoInput: string,
  intelUrl: string | null,
  runtime: CliRuntime,
): Promise<AnalysisOutcome | null> {
  const repo = parseGitHubRepo(repoInput);
  const options: GitHubClientOptions =
    runtime.fetchImpl === undefined ? {} : { fetchImpl: runtime.fetchImpl };
  const prNumber = args.pr;
  let target: GitHubBranchPairTarget;
  if (prNumber !== null) {
    const pullRequest = await resolveGitHubPr(
      {
        owner: repo.owner,
        repo: repo.repo,
        prNumber,
        lockfilePath: args.lockfilePath,
      },
      options,
    );
    if (!pullRequest.lockfileChanged) return null;
    target = pullRequest;
  } else {
    target = await resolveGitHubBranchPair(
      {
        owner: repo.owner,
        repo: repo.repo,
        ...(args.base === null ? {} : { baseRef: args.base }),
        ...(args.head === null ? {} : { headRef: args.head }),
      },
      options,
    );
    if (target.baseSha === target.headSha) return null;
  }

  const configPath = args.configPath ?? DEFAULT_CONFIG_PATH;
  const contents = await readGitHubLockfiles(
    {
      owner: repo.owner,
      repo: repo.repo,
      baseSha: target.baseSha,
      headSha: target.headSha,
      headOwner: target.headOwner,
      headRepo: target.headRepo,
      lockfilePath: args.lockfilePath,
      configPath,
      maxLockfileBytes: resolveMaxLockfileBytes(runtime.maxLockfileBytes),
    },
    options,
  );
  if (args.configPath !== null && contents.config === null) {
    runtime.stderr(
      `capdelta: ${terminalSafeText(configPath)} is not present at base ${target.baseSha}; no exceptions applied\n`,
    );
  }
  return analyzeLockfiles({
    oldLockfile:
      contents.baseLockfile === null
        ? null
        : parseLockfile(contents.baseLockfile, "base", args.lockfilePath),
    headLockfile: parseLockfile(
      contents.headLockfile,
      "head",
      args.lockfilePath,
    ),
    config:
      contents.config === null
        ? emptyCapdeltaConfig()
        : parseConfigText(contents.config, configPath, "base"),
    intelUrl,
    lockfilePath: args.lockfilePath,
    runtime,
  });
}

interface LockfileAnalysisRequest {
  oldLockfile: unknown;
  headLockfile: unknown;
  config: CapdeltaConfig;
  intelUrl: string | null;
  lockfilePath: string;
  runtime: CliRuntime;
}

async function analyzeLockfiles(
  request: LockfileAnalysisRequest,
): Promise<AnalysisOutcome> {
  const { runtime } = request;
  const lockfileDiff = diffNpmLockfiles(
    request.oldLockfile,
    request.headLockfile,
  );
  if (request.intelUrl !== null) {
    // The feed URL is a CLI argument only. Reading it from .capdelta.yml would
    // let a pull request point the check at a feed that never matches (ADR-015).
    const intel = await lookupIntel(lockfileDiff.changed, {
      baseUrl: request.intelUrl,
      ...(runtime.fetchImpl === undefined
        ? {}
        : { fetchImpl: runtime.fetchImpl }),
    });
    for (const warning of intel.warnings) {
      runtime.stderr(`capdelta: warning: ${terminalSafeText(warning)}\n`);
    }
    // A loop, not a spread: argument spreading has a stack limit.
    for (const match of intelMatches(lockfileDiff.changed, intel.findings)) {
      lockfileDiff.findings.push(match);
    }
  }
  const analyze = runtime.analyze ?? analyzeChangedPackages;
  const analysis = await analyze(lockfileDiff, {
    fetcher: {
      ...(runtime.fetchImpl === undefined
        ? {}
        : { fetchImpl: runtime.fetchImpl }),
      ...(runtime.sleep === undefined ? {} : { sleep: runtime.sleep }),
    },
    config: request.config,
  });
  return {
    run: analysis,
    report: buildRunReport(analysis),
    lockfilePath: request.lockfilePath,
  };
}

async function deliverReport(
  outcome: AnalysisOutcome,
  args: CliArguments,
  runtime: CliRuntime,
): Promise<void> {
  const text =
    args.format === "sarif"
      ? renderSarifReport(outcome.run, {
          lockfilePath: outcome.lockfilePath,
        })
      : args.format === "json"
        ? formatJsonRunReport(outcome.report)
        : formatTextRunReport(outcome.report);
  if (args.outputPath === null) {
    runtime.stdout(text);
    return;
  }
  try {
    await writeFile(resolve(runtime.cwd, args.outputPath), text, {
      encoding: "utf8",
      mode: 0o600,
    });
  } catch (error: unknown) {
    throw new CliOperationalError(
      `cannot write the report to ${args.outputPath}`,
      { cause: error },
    );
  }
}

function decideExit(
  outcome: AnalysisOutcome,
  args: CliArguments,
  runtime: CliRuntime,
): number {
  const gate = evaluateSeverityGate(outcome.report, args.failOn);
  if (gate.fail) {
    runtime.stderr(
      `capdelta: ${String(gate.matchingCount)} finding(s) at or above ${args.failOn} (highest: ${gate.highest ?? "none"})\n`,
    );
  }
  // ADR-018: a transient fetch failure that outlived its retries, or a
  // deadline/cancellation stop, fails the run even in report-only mode.
  const operationalCount = operationalFailureCount(outcome.run);
  const operationalFailure = hasOperationalFailure(outcome.run);
  if (operationalFailure) {
    runtime.stderr(`${operationalFailureMessage(operationalCount)}\n`);
  }
  if (args.strict && hasUnanalyzedContent(outcome.run)) {
    runtime.stderr("capdelta: strict mode found unanalyzed content\n");
    // PLAN §4.5 promises exit 2 for unanalyzed content, even when the
    // severity gate or an operational failure also failed; stderr above
    // still names every cause.
    return STRICT_ANALYSIS_EXIT_CODE;
  }
  return gate.fail || operationalFailure ? 1 : 0;
}

async function readPackageVersion(): Promise<string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      await readFile(new URL("../../package.json", import.meta.url), "utf8"),
    ) as unknown;
  } catch (error: unknown) {
    throw new CliOperationalError("cannot read the capdelta package version", {
      cause: error,
    });
  }
  if (!isRecord(parsed) || typeof parsed.version !== "string") {
    throw new CliOperationalError("capdelta package.json has no version");
  }
  return parsed.version;
}

/**
 * Policy comes from the same base commit as the base lockfile, never the
 * working tree, so a change under review cannot approve its own exception
 * (ADR-015). Working-tree changes are only reported; head YAML is never
 * parsed.
 */
async function readBaseConfig(
  commit: string,
  runtime: CliRuntime,
  configPath: string,
  isDefault: boolean,
): Promise<CapdeltaConfig> {
  const text = await readGitBaseFile(
    commit,
    runtime.cwd,
    configPath,
    MAX_CONFIG_BYTES,
  );
  // Diagnostic only: a failed comparison must not discard valid base policy.
  let changed = false;
  try {
    changed = await pathChanged(commit, runtime.cwd, configPath);
  } catch (error: unknown) {
    if (!(error instanceof CliOperationalError)) throw error;
    runtime.stderr(
      `capdelta: could not compare ${terminalSafeText(configPath)} with base ${commit}; the base version is used: ${terminalSafeError(error)}\n`,
    );
  }
  if (changed) {
    runtime.stderr(
      `capdelta: ${terminalSafeText(configPath)} differs from base ${commit}; the base version is used\n`,
    );
  }
  if (text === null) {
    if (!isDefault || changed) {
      runtime.stderr(
        `capdelta: ${terminalSafeText(configPath)} is not present at base ${commit}; no exceptions applied\n`,
      );
    }
    return emptyCapdeltaConfig();
  }
  return parseConfigText(text, configPath, "base");
}

async function readLocalConfig(
  cwd: string,
  configPath: string,
  isDefault: boolean,
): Promise<CapdeltaConfig> {
  let read: ReadRegularFileResult;
  try {
    read = await readRegularFile(resolve(cwd, configPath), MAX_CONFIG_BYTES);
  } catch (error: unknown) {
    if (isMissingFile(error)) {
      if (!isDefault) {
        throw new CliUsageError(`config ${configPath} does not exist`);
      }
      return emptyCapdeltaConfig();
    }
    throw new CliOperationalError(`cannot read config ${configPath}`, {
      cause: error,
    });
  }
  if (read.kind === "not-regular") {
    throw new CliOperationalError(
      `config ${configPath} must be a regular file, not a symlink`,
    );
  }
  if (read.kind === "too-large") {
    throw new CliOperationalError(
      `config ${configPath} exceeds the ${String(MAX_CONFIG_BYTES)} byte limit`,
    );
  }
  return parseConfigText(
    decodeUtf8(read.bytes, `config ${configPath}`),
    configPath,
    "config",
  );
}

function parseConfigText(
  text: string,
  configPath: string,
  kind: "base" | "config",
): CapdeltaConfig {
  try {
    return parseCapdeltaConfig(text);
  } catch (error: unknown) {
    throw new CliOperationalError(`${kind} config ${configPath} is invalid`, {
      cause: error,
    });
  }
}

function isMissingFile(error: unknown): boolean {
  return (
    error instanceof Error &&
    "code" in error &&
    (error as { code?: unknown }).code === "ENOENT"
  );
}

function resolveMaxLockfileBytes(value: number | undefined): number {
  const resolved = value ?? DEFAULT_MAX_LOCKFILE_BYTES;
  if (!Number.isSafeInteger(resolved) || resolved <= 0) {
    throw new CliOperationalError(
      "maxLockfileBytes must be a positive safe integer",
    );
  }
  return resolved;
}

function resolveLockfilePath(cwd: string, lockfilePath: string): string {
  const root = resolve(cwd);
  const path = resolve(root, ...lockfilePath.split("/"));
  if (path !== root && !path.startsWith(`${root}${sep}`)) {
    throw new CliOperationalError(
      `${JSON.stringify(lockfilePath)} escapes the working directory`,
    );
  }
  return path;
}

async function readHeadLockfile(
  cwd: string,
  lockfilePath: string,
  maxBytes: number,
): Promise<string> {
  return readLocalLockfile(
    resolveLockfilePath(cwd, lockfilePath),
    `head ${lockfilePath}`,
    maxBytes,
  );
}

async function readLocalLockfile(
  path: string,
  label: string,
  maxBytes: number,
): Promise<string> {
  let read: ReadRegularFileResult;
  try {
    read = await readRegularFile(path, maxBytes);
  } catch (error: unknown) {
    const message =
      readRegularFileOperation(error) === "inspect"
        ? `cannot inspect ${label}`
        : `cannot read ${label}`;
    throw new CliOperationalError(message, {
      cause: error,
    });
  }
  if (read.kind === "not-regular") {
    throw new CliOperationalError(
      `${label} must be a regular file, not a symlink`,
    );
  }
  if (read.kind === "too-large") {
    throw new CliOperationalError(
      `${label} exceeds the ${String(maxBytes)} byte limit`,
    );
  }
  return decodeUtf8(read.bytes, label);
}

function parseLockfile(
  text: string,
  side: "base" | "head",
  lockfilePath: string,
): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error: unknown) {
    throw new CliOperationalError(`${side} ${lockfilePath} is not valid JSON`, {
      cause: error,
    });
  }
  if (!isRecord(parsed)) {
    throw new CliOperationalError(
      `${side} ${lockfilePath} is not a JSON object`,
    );
  }
  return parsed;
}
