import { existsSync } from "node:fs";
import { open, readdir, readFile } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import type {
  AnalysisDiagnostic,
  CapabilityLocation,
  CapabilitySet,
  CodeCapability,
  CodeCapabilityKind,
  Evidence,
  InstallHookCapability,
} from "../contract/capability-set.js";
import {
  buildSignalSet,
  emptySignalSet,
  observeSignalSource,
  type SignalSourceInput,
} from "../signal-extractor.js";
import { analysisStopDetail } from "../analysis-execution-policy.js";
import { NamedError } from "../named-error.js";
import { errorName, isAbortSignal, isRecord } from "../guards.js";
import { compareEvidence, compareText } from "../compare.js";
import { MAX_VALUE_CHARS, truncate } from "../report-builder.js";
import type { ExtractedTarball } from "./safe-extractor.js";
import type {
  ParserFailure,
  ParserReadyMessage,
  ParserRequest,
  ParserResponse,
  ParserWorkerMessage,
} from "./javascript-parser-protocol.js";

const DEFAULT_MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const DEFAULT_PARSE_TIMEOUT_MS = 5_000;
const JAVASCRIPT_EXTENSIONS = new Set([".js", ".mjs", ".cjs"]);
const TYPESCRIPT_EXTENSIONS = new Set([".ts", ".mts", ".cts"]);
const TYPESCRIPT_DECLARATION_SUFFIXES = [".d.ts", ".d.mts", ".d.cts"];
/**
 * Bounds the first read that decides whether an extensionless file is a Node
 * script. The hashbang sits on the first line, so a short prefix is enough and
 * an attacker cannot make the decision read an unbounded line.
 */
const HASHBANG_PROBE_BYTES = 1024;

export interface AstExtractionOptions {
  maxSourceBytes?: number;
  parseTimeoutMs?: number;
  /** Whole-analysis cooperative cancellation. */
  signal?: AbortSignal;
}

export interface JavaScriptCapabilityLayerResult {
  capabilities: readonly CodeCapability[];
  diagnostics: readonly AnalysisDiagnostic[];
  signals?: ReturnType<typeof buildSignalSet>;
}

export function mergeJavaScriptCapabilityLayer(
  manifestSet: CapabilitySet,
  layer: JavaScriptCapabilityLayerResult,
): CapabilitySet {
  const capabilities = [...manifestSet.capabilities, ...layer.capabilities];
  capabilities.sort((left, right) =>
    compareText(JSON.stringify(left), JSON.stringify(right)),
  );
  const diagnostics = [...manifestSet.diagnostics, ...layer.diagnostics];
  diagnostics.sort((left, right) =>
    compareEvidence(left.evidence[0], right.evidence[0]),
  );
  return {
    schemaVersion: manifestSet.schemaVersion,
    subject: manifestSet.subject,
    completeness: diagnostics.length === 0 ? "complete" : "partial",
    capabilities,
    diagnostics,
    signals: layer.signals ?? emptySignalSet(),
  };
}

export class JavaScriptCapabilityExtractorError extends NamedError {}

export class JavaScriptCapabilityExtractorConfigurationError extends JavaScriptCapabilityExtractorError {}
export class JavaScriptCapabilityExtractorContractError extends JavaScriptCapabilityExtractorError {}

interface ResolvedOptions {
  maxSourceBytes: number;
  parseTimeoutMs: number;
  signal?: AbortSignal;
}

export async function extractNpmJavaScriptCapabilities(
  extracted: Pick<ExtractedTarball, "root">,
  manifestSet: CapabilitySet,
  options: AstExtractionOptions = {},
): Promise<JavaScriptCapabilityLayerResult> {
  const resolvedOptions = resolveOptions(options);
  validateContract(extracted, manifestSet);
  throwIfStopped(resolvedOptions.signal);
  const installFiles = await discoverInstallFiles(
    extracted.root,
    manifestSet,
    resolvedOptions.signal,
  );
  throwIfStopped(resolvedOptions.signal);
  const files = await enumerateFiles(extracted.root, resolvedOptions.signal);
  throwIfStopped(resolvedOptions.signal);
  const grouped = new Map<
    string,
    {
      kind: CodeCapabilityKind;
      location: CapabilityLocation;
      evidence: Evidence[];
    }
  >();
  const diagnostics: AnalysisDiagnostic[] = [];
  const signalInputs: SignalSourceInput[] = [];
  const parser = new ParserWorkerClient(resolvedOptions.parseTimeoutMs);

  try {
    for (const file of files) {
      throwIfStopped(resolvedOptions.signal);
      const extension = fileExtension(file);
      if (
        extension === ".node" ||
        file.toLowerCase().endsWith("/binding.gyp") ||
        file.toLowerCase() === "binding.gyp"
      ) {
        addGrouped(
          grouped,
          "NATIVE",
          { kind: "runtime" },
          {
            file,
            line: 1,
            snippet:
              extension === ".node"
                ? `<native binary: ${file}>`
                : "binding.gyp",
          },
        );
        continue;
      }
      const isTypeScript = TYPESCRIPT_EXTENSIONS.has(extension);
      if (isTypeScript && isTypeScriptDeclaration(file)) continue;
      const absolute = resolveInside(extracted.root, file);
      let isJavaScript = JAVASCRIPT_EXTENSIONS.has(extension);
      if (extension === "" && !isTypeScript) {
        const probe = await probeNodeHashbang(absolute, resolvedOptions.signal);
        if (!probe.ok) {
          diagnostics.push(
            diagnostic(
              "unparseable-source",
              `${file} could not be read to decide whether it is a Node script: ${probe.detail}`,
              file,
            ),
          );
          continue;
        }
        isJavaScript = probe.isNodeScript;
      }
      if (!isJavaScript && !isTypeScript) continue;
      let bytes: Uint8Array;
      try {
        bytes = await readFile(
          absolute,
          resolvedOptions.signal === undefined
            ? undefined
            : { signal: resolvedOptions.signal },
        );
        throwIfStopped(resolvedOptions.signal);
      } catch (error: unknown) {
        throwIfStopped(resolvedOptions.signal);
        signalInputs.push({
          file,
          bytes: new Uint8Array(),
          parseState: "unreadable",
        });
        diagnostics.push(
          diagnostic(
            "unparseable-source",
            `${file} could not be read as UTF-8: ${errorName(error)}`,
            file,
          ),
        );
        continue;
      }
      if (bytes.byteLength > resolvedOptions.maxSourceBytes) {
        signalInputs.push({ file, bytes, parseState: "unparseable" });
        diagnostics.push(
          diagnostic(
            "unparseable-source",
            `${file} exceeds the ${String(resolvedOptions.maxSourceBytes)} byte parser limit`,
            file,
          ),
        );
        continue;
      }
      let source: string;
      try {
        source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch (error: unknown) {
        throwIfStopped(resolvedOptions.signal);
        signalInputs.push({ file, bytes, parseState: "unreadable" });
        diagnostics.push(
          diagnostic(
            "unparseable-source",
            `${file} could not be read as UTF-8: ${errorName(error)}`,
            file,
          ),
        );
        continue;
      }
      const response = await parser.parse(
        parserRequest(source, file, extension, isTypeScript),
        resolvedOptions.signal,
      );
      throwIfStopped(resolvedOptions.signal);
      signalInputs.push(signalInput(file, bytes, response));
      if (!response.ok) {
        diagnostics.push(sourceFailureDiagnostic(file, response));
        continue;
      }
      const locations = installFiles.get(file) ?? [
        { kind: "runtime" } as const,
      ];
      for (const detection of response.detections) {
        for (const location of locations) {
          const evidence = {
            file,
            line: detection.line,
            snippet: detection.snippet,
          };
          addGrouped(grouped, detection.kind, location, evidence);
        }
      }
    }
  } finally {
    await parser.close();
  }

  const capabilities = [...grouped.values()].map(
    ({ kind, location, evidence }) => ({
      kind,
      location,
      evidence: evidence.sort(compareEvidence) as [Evidence, ...Evidence[]],
    }),
  );
  capabilities.sort((left, right) =>
    compareText(
      JSON.stringify([left.kind, left.location]),
      JSON.stringify([right.kind, right.location]),
    ),
  );
  diagnostics.sort((left, right) =>
    compareEvidence(left.evidence[0], right.evidence[0]),
  );
  return {
    capabilities,
    diagnostics,
    signals: buildSignalSet(signalInputs.map(observeSignalSource)),
  };
}

function parserRequest(
  source: string,
  file: string,
  extension: string,
  isTypeScript: boolean,
): ParserRequest {
  if (isTypeScript) {
    return {
      source,
      file,
      language: "typescript",
      sourceType: typescriptSourceType(extension),
    };
  }
  return {
    source,
    file,
    language: "javascript",
    sourceType:
      extension === ".mjs"
        ? "module"
        : extension === ".cjs"
          ? "script"
          : "either",
  };
}

/**
 * Node runs .mts as ESM and .cts as CommonJS. A .ts file has no fixed module
 * form, so it keeps the "either" attempt order the extractor already used.
 */
function typescriptSourceType(extension: string): ParserRequest["sourceType"] {
  if (extension === ".mts") return "module";
  if (extension === ".cts") return "script";
  return "either";
}

/**
 * The extension is the text from the last dot in the basename. A leading dot
 * counts, so ".js" is a JavaScript file and ".npmrc" keeps its own name rather
 * than passing as extensionless. A dot in a directory name never counts.
 * Main derived the suffix from the whole path, which turned "lib.v2/cli" into
 * ".v2/cli"; the basename rule only adds files that the hashbang probe then
 * accepts.
 */
function fileExtension(file: string): string {
  const name = file.slice(file.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot === -1 ? "" : name.slice(dot).toLowerCase();
}

function isTypeScriptDeclaration(file: string): boolean {
  const lower = file.toLowerCase();
  return TYPESCRIPT_DECLARATION_SUFFIXES.some((suffix) =>
    lower.endsWith(suffix),
  );
}

type HashbangProbe =
  { ok: true; isNodeScript: boolean } | { ok: false; detail: string };

async function probeNodeHashbang(
  absolute: string,
  signal: AbortSignal | undefined,
): Promise<HashbangProbe> {
  try {
    const handle = await open(absolute, "r");
    try {
      const buffer = new Uint8Array(HASHBANG_PROBE_BYTES);
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
      throwIfStopped(signal);
      return {
        ok: true,
        isNodeScript: isNodeHashbang(buffer.subarray(0, bytesRead)),
      };
    } finally {
      await handle.close();
    }
  } catch (error: unknown) {
    throwIfStopped(signal);
    return { ok: false, detail: errorName(error) };
  }
}

function isNodeHashbang(bytes: Uint8Array): boolean {
  const newline = bytes.indexOf(0x0a);
  const firstLine = bytes.subarray(0, newline === -1 ? bytes.length : newline);
  const text = new TextDecoder("utf-8").decode(firstLine);
  return text.startsWith("#!") && /\bnode\b/u.test(text);
}

function signalInput(
  file: string,
  bytes: Uint8Array,
  response: ParserResponse,
): SignalSourceInput {
  if (response.ok) {
    // Transform-mode offsets index the transformed text the parser saw.
    const parsedBytes =
      response.transformedSource === undefined
        ? bytes
        : new TextEncoder().encode(response.transformedSource);
    return {
      file,
      bytes: parsedBytes,
      parseState: "parsed",
      commentRanges: response.comments,
      stringRanges: response.stringRanges,
      cookedStrings: response.cookedStrings,
      ...(response.topLevelLoop === undefined
        ? {}
        : { topLevelLoop: response.topLevelLoop }),
    };
  }
  return {
    file,
    bytes,
    parseState:
      response.reason === "unsupported-typescript"
        ? "unsupported"
        : "unparseable",
  };
}

function sourceFailureDiagnostic(
  file: string,
  failure: ParserFailure,
): AnalysisDiagnostic {
  if (failure.reason === "unsupported-typescript") {
    return diagnostic(
      "unsupported-source",
      `${file} is TypeScript that type stripping rejected: ${truncate(failure.detail, MAX_VALUE_CHARS)}`,
      file,
    );
  }
  return {
    kind: "unparseable-source",
    detail: failure.detail,
    evidence: [{ file, line: failure.line, snippet: failure.snippet }],
  };
}

function addGrouped(
  grouped: Map<
    string,
    {
      kind: CodeCapabilityKind;
      location: CapabilityLocation;
      evidence: Evidence[];
    }
  >,
  kind: CodeCapabilityKind,
  location: CapabilityLocation,
  evidence: Evidence,
): void {
  const key = JSON.stringify([kind, location]);
  const existing = grouped.get(key);
  if (existing === undefined)
    grouped.set(key, { kind, location, evidence: [evidence] });
  else if (
    !existing.evidence.some((item) => compareEvidence(item, evidence) === 0)
  )
    existing.evidence.push(evidence);
}

function resolveOptions(options: AstExtractionOptions): ResolvedOptions {
  const maxSourceBytes = options.maxSourceBytes ?? DEFAULT_MAX_SOURCE_BYTES;
  const parseTimeoutMs = options.parseTimeoutMs ?? DEFAULT_PARSE_TIMEOUT_MS;
  for (const [name, value] of [
    ["maxSourceBytes", maxSourceBytes],
    ["parseTimeoutMs", parseTimeoutMs],
  ] as const) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new JavaScriptCapabilityExtractorConfigurationError(
        `${name} must be a positive safe integer`,
      );
    }
  }
  if (options.signal !== undefined && !isAbortSignal(options.signal)) {
    throw new JavaScriptCapabilityExtractorConfigurationError(
      "signal must implement AbortSignal",
    );
  }
  return {
    maxSourceBytes,
    parseTimeoutMs,
    ...(options.signal === undefined ? {} : { signal: options.signal }),
  };
}

function validateContract(
  extracted: Pick<ExtractedTarball, "root">,
  manifestSet: CapabilitySet,
): void {
  if (!isAbsolute(extracted.root) || extracted.root.length === 0)
    throw new JavaScriptCapabilityExtractorContractError(
      "extracted.root must be an absolute path",
    );
  if (manifestSet.subject.ecosystem !== "npm")
    throw new JavaScriptCapabilityExtractorContractError(
      "manifestSet must describe an npm package",
    );
}

async function enumerateFiles(
  root: string,
  signal: AbortSignal | undefined,
): Promise<string[]> {
  const files: string[] = [];
  async function visit(directory: string): Promise<void> {
    throwIfStopped(signal);
    const entries = await readdir(directory, { withFileTypes: true });
    throwIfStopped(signal);
    entries.sort((left, right) => compareText(left.name, right.name));
    for (const entry of entries) {
      throwIfStopped(signal);
      const absolute = join(directory, entry.name);
      if (entry.isDirectory()) await visit(absolute);
      else if (entry.isFile())
        files.push(relative(root, absolute).split(sep).join("/"));
    }
  }
  try {
    await visit(root);
  } catch (error: unknown) {
    throw new JavaScriptCapabilityExtractorError(
      `cannot enumerate extracted package: ${errorName(error)}`,
    );
  }
  return files;
}

async function discoverInstallFiles(
  root: string,
  manifestSet: CapabilitySet,
  signal: AbortSignal | undefined,
): Promise<Map<string, CapabilityLocation[]>> {
  throwIfStopped(signal);
  const hooks = manifestSet.capabilities.filter(
    (capability): capability is InstallHookCapability =>
      capability.kind === "INSTALL_HOOK",
  );
  if (hooks.length === 0) return new Map();
  let manifest: unknown;
  try {
    manifest = JSON.parse(
      await readFile(join(root, "package.json"), {
        encoding: "utf8",
        ...(signal === undefined ? {} : { signal }),
      }),
    );
    throwIfStopped(signal);
  } catch (error: unknown) {
    throw new JavaScriptCapabilityExtractorContractError(
      `validated package.json cannot be reread: ${errorName(error)}`,
    );
  }
  const scripts =
    isRecord(manifest) && isRecord(manifest.scripts) ? manifest.scripts : {};
  const result = new Map<string, CapabilityLocation[]>();
  for (const capability of hooks) {
    const command = scripts[capability.location.hook];
    if (typeof command !== "string") continue;
    for (const file of commandEntrypoints(command, scripts, new Set())) {
      const normalized = file.replaceAll("\\", "/").replace(/^\.\//u, "");
      try {
        resolveInside(root, normalized);
      } catch {
        continue;
      }
      const locations = result.get(normalized) ?? [];
      locations.push(capability.location);
      result.set(normalized, locations);
    }
  }
  return result;
}

const SHELLS = new Set(["sh", "bash", "/bin/sh", "/bin/bash"]);
const NODE_VALUE_FLAGS = new Set([
  "-r",
  "--require",
  "--import",
  "-e",
  "--eval",
  "-p",
  "--print",
  "--loader",
  "--conditions",
  "-C",
]);
const NODE_MODULE_FLAGS = new Set(["-r", "--require", "--import"]);
const UNSAFE_SHELL_CHARACTERS = /[$*?`]/u;
const SCRIPT_FILE = /\.(?:[cm]?ts|[cm]?js)$/iu;

/** Every file an install script names as node code, across chained commands. */
function commandEntrypoints(
  command: string,
  scripts: Record<string, unknown>,
  visited: Set<string>,
  unwrapShell = true,
): string[] {
  const files: string[] = [];
  for (const segment of shellSegments(command)) {
    const tokens = shellTokens(segment);
    const executable = unquoteShellToken(tokens[0] ?? "");
    if (
      unwrapShell &&
      SHELLS.has(executable) &&
      tokens[1] === "-c" &&
      tokens[2] !== undefined
    ) {
      files.push(
        ...commandEntrypoints(
          unquoteShellToken(tokens[2]),
          scripts,
          visited,
          false,
        ),
      );
      continue;
    }
    if (
      executable === "npm" &&
      (tokens[1] === "run" || tokens[1] === "run-script")
    ) {
      const name = unquoteShellToken(tokens[2] ?? "");
      const nested = scripts[name];
      if (typeof nested === "string" && !visited.has(name)) {
        visited.add(name);
        files.push(...commandEntrypoints(nested, scripts, visited));
      }
      continue;
    }
    if (executable === "node") files.push(...nodeEntrypoints(tokens));
  }
  return files;
}

function nodeEntrypoints(tokens: readonly string[]): string[] {
  const files: string[] = [];
  for (let index = 1; index < tokens.length; index += 1) {
    const token = tokens[index] ?? "";
    if (token.startsWith("-")) {
      if (!NODE_VALUE_FLAGS.has(token)) continue;
      const value = tokens[index + 1];
      index += 1;
      if (value === undefined || !NODE_MODULE_FLAGS.has(token)) continue;
      const required = unquoteShellToken(value);
      if (isLocalScriptPath(required) && isSafeEntrypoint(required))
        files.push(required);
      continue;
    }
    const main = unquoteShellToken(token);
    if (isSafeEntrypoint(main)) files.push(main);
    break;
  }
  return files;
}

function isLocalScriptPath(value: string): boolean {
  return (
    value.startsWith("./") || value.startsWith("../") || SCRIPT_FILE.test(value)
  );
}

function isSafeEntrypoint(value: string): boolean {
  return !UNSAFE_SHELL_CHARACTERS.test(value);
}

/** Splits on unquoted command separators; quotes are kept for the tokenizer. */
function shellSegments(command: string): string[] {
  const segments: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let index = 0;
  while (index < command.length) {
    const character = command[index] ?? "";
    if (quote !== null) {
      if (character === quote) quote = null;
      current += character;
      index += 1;
      continue;
    }
    if (character === "'" || character === '"') {
      quote = character;
      current += character;
      index += 1;
      continue;
    }
    const separator = shellSeparatorLength(command, index);
    if (separator === 0) {
      current += character;
      index += 1;
      continue;
    }
    segments.push(current);
    current = "";
    index += separator;
  }
  segments.push(current);
  return segments;
}

/** 1 for `;` and `|`, 2 for `&&` and `||`, 0 for ordinary text. */
function shellSeparatorLength(command: string, index: number): number {
  const character = command[index];
  const next = command[index + 1];
  if (character === ";") return 1;
  if (character === "|") return next === "|" ? 2 : 1;
  if (character === "&" && next === "&") return 2;
  return 0;
}

function shellTokens(segment: string): string[] {
  return segment.trim().match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/gu) ?? [];
}

function unquoteShellToken(token: string): string {
  return token.replace(/^(?:"|')|(?:"|')$/gu, "");
}

function resolveInside(root: string, file: string): string {
  const absolute = resolve(root, file);
  const prefix = `${resolve(root)}${sep}`;
  if (absolute !== resolve(root) && !absolute.startsWith(prefix))
    throw new JavaScriptCapabilityExtractorContractError(
      `path escapes extracted root: ${file}`,
    );
  return absolute;
}

class ParserWorkerClient {
  private worker: Worker | null = null;
  private readonly terminations: Promise<number>[] = [];

  constructor(private readonly timeoutMs: number) {}

  async parse(
    request: ParserRequest,
    signal: AbortSignal | undefined,
  ): Promise<ParserResponse> {
    throwIfStopped(signal);
    const starting = this.worker === null;
    const worker = this.worker ?? new Worker(workerUrl());
    this.worker = worker;
    if (starting) {
      const aborted = await this.waitUntilReady(worker, signal);
      if (aborted !== null) return aborted;
    }
    throwIfStopped(signal);
    return await this.request(worker, request, signal);
  }

  private async waitUntilReady(
    worker: Worker,
    signal: AbortSignal | undefined,
  ): Promise<ParserResponse | null> {
    return await new Promise((resolveReady, rejectReady) => {
      const terminate = (): void => {
        if (this.worker === worker) this.worker = null;
        this.terminations.push(worker.terminate());
      };
      const fail = (cause: Error): void => {
        cleanup();
        terminate();
        rejectReady(
          new JavaScriptCapabilityExtractorConfigurationError(
            `JavaScript parser worker failed to start: ${errorName(cause)}: ${cause.message}`,
            { cause },
          ),
        );
      };
      const onMessage = (message: ParserWorkerMessage): void => {
        if (!isReadyMessage(message)) return;
        cleanup();
        resolveReady(null);
      };
      const onError = (error: Error): void => {
        fail(error);
      };
      const onExit = (code: number): void => {
        fail(new Error(`worker exited with code ${String(code)}`));
      };
      const onAbort = (): void => {
        cleanup();
        terminate();
        resolveReady({
          ok: false,
          reason: "syntax",
          detail:
            signal === undefined
              ? "analysis aborted"
              : analysisStopDetail(signal),
          line: 1,
          snippet: "",
        });
      };
      const timer = setTimeout(() => {
        fail(
          new Error(
            `ready message did not arrive within ${String(this.timeoutMs)} ms`,
          ),
        );
      }, this.timeoutMs);
      const cleanup = (): void => {
        clearTimeout(timer);
        worker.off("message", onMessage);
        worker.off("error", onError);
        worker.off("exit", onExit);
        signal?.removeEventListener("abort", onAbort);
      };
      worker.on("message", onMessage);
      worker.once("error", onError);
      worker.once("exit", onExit);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  private async request(
    worker: Worker,
    request: ParserRequest,
    signal: AbortSignal | undefined,
  ): Promise<ParserResponse> {
    return await new Promise((resolveResponse) => {
      const finish = (response: ParserResponse, discard: boolean): void => {
        clearTimeout(timeout);
        worker.off("message", onMessage);
        worker.off("error", onError);
        signal?.removeEventListener("abort", onAbort);
        if (discard && this.worker === worker) {
          this.worker = null;
          this.terminations.push(worker.terminate());
        }
        resolveResponse(response);
      };
      const onMessage = (response: ParserResponse): void => {
        finish(response, false);
      };
      const onError = (error: Error): void => {
        finish(
          {
            ok: false,
            reason: "syntax",
            detail: `JavaScript parser worker failed: ${errorName(error)}`,
            line: 1,
            snippet: "",
          },
          true,
        );
      };
      const onAbort = (): void => {
        finish(
          {
            ok: false,
            reason: "syntax",
            detail:
              signal === undefined
                ? "analysis aborted"
                : analysisStopDetail(signal),
            line: 1,
            snippet: "",
          },
          true,
        );
      };
      const timeout = setTimeout(() => {
        finish(
          {
            ok: false,
            reason: "syntax",
            detail: `JavaScript parse exceeded ${String(this.timeoutMs)} ms`,
            line: 1,
            snippet:
              request.source.split(/\r?\n/u)[0]?.trim().slice(0, 240) ?? "",
          },
          true,
        );
      }, this.timeoutMs);
      worker.once("message", onMessage);
      worker.once("error", onError);
      signal?.addEventListener("abort", onAbort, { once: true });
      worker.postMessage(request);
    });
  }

  async close(): Promise<void> {
    const worker = this.worker;
    this.worker = null;
    const activeTermination = worker === null ? [] : [worker.terminate()];
    await Promise.all([...this.terminations, ...activeTermination]);
    this.terminations.length = 0;
  }
}

function throwIfStopped(signal: AbortSignal | undefined): void {
  if (signal?.aborted === true) {
    throw new JavaScriptCapabilityExtractorError(analysisStopDetail(signal));
  }
}

function isReadyMessage(
  message: ParserWorkerMessage,
): message is ParserReadyMessage {
  return "type" in message;
}

function workerUrl(): URL {
  if (import.meta.url.endsWith(".ts")) {
    // Tests load the compiled worker. Check it here so a missing build fails
    // with this message instead of a worker "error" event turned diagnostic.
    const builtWorker = resolve("dist/core/npm/javascript-parser-worker.js");
    if (!existsSync(builtWorker))
      throw new JavaScriptCapabilityExtractorConfigurationError(
        `${builtWorker} is missing. Run npm run build before running this test directly.`,
      );
    return pathToFileURL(builtWorker);
  }
  // Keep ncc from copying TypeScript as a hashed raw asset. The Action
  // packaging script builds this stable worker entry as JavaScript itself.
  const workerFile = ["javascript", "parser", "worker.js"].join("-");
  return new URL(workerFile, import.meta.url);
}

function diagnostic(
  kind: AnalysisDiagnostic["kind"],
  detail: string,
  file: string,
): AnalysisDiagnostic {
  return { kind, detail, evidence: [{ file, line: 1, snippet: "" }] };
}
