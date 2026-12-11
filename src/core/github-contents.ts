import { isNormalizedRelativePosixPath } from "./repository-path.js";
import { NamedError } from "./named-error.js";
import { isRecord } from "./guards.js";
import { httpStatusOf } from "./http-error-fields.js";

const DEFAULT_MAX_LOCKFILE_BYTES = 50 * 1024 * 1024;
const COMMIT_ID = /^[0-9a-f]{40,64}$/iu;

export interface GitHubContentsRequest {
  owner: string;
  repo: string;
  path: string;
  ref: string;
}

export interface GitHubContentsResponse {
  status: number;
  data: unknown;
}

export interface GitHubContentsClient {
  getContent(
    request: GitHubContentsRequest,
    mediaType: "object" | "raw",
  ): Promise<GitHubContentsResponse>;
}

export interface BaseLockfileRequest extends GitHubContentsRequest {
  maxBytes?: number;
}

export interface CommitLockfileRequest extends BaseLockfileRequest {
  side?: "base" | "head";
}

export interface BaseFileRequest extends GitHubContentsRequest {
  maxBytes: number;
  label: string;
  side?: "base" | "head";
}

export type BaseLockfileResult =
  | { status: "found"; ref: string; text: string }
  | { status: "missing"; ref: string };

export class GitHubContentsError extends NamedError {}

export class GitHubContentsConfigurationError extends GitHubContentsError {}

export class GitHubContentsApiError extends GitHubContentsError {
  constructor(
    message: string,
    readonly status: number | null,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

export class GitHubContentsContractError extends GitHubContentsError {}

/**
 * Reads one regular lockfile at an immutable commit through the Contents API.
 * Only a genuine 404 is first-run absence; every other failure is loud.
 */
export async function retrieveBaseLockfile(
  request: BaseLockfileRequest,
  client: GitHubContentsClient,
): Promise<BaseLockfileResult> {
  return retrieveCommitLockfile(request, client);
}

/**
 * Reads one regular lockfile from either side of the comparison at an
 * immutable commit. The side only selects the label the failure messages use.
 */
export async function retrieveCommitLockfile(
  request: CommitLockfileRequest,
  client: GitHubContentsClient,
): Promise<BaseLockfileResult> {
  return retrieveBaseFile(
    {
      ...request,
      maxBytes: request.maxBytes ?? DEFAULT_MAX_LOCKFILE_BYTES,
      label: "lockfile",
      side: request.side ?? "base",
    },
    client,
  );
}

/**
 * Reads one regular file at an immutable commit through the Contents API.
 * Only a genuine 404 is absence; every other failure is loud. Note: the API
 * dereferences a symlink that targets a regular file; the commit pin, not
 * entry type, is what keeps the content trusted.
 */
export async function retrieveBaseFile(
  request: BaseFileRequest,
  client: GitHubContentsClient,
): Promise<BaseLockfileResult> {
  validateRequest(request);
  const { maxBytes, label } = request;
  const side = request.side ?? "base";

  const metadata = await requestContent(client, request, "object");
  if (metadata.status === 404) return { status: "missing", ref: request.ref };
  requireSuccess(metadata.status, "inspect", request.path);

  const file = parseFileMetadata(metadata.data, maxBytes, `${side} ${label}`);
  let bytes: Uint8Array;
  if (file.encoding === "base64") {
    bytes = decodeBase64(file.content);
  } else {
    const raw = await requestContent(client, request, "raw");
    requireSuccess(raw.status, "read", request.path);
    bytes = parseRawBytes(raw.data);
  }

  if (bytes.byteLength > maxBytes) {
    throw new GitHubContentsContractError(
      `${side} ${label} exceeds the ${String(maxBytes)} byte limit`,
    );
  }

  try {
    return {
      status: "found",
      ref: request.ref,
      text: new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    };
  } catch (error: unknown) {
    throw new GitHubContentsContractError(
      `${side} ${label} is not valid UTF-8`,
      {
        cause: error,
      },
    );
  }
}

function validateRequest(request: BaseFileRequest): void {
  for (const [field, value] of [
    ["owner", request.owner],
    ["repo", request.repo],
  ] as const) {
    if (value.length === 0) {
      throw new GitHubContentsConfigurationError(`${field} must not be empty`);
    }
  }
  if (!COMMIT_ID.test(request.ref)) {
    throw new GitHubContentsConfigurationError(
      "ref must be an immutable full commit ID",
    );
  }
  if (!isNormalizedRelativePosixPath(request.path)) {
    throw new GitHubContentsConfigurationError(
      `${request.label} path must be a normalized relative POSIX path`,
    );
  }
  const maxBytes = request.maxBytes;
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new GitHubContentsConfigurationError(
      "maxBytes must be a positive safe integer",
    );
  }
}

export function validateLockfilePath(path: string): void {
  if (!isNormalizedRelativePosixPath(path)) {
    throw new GitHubContentsConfigurationError(
      "lockfile path must be a normalized relative POSIX path",
    );
  }
}

async function requestContent(
  client: GitHubContentsClient,
  request: BaseFileRequest,
  mediaType: "object" | "raw",
): Promise<GitHubContentsResponse> {
  // Only the Contents API fields reach the client; local limits and labels
  // must never be forwarded as request parameters.
  const { owner, repo, path, ref } = request;
  try {
    return await client.getContent({ owner, repo, path, ref }, mediaType);
  } catch (error: unknown) {
    const status = httpStatusOf(error);
    if (status === 404) return { status, data: null };
    throw new GitHubContentsApiError(
      `GitHub Contents API failed while ${mediaType === "object" ? "inspecting" : "reading"} the ${request.side ?? "base"} ${request.label}`,
      status,
      { cause: error },
    );
  }
}

function requireSuccess(status: number, operation: string, path: string): void {
  if (status >= 200 && status < 300) return;
  throw new GitHubContentsApiError(
    `GitHub Contents API returned ${String(status)} while attempting to ${operation} ${JSON.stringify(path)}`,
    status,
  );
}

interface FileMetadata {
  encoding: "base64" | "raw";
  content: string;
}

function parseFileMetadata(
  data: unknown,
  maxBytes: number,
  description: string,
): FileMetadata {
  if (!isRecord(data) || data.type !== "file") {
    throw new GitHubContentsContractError(
      "GitHub Contents API response is not a regular file",
    );
  }
  if (!Number.isSafeInteger(data.size) || (data.size as number) < 0) {
    throw new GitHubContentsContractError(
      "GitHub Contents API response has an invalid file size",
    );
  }
  if ((data.size as number) > maxBytes) {
    throw new GitHubContentsContractError(
      `${description} exceeds the ${String(maxBytes)} byte limit`,
    );
  }
  if (data.encoding === "base64" && typeof data.content === "string") {
    return { encoding: "base64", content: data.content };
  }
  if (
    (data.encoding === "none" || data.encoding === "") &&
    (data.content === "" || data.content === undefined)
  ) {
    return { encoding: "raw", content: "" };
  }
  throw new GitHubContentsContractError(
    "GitHub Contents API response has an unsupported content encoding",
  );
}

function decodeBase64(content: string): Uint8Array {
  const compact = content.replaceAll("\n", "");
  if (
    compact.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(
      compact,
    )
  ) {
    throw new GitHubContentsContractError(
      "GitHub Contents API returned invalid base64 content",
    );
  }
  return Buffer.from(compact, "base64");
}

function parseRawBytes(data: unknown): Uint8Array {
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  throw new GitHubContentsContractError(
    "GitHub Contents API returned an invalid raw response",
  );
}
