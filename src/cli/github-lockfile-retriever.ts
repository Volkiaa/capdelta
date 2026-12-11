import { isRecord } from "../core/guards.js";
import { isNormalizedRelativePosixPath } from "../core/repository-path.js";
import { truncate } from "../core/report-builder.js";
import {
  retrieveBaseFile,
  type GitHubContentsClient,
  type GitHubContentsRequest,
} from "../core/github-contents.js";
import { CliOperationalError, CliUsageError } from "./cli-errors.js";

const DEFAULT_API_BASE_URL = "https://api.github.com";
const DEFAULT_MAX_LOCKFILE_BYTES = 50 * 1024 * 1024;
const MAX_CONFIG_BYTES = 256 * 1024;
const PR_FILES_PER_PAGE = 100;
const MAX_PR_FILE_PAGES = 10;
const MAX_ERROR_DETAIL_CHARS = 200;
const COMMIT_ID = /^[0-9a-f]{40,64}$/iu;
const OWNER_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/u;
const REPOSITORY_PATTERN = /^[A-Za-z0-9._-]{1,100}$/u;

export class GitHubApiError extends CliOperationalError {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export interface GitHubRepository {
  owner: string;
  repo: string;
}

export interface GitHubClientOptions {
  apiBaseUrl?: string;
  /** Defaults to GITHUB_TOKEN, then GH_TOKEN. Never sent anywhere but the API. */
  token?: string;
  fetchImpl?: typeof fetch;
}

export interface GitHubPullRequestTarget {
  baseSha: string;
  headSha: string;
  headOwner: string;
  headRepo: string;
  lockfileChanged: boolean;
}

export interface GitHubBranchPairTarget {
  baseSha: string;
  headSha: string;
  headOwner: string;
  headRepo: string;
}

export interface GitHubLockfileRequest {
  owner: string;
  repo: string;
  baseSha: string;
  headSha: string;
  headOwner: string;
  headRepo: string;
  lockfilePath: string;
  configPath: string;
  maxLockfileBytes?: number;
}

export interface GitHubLockfileContents {
  /** Null when the lockfile is absent at the base commit (first-run mode). */
  baseLockfile: string | null;
  headLockfile: string;
  /** Null when the config is absent at the base commit. */
  config: string | null;
}

/**
 * Accepts `owner/name` or `https://github.com/owner/name(.git)?` and returns
 * only the two path segments; nothing else from the URL is trusted.
 */
export function parseGitHubRepo(input: string): GitHubRepository {
  const value = input.trim().replace(/\/+$/u, "");
  const prefix = "https://github.com/";
  const path = value.startsWith(prefix) ? value.slice(prefix.length) : value;
  const segments = path.split("/");
  const [owner, rawName] = segments;
  if (segments.length !== 2 || owner === undefined || rawName === undefined) {
    throw repoUsageError();
  }
  const name = rawName.endsWith(".git")
    ? rawName.slice(0, -".git".length)
    : rawName;
  if (!OWNER_PATTERN.test(owner) || !REPOSITORY_PATTERN.test(name)) {
    throw repoUsageError();
  }
  return { owner, repo: name };
}

/**
 * A `GitHubContentsClient` over Node's fetch. A 403 or 429 is reported with
 * the token hint an operator needs; the token itself never appears in an
 * error.
 */
export function createFetchContentsClient(
  options: GitHubClientOptions = {},
): GitHubContentsClient {
  const apiBaseUrl = apiBase(options);
  const token = resolveToken(options);
  const fetchImpl = options.fetchImpl ?? fetch;
  return {
    async getContent(request, mediaType) {
      const response = await requestGitHub(
        fetchImpl,
        contentsUrl(apiBaseUrl, request),
        apiHeaders(mediaType, token),
      );
      if (!response.ok) {
        throw await responseError(response, repoContext(request));
      }
      if (mediaType === "raw") {
        const bytes = new Uint8Array(await response.arrayBuffer());
        return { status: response.status, data: bytes };
      }
      return { status: response.status, data: await responseJson(response) };
    },
  };
}

export async function resolveGitHubPr(
  request: {
    owner: string;
    repo: string;
    prNumber: number;
    lockfilePath: string;
  },
  options: GitHubClientOptions = {},
): Promise<GitHubPullRequestTarget> {
  validateRepository(request.owner, request.repo);
  if (!Number.isSafeInteger(request.prNumber) || request.prNumber <= 0) {
    throw new CliUsageError("--pr must be a positive integer");
  }
  if (!isNormalizedRelativePosixPath(request.lockfilePath)) {
    throw new CliUsageError(
      "--lockfile must be a normalized relative POSIX path",
    );
  }
  const rest = createRestClient(options);
  const context = `${request.owner}/${request.repo}#${String(request.prNumber)}`;
  const pull = await rest.getJson(
    `/repos/${encode(request.owner)}/${encode(request.repo)}/pulls/${String(request.prNumber)}`,
    context,
  );
  return {
    ...parsePullRequest(pull, request, context),
    lockfileChanged: await pullRequestTouchesLockfile(rest, request, context),
  };
}

export async function resolveGitHubBranchPair(
  request: {
    owner: string;
    repo: string;
    baseRef?: string;
    headRef?: string;
  },
  options: GitHubClientOptions = {},
): Promise<GitHubBranchPairTarget> {
  validateRepository(request.owner, request.repo);
  const rest = createRestClient(options);
  const context = `${request.owner}/${request.repo}`;
  let defaultBranchPromise: Promise<string> | null = null;
  const defaultBranch = (): Promise<string> => {
    defaultBranchPromise ??= readDefaultBranch(rest, request, context);
    return defaultBranchPromise;
  };
  const resolve = async (ref: string | undefined): Promise<string> => {
    const value = ref ?? (await defaultBranch());
    const commit = await rest.getJson(
      `/repos/${encode(request.owner)}/${encode(request.repo)}/commits/${encodeURIComponent(value)}`,
      context,
    );
    const sha = isRecord(commit) ? commitId(commit.sha) : null;
    if (sha === null) {
      throw new CliOperationalError(
        `GitHub API returned an invalid commit for ${JSON.stringify(value)} in ${context}`,
      );
    }
    return sha;
  };
  const [baseSha, headSha] = await Promise.all([
    resolve(request.baseRef),
    resolve(request.headRef),
  ]);
  return {
    baseSha,
    headSha,
    headOwner: request.owner,
    headRepo: request.repo,
  };
}

/**
 * Reads the base lockfile, the head lockfile, and the base config through the
 * Contents API, each pinned to an immutable commit. Only a 404 on the base side
 * means absence; a missing head lockfile is an error.
 */
export async function readGitHubLockfiles(
  request: GitHubLockfileRequest,
  options: GitHubClientOptions = {},
): Promise<GitHubLockfileContents> {
  const client = createFetchContentsClient(options);
  const maxBytes = request.maxLockfileBytes ?? DEFAULT_MAX_LOCKFILE_BYTES;
  const [base, head, config] = await Promise.all([
    retrieveBaseFile(
      {
        owner: request.owner,
        repo: request.repo,
        path: request.lockfilePath,
        ref: request.baseSha,
        maxBytes,
        label: "lockfile",
      },
      client,
    ),
    readHeadLockfile(request, client, maxBytes),
    retrieveBaseFile(
      {
        owner: request.owner,
        repo: request.repo,
        path: request.configPath,
        ref: request.baseSha,
        maxBytes: MAX_CONFIG_BYTES,
        label: "config",
      },
      client,
    ),
  ]);
  return {
    baseLockfile: base.status === "missing" ? null : base.text,
    headLockfile: head,
    config: config.status === "missing" ? null : config.text,
  };
}

async function readHeadLockfile(
  request: GitHubLockfileRequest,
  client: GitHubContentsClient,
  maxBytes: number,
): Promise<string> {
  const sameRepository =
    request.headOwner === request.owner && request.headRepo === request.repo;
  // A fork PR's head commit is normally readable in the fork; the base
  // repository is the fallback for a deleted fork.
  const candidates = sameRepository
    ? [{ owner: request.owner, repo: request.repo }]
    : [
        { owner: request.headOwner, repo: request.headRepo },
        { owner: request.owner, repo: request.repo },
      ];
  for (const candidate of candidates) {
    const result = await retrieveBaseFile(
      {
        ...candidate,
        path: request.lockfilePath,
        ref: request.headSha,
        maxBytes,
        label: "lockfile",
      },
      client,
    );
    if (result.status === "found") return result.text;
  }
  throw new CliOperationalError(
    `head lockfile ${JSON.stringify(request.lockfilePath)} is missing at ${request.headSha}`,
  );
}

interface RestClient {
  getJson(
    path: string,
    context: string,
    query?: Readonly<Record<string, string>>,
  ): Promise<unknown>;
}

function createRestClient(options: GitHubClientOptions): RestClient {
  const apiBaseUrl = apiBase(options);
  const token = resolveToken(options);
  const fetchImpl = options.fetchImpl ?? fetch;
  return {
    async getJson(path, context, query) {
      const url = apiUrl(apiBaseUrl, path);
      for (const [key, value] of Object.entries(query ?? {})) {
        url.searchParams.set(key, value);
      }
      const response = await requestGitHub(
        fetchImpl,
        url,
        apiHeaders("object", token),
      );
      if (!response.ok) throw await responseError(response, context);
      return responseJson(response);
    },
  };
}

async function readDefaultBranch(
  rest: RestClient,
  request: { owner: string; repo: string },
  context: string,
): Promise<string> {
  const repository = await rest.getJson(
    `/repos/${encode(request.owner)}/${encode(request.repo)}`,
    context,
  );
  if (
    !isRecord(repository) ||
    typeof repository.default_branch !== "string" ||
    repository.default_branch.length === 0
  ) {
    throw new CliOperationalError(
      `GitHub API returned no default branch for ${context}`,
    );
  }
  return repository.default_branch;
}

function parsePullRequest(
  data: unknown,
  request: { owner: string; repo: string },
  context: string,
): Omit<GitHubPullRequestTarget, "lockfileChanged"> {
  const base = isRecord(data) && isRecord(data.base) ? data.base : null;
  const head = isRecord(data) && isRecord(data.head) ? data.head : null;
  const baseSha = commitId(base?.sha);
  const headSha = commitId(head?.sha);
  if (baseSha === null || headSha === null) {
    throw new CliOperationalError(
      `GitHub API returned an invalid pull request for ${context}`,
    );
  }
  const fork = isRecord(head?.repo) ? head.repo : null;
  const owner = isRecord(fork?.owner) ? fork.owner.login : undefined;
  const name = fork?.name;
  return {
    baseSha,
    headSha,
    headOwner:
      typeof owner === "string" && owner.length > 0 ? owner : request.owner,
    headRepo: typeof name === "string" && name.length > 0 ? name : request.repo,
  };
}

async function pullRequestTouchesLockfile(
  rest: RestClient,
  request: {
    owner: string;
    repo: string;
    prNumber: number;
    lockfilePath: string;
  },
  context: string,
): Promise<boolean> {
  for (let page = 1; page <= MAX_PR_FILE_PAGES; page += 1) {
    const files = await rest.getJson(
      `/repos/${encode(request.owner)}/${encode(request.repo)}/pulls/${String(request.prNumber)}/files`,
      context,
      { per_page: String(PR_FILES_PER_PAGE), page: String(page) },
    );
    if (!Array.isArray(files)) {
      throw new CliOperationalError(
        `GitHub API returned an invalid file list for ${context}`,
      );
    }
    for (const entry of files) {
      const filename =
        isRecord(entry) && typeof entry.filename === "string"
          ? entry.filename
          : null;
      if (filename === null) {
        throw new CliOperationalError(
          `GitHub API returned an invalid file entry for ${context}`,
        );
      }
      if (filename === request.lockfilePath) return true;
    }
    if (files.length < PR_FILES_PER_PAGE) return false;
  }
  throw new CliOperationalError(
    `pull request ${context} changes more than ${String(
      MAX_PR_FILE_PAGES * PR_FILES_PER_PAGE,
    )} files; capdelta cannot confirm whether ${JSON.stringify(request.lockfilePath)} changed`,
  );
}

function validateRepository(owner: string, repo: string): void {
  if (!OWNER_PATTERN.test(owner) || !REPOSITORY_PATTERN.test(repo)) {
    throw repoUsageError();
  }
}

function repoUsageError(): CliUsageError {
  return new CliUsageError(
    '--repo must be "owner/name" or a https://github.com/owner/name URL',
  );
}

function apiBase(options: GitHubClientOptions): string {
  const value = options.apiBaseUrl ?? DEFAULT_API_BASE_URL;
  let url: URL;
  try {
    url = new URL(value);
  } catch (error: unknown) {
    throw new CliOperationalError(
      `invalid GitHub API base URL ${JSON.stringify(value)}`,
      { cause: error },
    );
  }
  return `${url.origin}${url.pathname.replace(/\/+$/u, "")}`;
}

function resolveToken(options: GitHubClientOptions): string | null {
  const token =
    options.token ?? process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN;
  return token === undefined || token.length === 0 ? null : token;
}

function apiHeaders(
  mediaType: "object" | "raw",
  token: string | null,
): Record<string, string> {
  const headers: Record<string, string> = {
    accept:
      mediaType === "raw"
        ? "application/vnd.github.raw+json"
        : "application/vnd.github+json",
    "user-agent": "capdelta",
  };
  if (token !== null) headers.authorization = `Bearer ${token}`;
  return headers;
}

async function requestGitHub(
  fetchImpl: typeof fetch,
  url: URL,
  headers: Record<string, string>,
): Promise<Response> {
  try {
    // Never follow a redirect: it would forward the Authorization header to
    // another host.
    return await fetchImpl(url, { headers, redirect: "error" });
  } catch (error: unknown) {
    throw new CliOperationalError(
      `cannot reach the GitHub API at ${url.origin}`,
      { cause: error },
    );
  }
}

async function responseError(
  response: Response,
  context: string,
): Promise<GitHubApiError> {
  const status = response.status;
  const detail = await errorDetail(response);
  if (status === 403 || status === 429) {
    return new GitHubApiError(
      `GitHub API refused the request (${String(status)}) for ${context}${detail}; set GITHUB_TOKEN with read access to this repository to raise the limit or grant permission`,
      status,
    );
  }
  return new GitHubApiError(
    `GitHub API returned ${String(status)} for ${context}${detail}`,
    status,
  );
}

async function errorDetail(response: Response): Promise<string> {
  let body: string;
  try {
    body = await response.text();
  } catch {
    return "";
  }
  let message: unknown = body;
  try {
    const parsed = JSON.parse(body) as unknown;
    if (isRecord(parsed)) message = parsed.message;
  } catch {
    // A non-JSON error body is still useful as text.
  }
  return typeof message === "string" && message.length > 0
    ? `: ${truncate(message, MAX_ERROR_DETAIL_CHARS)}`
    : "";
}

async function responseJson(response: Response): Promise<unknown> {
  const text = await response.text();
  try {
    return JSON.parse(text) as unknown;
  } catch (error: unknown) {
    throw new CliOperationalError("GitHub API returned invalid JSON", {
      cause: error,
    });
  }
}

function contentsUrl(apiBaseUrl: string, request: GitHubContentsRequest): URL {
  const path = request.path.split("/").map(encodeURIComponent).join("/");
  const url = apiUrl(
    apiBaseUrl,
    `/repos/${encode(request.owner)}/${encode(request.repo)}/contents/${path}`,
  );
  url.searchParams.set("ref", request.ref);
  return url;
}

function apiUrl(base: string, path: string): URL {
  try {
    return new URL(`${base}${path}`);
  } catch (error: unknown) {
    throw new CliOperationalError("cannot build a GitHub API URL", {
      cause: error,
    });
  }
}

function repoContext(request: GitHubContentsRequest): string {
  return `${request.owner}/${request.repo}/${request.path}`;
}

function encode(value: string): string {
  return encodeURIComponent(value);
}

function commitId(value: unknown): string | null {
  return typeof value === "string" && COMMIT_ID.test(value) ? value : null;
}
