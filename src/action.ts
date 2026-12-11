import * as core from "@actions/core";
import artifact from "@actions/artifact";
import * as github from "@actions/github";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import { promisify } from "node:util";
import { gzip } from "node:zlib";
import {
  actionFailureMessage,
  analyzeLockfiles,
  runAction,
  type ActionContext,
} from "./action/run-action.js";
import type {
  GitHubComment,
  GitHubCommentClient,
} from "./action/action-comment-reporter.js";
import {
  GitHubContentsApiError,
  retrieveCommitLockfile,
  type GitHubContentsClient,
  type GitHubContentsRequest,
} from "./action/base-lockfile-retriever.js";
import { isRecord } from "./core/guards.js";
import { readRegularFile } from "./core/read-regular-file.js";

const MAX_LOCKFILE_BYTES = 50 * 1024 * 1024;
const MAX_ERROR_CHARACTERS = 500;
const MAX_ERROR_CHAIN = 3;

async function main(): Promise<void> {
  try {
    const token = core.getInput("github-token", { required: true });
    const octokit = github.getOctokit(token);
    const context = actionContext();

    const outcome = await runAction(
      {
        lockfilePath: core.getInput("lockfile-path") || "package-lock.json",
        failOn: core.getInput("fail-on") || "CRITICAL",
        configPath: core.getInput("config-path"),
        baseRef: core.getInput("base-ref"),
        strict: core.getBooleanInput("strict"),
        intelUrl: core.getInput("intel-url"),
      },
      context,
      {
        listChangedFiles: async () =>
          octokit.paginate(
            octokit.rest.pulls.listFiles,
            {
              owner: context.owner,
              repo: context.repo,
              pull_number: context.pullRequestNumber,
              per_page: 100,
            },
            (response) => response.data.map((file) => file.filename),
          ),
        resolveCommit: async (ref) => {
          const response = await octokit.rest.repos.getCommit({
            owner: context.owner,
            repo: context.repo,
            ref,
          });
          return response.data.sha;
        },
        contents: contentsClient(octokit),
        readHeadLockfile: (path) => readHeadLockfile(octokit, context, path),
        analyze: analyzeLockfiles,
        uploadJson,
        uploadSarif: (contents, target) =>
          uploadSarif(octokit, context, contents, target),
        comments: commentClient(octokit),
        addJobSummary: async (markdown) => {
          await core.summary.addRaw(markdown).write();
        },
        warn: core.warning,
        setOutput: core.setOutput,
      },
    );

    if (outcome.status === "analyzed") {
      const message = actionFailureMessage(outcome);
      if (message !== null) core.setFailed(message);
    }
  } catch (error: unknown) {
    core.setFailed(`capdelta: ${safeError(error)}`);
  }
}

function actionContext(): ActionContext {
  if (github.context.eventName !== "pull_request") {
    throw new Error("capdelta Action currently requires a pull_request event");
  }
  const pullRequest = parsePullRequest(github.context.payload.pull_request);
  const [owner, repo] =
    github.context.repo.owner.length > 0
      ? [github.context.repo.owner, github.context.repo.repo]
      : ["", ""];
  return {
    owner,
    repo,
    pullRequestNumber: pullRequest.number,
    baseSha: pullRequest.baseSha,
    headSha: pullRequest.headSha,
    headRef: pullRequest.headRef,
    baseRepository: pullRequest.baseRepository,
    headRepository: pullRequest.headRepository,
    actor: github.context.actor,
  };
}

type Octokit = ReturnType<typeof github.getOctokit>;

function contentsClient(octokit: Octokit): GitHubContentsClient {
  return {
    async getContent(request: GitHubContentsRequest, mediaType) {
      const response = await octokit.rest.repos.getContent({
        owner: request.owner,
        repo: request.repo,
        path: request.path,
        ref: request.ref,
        mediaType: { format: mediaType },
      });
      return { status: response.status, data: response.data };
    },
  };
}

function commentClient(octokit: Octokit): GitHubCommentClient {
  return {
    async listComments(input): Promise<readonly GitHubComment[]> {
      const response = await octokit.rest.issues.listComments({
        owner: input.owner,
        repo: input.repo,
        issue_number: input.issueNumber,
        page: input.page,
        per_page: input.perPage,
      });
      return response.data.map((comment) => ({
        id: comment.id,
        body: comment.body ?? null,
        authorLogin: comment.user?.login ?? null,
      }));
    },
    async createComment(input) {
      const response = await octokit.rest.issues.createComment({
        owner: input.owner,
        repo: input.repo,
        issue_number: input.issueNumber,
        body: input.body,
      });
      return { id: response.data.id };
    },
    async updateComment(input) {
      await octokit.rest.issues.updateComment({
        owner: input.owner,
        repo: input.repo,
        comment_id: input.commentId,
        body: input.body,
      });
    },
  };
}

async function readHeadLockfile(
  octokit: Octokit,
  context: ActionContext,
  path: string,
): Promise<string> {
  const head = headRepositoryParts(context);
  let status: number | null;
  try {
    const result = await retrieveCommitLockfile(
      {
        owner: head.owner,
        repo: head.repo,
        path,
        ref: context.headSha,
        side: "head",
      },
      contentsClient(octokit),
    );
    if (result.status === "found") return result.text;
    status = 404;
  } catch (error: unknown) {
    if (!(error instanceof GitHubContentsApiError)) throw error;
    status = error.status;
  }
  // A fork PR's head commit lives in another repository, where the API may
  // refuse a read whose checked-out tree the workflow already has.
  if (
    context.headRepository === context.baseRepository ||
    (status !== 403 && status !== 404)
  ) {
    throw new Error(
      `cannot read the head lockfile ${path} at ${context.headSha} of ${context.headRepository} (Contents API status ${String(status)})`,
    );
  }
  return readHeadLockfileFromDisk(path);
}

function headRepositoryParts(context: ActionContext): {
  owner: string;
  repo: string;
} {
  const [owner, repo, ...rest] = context.headRepository.split("/");
  if (
    owner === undefined ||
    owner.length === 0 ||
    repo === undefined ||
    repo.length === 0 ||
    rest.length > 0
  ) {
    return { owner: context.owner, repo: context.repo };
  }
  return { owner, repo };
}

async function readHeadLockfileFromDisk(path: string): Promise<string> {
  const root = process.cwd();
  const file = resolve(root, ...path.split("/"));
  const fromRoot = relative(root, file);
  if (fromRoot.startsWith("..") || isAbsolute(fromRoot)) {
    throw new Error("head lockfile path escapes the checkout");
  }
  const read = await readRegularFile(file, MAX_LOCKFILE_BYTES);
  if (read.kind === "not-regular") {
    throw new Error("head lockfile must be a regular file, not a symlink");
  }
  if (read.kind === "too-large") {
    throw new Error(
      `head lockfile exceeds the ${String(MAX_LOCKFILE_BYTES)} byte limit`,
    );
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(read.bytes);
}

async function uploadJson(name: string, contents: string) {
  const directory = await mkdtemp(join(tmpdir(), "capdelta-report-"));
  const file = join(directory, `${name}.json`);
  let response: Awaited<ReturnType<typeof artifact.uploadArtifact>> | undefined;
  let operationError: unknown;
  try {
    await writeFile(file, contents, { encoding: "utf8", flag: "wx" });
    // One fixed internal JSON file needs no glob expansion or archive creation.
    // Raw upload also keeps @actions/artifact's unused archiver dependency off
    // the execution path (npm advisory GHSA-mh99-v99m-4gvg).
    response = await artifact.uploadArtifact(name, [file], directory, {
      skipArchive: true,
    });
  } catch (error: unknown) {
    operationError = error;
  }
  try {
    await rm(directory, { recursive: true, force: false });
  } catch (error: unknown) {
    core.warning(`capdelta report cleanup failed: ${safeError(error)}`);
  }
  if (operationError !== undefined) {
    throw new Error("artifact upload failed", { cause: operationError });
  }
  if (response?.id === undefined) {
    throw new Error("artifact service returned no artifact ID");
  }
  return { id: response.id, name };
}

interface PullRequestFields {
  number: number;
  baseSha: string;
  headSha: string;
  headRef: string;
  baseRepository: string;
  headRepository: string;
}

function parsePullRequest(value: unknown): PullRequestFields {
  if (!isRecord(value) || !isRecord(value.base) || !isRecord(value.head)) {
    throw new Error("pull_request payload is missing repository metadata");
  }
  const baseRepo = value.base.repo;
  const headRepo = value.head.repo;
  if (
    typeof value.number !== "number" ||
    typeof value.base.sha !== "string" ||
    typeof value.head.sha !== "string" ||
    typeof value.head.ref !== "string" ||
    !isRecord(baseRepo) ||
    typeof baseRepo.full_name !== "string"
  ) {
    throw new Error(
      "pull_request payload contains invalid repository metadata",
    );
  }
  let headRepository = "unknown/fork";
  if (headRepo !== null) {
    if (!isRecord(headRepo) || typeof headRepo.full_name !== "string") {
      throw new Error(
        "pull_request payload contains invalid head repository metadata",
      );
    }
    headRepository = headRepo.full_name;
  }
  return {
    number: value.number,
    baseSha: value.base.sha,
    headSha: value.head.sha,
    headRef: value.head.ref,
    baseRepository: baseRepo.full_name,
    headRepository,
  };
}

async function uploadSarif(
  octokit: Octokit,
  context: ActionContext,
  contents: string,
  target: { commitSha: string; ref: string },
): Promise<void> {
  const compressed = await promisify(gzip)(Buffer.from(contents, "utf8"));
  await octokit.request("POST /repos/{owner}/{repo}/code-scanning/sarifs", {
    owner: context.owner,
    repo: context.repo,
    commit_sha: target.commitSha,
    ref: target.ref,
    sarif: compressed.toString("base64"),
  });
}

function safeError(error: unknown): string {
  const messages: string[] = [];
  const seen = new Set<unknown>();
  let current: unknown = error;
  for (let depth = 0; depth < MAX_ERROR_CHAIN; depth += 1) {
    if (seen.has(current)) {
      messages.push("caused by [cycle]");
      break;
    }
    seen.add(current);
    messages.push(
      `${depth === 0 ? "" : "caused by "}${current instanceof Error ? `${current.name}: ${current.message}` : typeof current}`,
    );
    if (!(current instanceof Error) || current.cause === undefined) break;
    current = current.cause;
  }
  const truncated = Array.from(messages.join("; "))
    .slice(0, MAX_ERROR_CHARACTERS)
    .join("");
  return JSON.stringify(truncated).slice(1, -1);
}

await main();
