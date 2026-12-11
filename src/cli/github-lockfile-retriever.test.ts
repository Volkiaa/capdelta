import { describe, expect, it } from "vitest";
import {
  createFetchContentsClient,
  GitHubApiError,
  parseGitHubRepo,
  readGitHubLockfiles,
  resolveGitHubBranchPair,
  resolveGitHubPr,
} from "./github-lockfile-retriever.js";
import { CliUsageError } from "./cli-errors.js";

const BASE_SHA = "a".repeat(40);
const HEAD_SHA = "b".repeat(40);

interface RecordedRequest {
  url: URL;
  init: RequestInit | undefined;
}

function fakeGitHub(handler: (url: URL) => Response | Promise<Response>): {
  fetchImpl: typeof fetch;
  requests: RecordedRequest[];
} {
  const requests: RecordedRequest[] = [];
  const fetchImpl = (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url =
      input instanceof Request ? new URL(input.url) : new URL(input.toString());
    requests.push({ url, init });
    return Promise.resolve(handler(url));
  };
  return { fetchImpl, requests };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function headersOf(request: RecordedRequest): Record<string, string> {
  return (request.init?.headers ?? {}) as Record<string, string>;
}

function contentsBody(text: string): Response {
  return jsonResponse({
    type: "file",
    encoding: "base64",
    size: Buffer.byteLength(text),
    content: Buffer.from(text, "utf8").toString("base64"),
  });
}

describe("parseGitHubRepo", () => {
  it("accepts owner/name and github.com URL forms", () => {
    expect(parseGitHubRepo("owner/name")).toEqual({
      owner: "owner",
      repo: "name",
    });
    expect(parseGitHubRepo("https://github.com/owner/name")).toEqual({
      owner: "owner",
      repo: "name",
    });
    expect(parseGitHubRepo("https://github.com/owner/name.git")).toEqual({
      owner: "owner",
      repo: "name",
    });
    expect(parseGitHubRepo("https://github.com/owner/name/")).toEqual({
      owner: "owner",
      repo: "name",
    });
  });

  it("rejects anything that is not exactly owner/name", () => {
    for (const input of [
      "",
      "owner",
      "owner/name/extra",
      "https://gitlab.com/owner/name",
      "owner/../name",
      "owner/na me",
      "https://github.com/owner/name?tab=readme",
    ]) {
      expect(() => parseGitHubRepo(input)).toThrow(CliUsageError);
    }
  });
});

describe("createFetchContentsClient", () => {
  const request = {
    owner: "owner",
    repo: "name",
    path: "packages/app/package-lock.json",
    ref: BASE_SHA,
  };

  it("requests JSON content with the API headers and an encoded path", async () => {
    const { fetchImpl, requests } = fakeGitHub(() =>
      jsonResponse({ type: "file", encoding: "base64", size: 0, content: "" }),
    );
    const client = createFetchContentsClient({
      token: "test-token",
      fetchImpl,
    });

    const response = await client.getContent(request, "object");

    expect(response.status).toBe(200);
    expect(response.data).toEqual({
      type: "file",
      encoding: "base64",
      size: 0,
      content: "",
    });
    expect(requests).toHaveLength(1);
    const sent = requests[0];
    if (sent === undefined) throw new Error("no request recorded");
    expect(sent.url.origin).toBe("https://api.github.com");
    expect(sent.url.pathname).toBe(
      "/repos/owner/name/contents/packages/app/package-lock.json",
    );
    expect(sent.url.searchParams.get("ref")).toBe(BASE_SHA);
    expect(headersOf(sent)).toMatchObject({
      accept: "application/vnd.github+json",
      "user-agent": "capdelta",
      authorization: "Bearer test-token",
    });
  });

  it("requests raw bytes with the raw media type", async () => {
    const bytes = new TextEncoder().encode('{"lockfileVersion":3}');
    const { fetchImpl, requests } = fakeGitHub(
      () =>
        new Response(bytes, {
          status: 200,
          headers: { "content-type": "text/plain" },
        }),
    );
    const client = createFetchContentsClient({ fetchImpl });

    const response = await client.getContent(request, "raw");

    expect(response.data).toEqual(bytes);
    const sent = requests[0];
    if (sent === undefined) throw new Error("no request recorded");
    expect(headersOf(sent).accept).toBe("application/vnd.github.raw+json");
    expect(headersOf(sent).authorization).toBeUndefined();
  });

  it("turns a 403 into an actionable rate-limit error that hides the token", async () => {
    const { fetchImpl } = fakeGitHub(() =>
      jsonResponse({ message: "API rate limit exceeded" }, 403),
    );
    const client = createFetchContentsClient({
      token: "super-secret-token",
      fetchImpl,
    });

    const error = await client
      .getContent(request, "object")
      .catch((value: unknown) => value);
    expect(error).toBeInstanceOf(GitHubApiError);
    expect(error instanceof CliUsageError).toBe(false);
    expect((error as Error).message).toContain("403");
    expect((error as Error).message).toContain("GITHUB_TOKEN");
    expect((error as Error).message).toContain("API rate limit exceeded");
    expect((error as Error).message).not.toContain("super-secret-token");
  });

  it("reports the status of a non-rate-limit failure", async () => {
    const { fetchImpl } = fakeGitHub(
      () => new Response("not found", { status: 404 }),
    );
    const client = createFetchContentsClient({ fetchImpl });

    const error = await client
      .getContent(request, "object")
      .catch((value: unknown) => value);
    expect(error).toBeInstanceOf(GitHubApiError);
    expect((error as GitHubApiError).status).toBe(404);
    expect((error as Error).message).toContain("404");
  });
});

describe("resolveGitHubPr", () => {
  const request = {
    owner: "owner",
    repo: "name",
    prNumber: 42,
    lockfilePath: "packages/app/package-lock.json",
  };

  function pullRequest(overrides: Record<string, unknown> = {}): Response {
    return jsonResponse({
      base: { sha: BASE_SHA },
      head: {
        sha: HEAD_SHA,
        repo: { name: "name", owner: { login: "forker" } },
      },
      ...overrides,
    });
  }

  it("resolves the SHAs, the fork repository, and a lockfile on a later page", async () => {
    const unrelated = Array.from({ length: 100 }, (_, index) => ({
      filename: `src/file-${String(index)}.ts`,
    }));
    const { fetchImpl, requests } = fakeGitHub((url) => {
      if (url.pathname === "/repos/owner/name/pulls/42") {
        return pullRequest();
      }
      if (url.pathname === "/repos/owner/name/pulls/42/files") {
        return url.searchParams.get("page") === "1"
          ? jsonResponse(unrelated)
          : jsonResponse([{ filename: "packages/app/package-lock.json" }]);
      }
      return new Response("not found", { status: 404 });
    });

    await expect(resolveGitHubPr(request, { fetchImpl })).resolves.toEqual({
      baseSha: BASE_SHA,
      headSha: HEAD_SHA,
      headOwner: "forker",
      headRepo: "name",
      lockfileChanged: true,
    });
    const pages = requests
      .filter((entry) => entry.url.pathname.endsWith("/files"))
      .map((entry) => entry.url.searchParams.get("page"));
    expect(pages).toEqual(["1", "2"]);
    for (const entry of requests) {
      expect(headersOf(entry).accept).toBe("application/vnd.github+json");
    }
  });

  it("reports an untouched lockfile after the last partial page", async () => {
    const { fetchImpl, requests } = fakeGitHub((url) => {
      if (url.pathname === "/repos/owner/name/pulls/42") {
        return pullRequest({ head: { sha: HEAD_SHA, repo: null } });
      }
      return jsonResponse([{ filename: "src/index.ts" }]);
    });

    await expect(
      resolveGitHubPr(request, { fetchImpl }),
    ).resolves.toMatchObject({
      lockfileChanged: false,
      headOwner: "owner",
      headRepo: "name",
    });
    expect(
      requests.filter((entry) => entry.url.pathname.endsWith("/files")),
    ).toHaveLength(1);
  });

  it("fails loudly when the pull request changes more files than the cap", async () => {
    const page = Array.from({ length: 100 }, (_, index) => ({
      filename: `src/file-${String(index)}.ts`,
    }));
    const { fetchImpl, requests } = fakeGitHub((url) =>
      url.pathname === "/repos/owner/name/pulls/42"
        ? pullRequest()
        : jsonResponse(page),
    );

    await expect(resolveGitHubPr(request, { fetchImpl })).rejects.toThrow(
      "changes more than 1000 files",
    );
    expect(
      requests.filter((entry) => entry.url.pathname.endsWith("/files")),
    ).toHaveLength(10);
  });

  it("rejects a pull request response without immutable SHAs", async () => {
    const { fetchImpl } = fakeGitHub((url) =>
      url.pathname === "/repos/owner/name/pulls/42"
        ? jsonResponse({ base: { sha: "main" }, head: { sha: HEAD_SHA } })
        : jsonResponse([]),
    );

    await expect(resolveGitHubPr(request, { fetchImpl })).rejects.toThrow(
      "invalid pull request for owner/name#42",
    );
  });
});

describe("resolveGitHubBranchPair", () => {
  const request = { owner: "owner", repo: "name" };

  it("falls back to the default branch and resolves it once", async () => {
    let repositoryRequests = 0;
    const { fetchImpl, requests } = fakeGitHub((url) => {
      if (url.pathname === "/repos/owner/name") {
        repositoryRequests += 1;
        return jsonResponse({ default_branch: "main" });
      }
      if (url.pathname === "/repos/owner/name/commits/main") {
        return jsonResponse({ sha: BASE_SHA });
      }
      return new Response("not found", { status: 404 });
    });

    await expect(
      resolveGitHubBranchPair(request, { fetchImpl }),
    ).resolves.toEqual({
      baseSha: BASE_SHA,
      headSha: BASE_SHA,
      headOwner: "owner",
      headRepo: "name",
    });
    expect(repositoryRequests).toBe(1);
    expect(
      requests.filter((entry) => entry.url.pathname.includes("/commits/")),
    ).toHaveLength(2);
  });

  it("resolves explicit refs, including a ref with a slash", async () => {
    const { fetchImpl, requests } = fakeGitHub((url) =>
      url.pathname.endsWith("/commits/main")
        ? jsonResponse({ sha: BASE_SHA })
        : jsonResponse({ sha: HEAD_SHA }),
    );

    await expect(
      resolveGitHubBranchPair(
        { ...request, baseRef: "main", headRef: "feature/x" },
        { fetchImpl },
      ),
    ).resolves.toMatchObject({ baseSha: BASE_SHA, headSha: HEAD_SHA });
    const paths = requests.map((entry) => entry.url.pathname);
    expect(paths).toContain("/repos/owner/name/commits/main");
    expect(paths).toContain("/repos/owner/name/commits/feature%2Fx");
    expect(paths).not.toContain("/repos/owner/name");
  });

  it("rejects a commit response without an immutable SHA", async () => {
    const { fetchImpl } = fakeGitHub((url) =>
      url.pathname === "/repos/owner/name"
        ? jsonResponse({ default_branch: "main" })
        : jsonResponse({ sha: "not-a-sha" }),
    );

    await expect(
      resolveGitHubBranchPair(request, { fetchImpl }),
    ).rejects.toThrow("invalid commit for");
  });
});

describe("readGitHubLockfiles", () => {
  const BASE_LOCKFILE = '{"name":"inert","lockfileVersion":3,"packages":{}}\n';
  const HEAD_LOCKFILE = '{"name":"head","lockfileVersion":3,"packages":{}}\n';
  const CONFIG = "allowlist: []\n";
  const request = {
    owner: "owner",
    repo: "name",
    baseSha: BASE_SHA,
    headSha: HEAD_SHA,
    headOwner: "forker",
    headRepo: "name",
    lockfilePath: "packages/app/package-lock.json",
    configPath: ".capdelta.yml",
  };

  it("reads both lockfiles and the base config from immutable commits", async () => {
    const { fetchImpl, requests } = fakeGitHub((url) => {
      if (url.pathname.startsWith("/repos/forker/name/contents/")) {
        return contentsBody(HEAD_LOCKFILE);
      }
      if (url.searchParams.get("ref") === BASE_SHA) {
        return url.pathname.endsWith("/.capdelta.yml")
          ? contentsBody(CONFIG)
          : contentsBody(BASE_LOCKFILE);
      }
      return new Response("not found", { status: 404 });
    });

    await expect(readGitHubLockfiles(request, { fetchImpl })).resolves.toEqual({
      baseLockfile: BASE_LOCKFILE,
      headLockfile: HEAD_LOCKFILE,
      config: CONFIG,
    });
    const headRequests = requests.filter((entry) =>
      entry.url.pathname.startsWith("/repos/forker/name/contents/"),
    );
    expect(headRequests).toHaveLength(1);
    expect(headRequests[0]?.url.searchParams.get("ref")).toBe(HEAD_SHA);
  });

  it("represents a base absent at the commit as first-run mode", async () => {
    const { fetchImpl } = fakeGitHub((url) =>
      url.pathname.startsWith("/repos/forker/name/contents/")
        ? contentsBody(HEAD_LOCKFILE)
        : new Response("not found", { status: 404 }),
    );

    await expect(readGitHubLockfiles(request, { fetchImpl })).resolves.toEqual({
      baseLockfile: null,
      headLockfile: HEAD_LOCKFILE,
      config: null,
    });
  });

  it("falls back to the base repository for a deleted fork", async () => {
    const { fetchImpl, requests } = fakeGitHub((url) => {
      if (url.pathname.startsWith("/repos/forker/name/contents/")) {
        return new Response("not found", { status: 404 });
      }
      if (url.pathname.startsWith("/repos/owner/name/contents/")) {
        return contentsBody(HEAD_LOCKFILE);
      }
      return new Response("not found", { status: 404 });
    });

    await expect(
      readGitHubLockfiles(request, { fetchImpl }),
    ).resolves.toMatchObject({ headLockfile: HEAD_LOCKFILE });
    expect(
      requests.some((entry) =>
        entry.url.pathname.startsWith("/repos/forker/name/contents/"),
      ),
    ).toBe(true);
  });

  it("fails loudly when the head lockfile is missing everywhere", async () => {
    const { fetchImpl } = fakeGitHub(
      () => new Response("not found", { status: 404 }),
    );

    await expect(readGitHubLockfiles(request, { fetchImpl })).rejects.toThrow(
      `head lockfile "packages/app/package-lock.json" is missing at ${HEAD_SHA}`,
    );
  });
});
