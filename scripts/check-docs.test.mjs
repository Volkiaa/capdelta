import { describe, expect, it } from "vitest";
import {
  actionKeys,
  cliFlags,
  documentedActionKeys,
  missingActionKeys,
  missingFlags,
  readmeDependencyProblems,
} from "./check-docs.mjs";

const ACTION_YAML = [
  "name: example",
  "inputs:",
  "  github-token:",
  "    description: Token",
  "  strict:",
  "    description: Strict",
  "outputs:",
  "  status:",
  "    description: Status",
  "  strict-failed:",
  "    description: Strict failure",
  "runs:",
  "  using: node24",
].join("\n");

describe("check-docs", () => {
  it("finds the flags in help text and ignores --help", () => {
    expect(
      cliFlags('"  --base <ref>", "  --intel-url <url>", "  --help"'),
    ).toEqual(["--base", "--intel-url"]);
  });

  it("reports a flag the CLI doc omits", () => {
    expect(
      missingFlags(["--base", "--intel-url"], "Use `--base main`."),
    ).toEqual(["--intel-url"]);
  });

  it("accepts a flag in the usage line or in code font", () => {
    expect(missingFlags(["--strict"], "Usage: capdelta [--strict]")).toEqual(
      [],
    );
    expect(missingFlags(["--strict"], "Usage: capdelta `--strict`")).toEqual(
      [],
    );
    expect(missingFlags(["--strict"], "Usage: capdelta strict")).toEqual([
      "--strict",
    ]);
  });

  it("flags a wrong count and a missing dependency", () => {
    const readme =
      "capdelta currently has seven direct runtime dependencies: `a`, `b`. More text.";
    expect(readmeDependencyProblems(readme, ["a", "b", "c"])).toEqual([
      "README says seven dependencies, package.json has 3",
      "README dependency list omits c",
    ]);
  });

  it("passes when the sentence matches", () => {
    const readme =
      "capdelta currently has two direct runtime\ndependencies: `a`, and `b`. More.";
    expect(readmeDependencyProblems(readme, ["a", "b"])).toEqual([]);
  });

  it("collects the action.yml input and output keys", () => {
    expect(actionKeys(ACTION_YAML, "inputs")).toEqual([
      "github-token",
      "strict",
    ]);
    expect(actionKeys(ACTION_YAML, "outputs")).toEqual([
      "status",
      "strict-failed",
    ]);
    expect(actionKeys(ACTION_YAML, "runs")).toEqual([]);
  });

  it("reports an input or output the Action doc does not tabulate", () => {
    const doc = [
      "| `github-token` | token |",
      "| `strict` | strict |",
      "| `status` | status |",
    ].join("\n");
    expect(documentedActionKeys(doc)).toEqual(
      new Set(["github-token", "strict", "status"]),
    );
    expect(missingActionKeys(actionKeys(ACTION_YAML, "inputs"), doc)).toEqual(
      [],
    );
    expect(missingActionKeys(actionKeys(ACTION_YAML, "outputs"), doc)).toEqual([
      "strict-failed",
    ]);
    expect(
      missingActionKeys(
        actionKeys(ACTION_YAML, "outputs"),
        `${doc}\n| \`strict-failed\` | strict failure |`,
      ),
    ).toEqual([]);
  });
});
