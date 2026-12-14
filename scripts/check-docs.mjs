// Fails when docs/cli.md, README.md, or docs/github-action.md drifts from the code.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const NUMBER_WORDS = [
  "zero",
  "one",
  "two",
  "three",
  "four",
  "five",
  "six",
  "seven",
  "eight",
  "nine",
];

/** Flags named in the help text of src/cli/cli-options.ts. */
export function cliFlags(optionsSource) {
  return [...new Set(optionsSource.match(/--[a-z][a-z-]*/g) ?? [])].filter(
    (f) => f !== "--help",
  );
}

export function missingFlags(flags, cliDoc) {
  return flags.filter(
    (flag) => !cliDoc.includes(`\`${flag}`) && !cliDoc.includes(`[${flag}`),
  );
}

/** Top-level keys under `inputs:` or `outputs:` in action.yml. */
export function actionKeys(actionYaml, section) {
  const lines = actionYaml.split(/\r?\n/u);
  const start = lines.findIndex((line) => line.trimEnd() === `${section}:`);
  if (start === -1) return [];
  const keys = [];
  for (const line of lines.slice(start + 1)) {
    if (/^\S/u.test(line)) break;
    const match = /^ {2}([A-Za-z0-9_-]+):\s*$/u.exec(line);
    if (match) keys.push(match[1]);
  }
  return keys;
}

/** First-column names in `| \`name\` | ... |` table rows. */
export function documentedActionKeys(markdown) {
  const keys = new Set();
  for (const line of markdown.split(/\r?\n/u)) {
    const match = /^\|\s*`([A-Za-z0-9_-]+)`\s*\|/u.exec(line);
    if (match) keys.add(match[1]);
  }
  return keys;
}

export function missingActionKeys(keys, markdown) {
  const documented = documentedActionKeys(markdown);
  return keys.filter((key) => !documented.has(key));
}

/** Problems in the README sentence "currently has <n> direct runtime dependencies: `a`, `b`...". */
export function readmeDependencyProblems(readme, dependencyNames) {
  const flat = readme.replace(/\s+/g, " ");
  const match = /currently has (\w+) direct runtime dependencies:(.*?)\. /.exec(
    flat,
  );
  if (!match)
    return [
      "README has no 'currently has <n> direct runtime dependencies' sentence",
    ];
  const problems = [];
  if (NUMBER_WORDS.indexOf(match[1]) !== dependencyNames.length) {
    problems.push(
      `README says ${match[1]} dependencies, package.json has ${String(dependencyNames.length)}`,
    );
  }
  for (const name of dependencyNames) {
    if (!match[2].includes(`\`${name}\``))
      problems.push(`README dependency list omits ${name}`);
  }
  return problems;
}

function main() {
  const flags = cliFlags(readFileSync("src/cli/cli-options.ts", "utf8"));
  let names;
  try {
    names = Object.keys(
      JSON.parse(readFileSync("package.json", "utf8")).dependencies ?? {},
    );
  } catch (error) {
    console.error(`Cannot read dependencies from package.json: ${error}`);
    process.exit(1);
  }
  const actionYaml = readFileSync("action.yml", "utf8");
  const actionDoc = readFileSync("docs/github-action.md", "utf8");
  const inputs = actionKeys(actionYaml, "inputs");
  const outputs = actionKeys(actionYaml, "outputs");
  const problems = [
    ...missingFlags(flags, readFileSync("docs/cli.md", "utf8")).map(
      (f) => `docs/cli.md does not mention ${f}`,
    ),
    ...readmeDependencyProblems(readFileSync("README.md", "utf8"), names),
    ...missingActionKeys(inputs, actionDoc).map(
      (key) => `docs/github-action.md does not document input ${key}`,
    ),
    ...missingActionKeys(outputs, actionDoc).map(
      (key) => `docs/github-action.md does not document output ${key}`,
    ),
  ];
  if (problems.length > 0) {
    console.error(`Docs drift:\n${problems.map((p) => `- ${p}`).join("\n")}`);
    process.exit(1);
  }
  console.log(
    `Docs match the code (${String(flags.length)} flags, ${String(names.length)} dependencies, ` +
      `${String(inputs.length)} Action inputs, ${String(outputs.length)} Action outputs).`,
  );
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();
