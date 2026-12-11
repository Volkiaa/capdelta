import type {
  CapabilityDiffResult,
  FindingSeverity,
} from "./capability-differ.js";
import type { CapabilityAnalysisRun } from "./capability-analysis-pipeline.js";
import {
  analysisIssueGuidance,
  capabilityGuidance,
  guidanceWarranted,
  lockfileGuidance,
  shapeGuidance,
  signalGuidance,
  type Guidance,
} from "./finding-guidance.js";
import {
  MAX_IDENTITY_CHARS,
  MAX_VALUE_CHARS,
  buildReport,
  buildRunReport,
  truncate,
} from "./report-builder.js";
import {
  isUnanalyzableIssue,
  EXCEPTABLE_UNANALYZABLE_KINDS,
} from "./run-severity.js";
import type {
  JsonReport,
  JsonReportAnalysisIssue,
  JsonReportFinding,
  JsonReportLockfileFinding,
  JsonRunPackage,
  JsonRunReport,
  ReportEvidence,
  ReportPackage,
  SeverityCounts,
} from "./report-contract.js";

export {
  buildRunReport,
  ReporterContractError,
  ReporterError,
} from "./report-builder.js";
export { REPORT_SCHEMA_VERSION } from "./report-contract.js";
export type {
  JsonReport,
  JsonReportAnalysisIssue,
  JsonReportDiagnostic,
  JsonReportFinding,
  JsonReportSignalFinding,
  JsonReportLockfileFinding,
  JsonReportShapeFinding,
  JsonReportSkippedPackage,
  JsonRunPackage,
  JsonRunReport,
  ReportAnalysisIssueKind,
  ReportCapability,
  ReportCodeCapability,
  ReportCommandEntrypointCapability,
  ReportDependencyCapability,
  ReportEvidence,
  ReportInstallHookCapability,
  ReportPackage,
  ReportRuntimeConstraintCapability,
  SeverityCounts,
} from "./report-contract.js";

const SEVERITIES: readonly FindingSeverity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "INFO",
];

const EXCEPTABLE_UNANALYZABLE_KIND_SET = new Set<string>(
  EXCEPTABLE_UNANALYZABLE_KINDS,
);

/** Stable machine-readable report. JSON.stringify performs JSON escaping. */
export function renderJsonReport(result: CapabilityDiffResult): string {
  return `${JSON.stringify(buildReport(result), null, 2)}\n`;
}

/** Escaped deterministic terminal text; no colors, timestamps, or links. */
export function renderTextReport(result: CapabilityDiffResult): string {
  const report = buildReport(result);
  return `${renderTextReportFromBuilt(report).join("\n")}\n`;
}

function renderTextReportFromBuilt(report: JsonReport): string[] {
  const baseline =
    report.package.oldVersion === null
      ? "<new package>"
      : quote(report.package.oldVersion);
  const lines = [
    "capdelta manifest capability report",
    `Package: ${quote(report.package.name)} (${quote(report.package.ecosystem)}) ${baseline} -> ${quote(report.package.newVersion)}`,
    summaryLine(report),
  ];

  if ((report.shapes?.length ?? 0) > 0) {
    lines.push("", "Capability shapes:");
    for (const shape of report.shapes ?? []) {
      lines.push(
        `- [${shape.severity}] ${quote(shape.ruleId)} (${count(shape.capabilities.length, "capability")})`,
        ...findingGuidanceLines(shape.severity, shapeGuidance(shape.ruleId)),
      );
    }
  }

  if (report.findings.length > 0) {
    lines.push("", "Findings:");
    for (const finding of report.findings) {
      lines.push(
        `- [${finding.severity}] ${findingDescription(finding)}${suppressionText(finding.suppression?.reason)}`,
        ...finding.capability.evidence.map(
          (evidence) => `  Evidence: ${evidenceText(evidence)}`,
        ),
        ...findingGuidanceLines(
          finding.severity,
          capabilityGuidance(finding.capability.kind),
        ),
      );
    }
  }

  if ((report.signalFindings?.length ?? 0) > 0) {
    lines.push("", "Signals:");
    for (const finding of report.signalFindings ?? []) {
      lines.push(
        `- [${finding.severity}] ${quote(finding.detail)}${suppressionText(finding.suppression?.reason)}`,
        ...finding.evidence.map(
          (evidence) => `  Evidence: ${evidenceText(evidence)}`,
        ),
        ...findingGuidanceLines(finding.severity, signalGuidance(finding.kind)),
      );
    }
  }

  if (report.diagnostics.length > 0) {
    lines.push("", "Unanalyzed data:");
    for (const diagnostic of report.diagnostics) {
      lines.push(
        `- [${diagnostic.side}] ${quote(diagnostic.detail)}`,
        ...diagnostic.evidence.map(
          (evidence) => `  Evidence: ${evidenceText(evidence)}`,
        ),
      );
    }
  }

  return lines;
}

/** Stable machine-readable report for one complete capability-analysis run. */
export function renderJsonRunReport(run: CapabilityAnalysisRun): string {
  return formatJsonRunReport(buildRunReport(run));
}

export function formatJsonRunReport(report: JsonRunReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * Deterministic terminal report. First-run mode stays aggregate-only in text;
 * JSON retains every package detail (PLAN §4.1).
 */
export function renderTextRunReport(run: CapabilityAnalysisRun): string {
  return formatTextRunReport(buildRunReport(run));
}

export function formatTextRunReport(report: JsonRunReport): string {
  const severitySummary = severityCountsText(report.summary.bySeverity);
  const lines = [
    "capdelta capability analysis report",
    report.firstRun
      ? "Mode: first run (aggregate text; full details are in JSON)"
      : "Mode: comparison",
    `Packages: ${String(report.summary.changedPackages)} changed; ${String(report.summary.analyzedPackages)} analyzed; ${String(report.summary.unavailablePackages)} unavailable; ${count(report.summary.skippedLockfileEntries, "lockfile skip")}.`,
    `Signals: ${count(report.summary.capabilityFindings + (report.summary.signalFindings ?? 0), "finding")}${severitySummary.length === 0 ? "" : ` (${severitySummary})`}; ${count(report.summary.lockfileFindings, "lockfile finding")}; ${count(report.summary.analysisIssues, "analysis issue")}; ${count(report.summary.analysisDiagnostics, "analysis diagnostic")}.`,
  ];

  const gateSummary = severityCountsText(report.summary.gateSeverity);
  if (gateSummary.length > 0) {
    lines.push(`Gate severity: ${gateSummary}.`);
  }

  if (report.budget?.partial === true) {
    const stopDescription = report.budget.deadlineExceeded
      ? `${String(report.budget.deadlineMs)}ms wall-clock budget ended`
      : "caller cancellation stopped the run";
    lines.push(
      `Analysis budget: partial; ${String(report.budget.unstartedPackages)} package(s) were not started before ${stopDescription}.`,
    );
  }

  if (report.firstRun) return `${lines.join("\n")}\n`;

  for (const item of report.packages) {
    if (item.status === "analyzed") {
      lines.push("", ...renderTextReportFromBuilt(item.report));
      if (item.issues.length > 0) {
        lines.push(
          "Analysis issues:",
          ...item.issues.flatMap(analysisIssueLines),
        );
      }
      if (item.baselineFailures.length > 0) {
        lines.push(
          "Baseline failures:",
          ...item.baselineFailures.map(baselineFailureLine),
        );
      }
      continue;
    }

    lines.push(
      "",
      `Unavailable package: ${reportPackageIdentity(item.package)}`,
      ...item.failures.flatMap(analysisIssueLines),
    );
    if (item.exception !== undefined) {
      // ADR-017
      lines.push(`reviewed exception: ${quote(item.exception.reason)}`);
    }
    lines.push(...exceptionSnippet(item));
  }

  if (report.lockfileFindings.length > 0) {
    lines.push(
      "",
      "Lockfile findings:",
      ...report.lockfileFindings.flatMap((finding) => [
        `- [${finding.severity}] [${finding.kind}] ${quote(finding.name)} at ${quote(finding.path)}: ${finding.oldVersion === null ? "<new package>" : quote(finding.oldVersion)} -> ${quote(finding.newVersion)}${intelIdText(finding)}`,
        ...findingGuidanceLines(
          finding.severity,
          lockfileGuidance(finding.kind),
        ),
      ]),
    );
  }

  if (report.skipped.length > 0) {
    lines.push(
      "",
      "Skipped lockfile entries:",
      ...report.skipped.map(
        (skipped) =>
          `- [${skipped.reason}] ${quote(skipped.name)} at ${quote(skipped.path)}: ${quote(skipped.detail)}`,
      ),
    );
  }

  return `${lines.join("\n")}\n`;
}

function exceptionSnippet(
  item: Extract<JsonRunPackage, { status: "unavailable" }>,
): string[] {
  if (item.exception !== undefined || item.integrity === undefined) return [];
  // A reviewed exception binds package, version, and integrity to one artifact,
  // so only a new-side failure matches the identity this report carries.
  const failure = item.failures.find(
    (issue) =>
      issue.side === "new" && EXCEPTABLE_UNANALYZABLE_KIND_SET.has(issue.kind),
  );
  if (failure === undefined) return [];
  return [
    "",
    "Ready-to-paste .capdelta.yml exception:",
    "unanalyzable:",
    `  - package: ${quote(truncate(item.package.name, MAX_IDENTITY_CHARS))}`,
    `    version: ${quote(truncate(item.package.newVersion, MAX_IDENTITY_CHARS))}`,
    `    integrity: ${quote(truncate(item.integrity, MAX_VALUE_CHARS))}`,
    `    kind: ${quote(truncate(failure.kind, MAX_IDENTITY_CHARS))}`,
    `    justification: ${quote("<explain why this artifact was reviewed>")}`,
  ];
}

function summaryLine(report: JsonReport): string {
  if (report.summary.findings === 0) {
    return `Review this change: no capability or signal additions; ${count(report.diagnostics.length, "diagnostic")}.`;
  }
  const severitySummary = severityCountsText(report.summary.bySeverity);
  return `Review this change: ${count(report.summary.findings, "finding")} (${severitySummary}); ${count(report.diagnostics.length, "diagnostic")}.`;
}

function severityCountsText(bySeverity: SeverityCounts): string {
  return SEVERITIES.filter((severity) => bySeverity[severity] > 0)
    .map((severity) => `${severity}: ${String(bySeverity[severity])}`)
    .join(", ");
}

function reportPackageIdentity(reportPackage: ReportPackage): string {
  const baseline =
    reportPackage.oldVersion === null
      ? "<new package>"
      : quote(reportPackage.oldVersion);
  return `${quote(reportPackage.name)} (${quote(reportPackage.ecosystem)}) ${baseline} -> ${quote(reportPackage.newVersion)}`;
}

function analysisIssueText(issue: JsonReportAnalysisIssue): string {
  const context = [
    issue.url === null ? null : `URL ${quote(issue.url)}`,
    issue.evidence === null ? null : `Evidence ${evidenceText(issue.evidence)}`,
  ].filter((item): item is string => item !== null);
  const severity = issue.severity === null ? "" : `[${issue.severity}] `;
  // ADR-016
  const label = isUnanalyzableIssue(issue) ? "could not analyze: " : "";
  return `${severity}${label}[${issue.stage}/${issue.kind}] ${quote(issue.detail)}${context.length === 0 ? "" : `; ${context.join("; ")}`}`;
}

function baselineFailureLine(issue: JsonReportAnalysisIssue): string {
  return `- Old version could not be analyzed (${truncate(issue.kind, MAX_IDENTITY_CHARS)}); every capability of the new version is reported as added.`;
}

function analysisIssueLines(issue: JsonReportAnalysisIssue): string[] {
  const lines = [`- ${analysisIssueText(issue)}`];
  if (issue.severity !== null) {
    const guidance = analysisIssueGuidance(issue);
    if (guidance !== null) {
      lines.push(...findingGuidanceLines(issue.severity, guidance));
    }
  }
  return lines;
}

function findingGuidanceLines(
  severity: FindingSeverity,
  guidance: Guidance,
): string[] {
  if (!guidanceWarranted(severity)) return [];
  return [
    `  Why: ${guidance.whyItMatters}`,
    `  Check: ${guidance.whatToCheck}`,
  ];
}

function findingDescription(finding: JsonReportFinding): string {
  const capability = finding.capability;
  switch (capability.kind) {
    case "INSTALL_HOOK":
      return `${quote(capability.hook)} ${capability.applicability === "registry-install" ? "registry install" : "git-only"} hook ${finding.change}`;
    case "COMMAND_ENTRYPOINT":
      return `command ${quote(capability.command)} entrypoint ${finding.change}: ${quote(capability.target)}`;
    case "DEPENDENCY":
      return `dependency ${quote(capability.name)} ${finding.change}: ${quote(capability.requirement)}${finding.relatedReportIds === undefined || finding.relatedReportIds.length === 0 ? "" : ` -> see ${finding.relatedReportIds.map(quote).join(", ")}`}`;
    case "RUNTIME_CONSTRAINT":
      return `runtime ${quote(capability.runtime)} constraint ${finding.change}: ${quote(capability.requirement)}`;
    default:
      return `${quote(capability.kind)} capability ${finding.change} in ${quote(capability.location.kind)} code`;
  }
}

function suppressionText(reason: string | undefined): string {
  return reason === undefined ? "" : ` (suppressed (${quote(reason)}))`;
}

function evidenceText(evidence: ReportEvidence): string {
  return `${quote(evidence.file)}:${String(evidence.line)} — ${quote(evidence.snippet)}`;
}

function intelIdText(finding: JsonReportLockfileFinding): string {
  return finding.intelId === undefined
    ? ""
    : `; intel ID ${quote(finding.intelId)}`;
}

function count(value: number, singular: string): string {
  return `${String(value)} ${singular}${value === 1 ? "" : "s"}`;
}

function quote(value: string): string {
  return JSON.stringify(value);
}
