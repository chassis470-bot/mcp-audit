import type { AuditResult, Finding, Severity } from "./types.js";
import { DOCS_URL, REPOSITORY, VERSION } from "./version.js";

const RESET = "\u001b[0m";
const BOLD = "\u001b[1m";
const DIM = "\u001b[2m";

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "\u001b[1;91m",
  high: "\u001b[91m",
  medium: "\u001b[33m",
  low: "\u001b[36m",
  info: "\u001b[90m",
};

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
  info: "INFO",
};

/** Options for the human-readable reporter. */
export interface TextOptions {
  color?: boolean;
  /** How a file path is shown to the user. */
  display?: (path: string) => string;
  /** Limit findings shown per file (all are still counted). */
  maxPerFile?: number;
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function truncate(text: string, max = 120): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

/** Renders the audit as a terminal report. */
export function renderText(result: AuditResult, options: TextOptions = {}): string {
  const color = options.color === true;
  const display = options.display ?? ((path: string) => path);
  const maxPerFile = options.maxPerFile ?? Number.POSITIVE_INFINITY;
  const paint = (code: string, text: string): string => (color ? `${code}${text}${RESET}` : text);

  const lines: string[] = [];
  const filesWithServers = result.files.filter((file) => file.servers.length > 0).length;
  lines.push(
    `${paint(BOLD, "mcp-audit")} ${VERSION} · ${plural(filesWithServers, "config")} · ${plural(
      result.serverCount,
      "server",
    )} · ${plural(result.ruleCount, "rule")}`,
  );
  lines.push("");

  if (result.serverCount === 0) {
    lines.push("No MCP servers found. Pass a config path, or run from a project with a .mcp.json.");
    for (const file of result.files) {
      if (file.error !== undefined) lines.push(`  ${paint(DIM, "!")} ${display(file.path)}: ${file.error}`);
    }
    return lines.join("\n");
  }

  const byFile = new Map<string, Finding[]>();
  for (const finding of result.findings) {
    const existing = byFile.get(finding.file);
    if (existing === undefined) byFile.set(finding.file, [finding]);
    else existing.push(finding);
  }

  for (const file of result.files) {
    const findings = byFile.get(file.path);
    const hasError = file.error !== undefined;
    if ((findings === undefined || findings.length === 0) && !hasError) continue;

    lines.push(paint(BOLD, display(file.path)));
    if (hasError) lines.push(`  ${paint(DIM, "!")} ${file.error}`);

    for (const finding of (findings ?? []).slice(0, maxPerFile)) {
      const label = paint(SEVERITY_COLOR[finding.severity], SEVERITY_LABEL[finding.severity].padEnd(8));
      lines.push(`  ${label} ${paint(BOLD, finding.server)}  ${paint(DIM, finding.rule)}`);
      lines.push(`           ${finding.message}`);
      if (finding.evidence !== undefined) lines.push(`           ${paint(DIM, truncate(finding.evidence))}`);
      lines.push(`           ${paint(DIM, "fix:")} ${finding.fix}`);
    }

    if ((findings?.length ?? 0) > maxPerFile) {
      lines.push(`  ${paint(DIM, `… ${(findings?.length ?? 0) - maxPerFile} more in this file`)}`);
    }
    lines.push("");
  }

  if (result.findings.length === 0) {
    lines.push(`No findings. ${plural(result.serverCount, "server")} checked against ${plural(result.ruleCount, "rule")}.`);
    lines.push("");
  }

  const parts: string[] = [];
  for (const severity of ["critical", "high", "medium", "low", "info"] as const) {
    const count = result.summary[severity];
    if (count > 0) parts.push(paint(SEVERITY_COLOR[severity], `${count} ${severity}`));
  }

  if (parts.length > 0) {
    lines.push(
      `${paint(BOLD, "Summary")} ${parts.join(paint(DIM, " · "))} ${paint(DIM, `(${plural(result.findings.length, "finding")})`)}`,
    );
    lines.push(paint(DIM, `Rules: ${DOCS_URL}`));
  } else {
    lines.push(paint(DIM, `Nothing to fix. Rules: ${DOCS_URL}`));
  }

  return lines.join("\n");
}

/** Renders the audit as JSON. Server configs are never included. */
export function renderJson(result: AuditResult): string {
  return JSON.stringify(
    {
      tool: { name: "mcp-audit", version: VERSION },
      summary: result.summary,
      files: result.files.map((file) => ({
        path: file.path,
        servers: file.servers.map((server) => ({ name: server.name, transport: server.transport })),
        ...(file.error === undefined ? {} : { error: file.error }),
      })),
      findings: result.findings.map((finding) => ({
        rule: finding.rule,
        severity: finding.severity,
        file: finding.file,
        server: finding.server,
        message: finding.message,
        ...(finding.evidence === undefined ? {} : { evidence: finding.evidence }),
        fix: finding.fix,
      })),
    },
    null,
    2,
  );
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

/** Renders the audit as SARIF 2.1.0 for GitHub code scanning. */
export function renderSarif(result: AuditResult): string {
  const ruleIndex = new Map<string, number>();
  const rules: unknown[] = [];

  for (const finding of result.findings) {
    if (ruleIndex.has(finding.rule)) continue;
    ruleIndex.set(finding.rule, rules.length);
    rules.push({
      id: finding.rule,
      name: finding.title,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.rationale },
      help: { text: finding.fix, markdown: finding.fix },
      helpUri: `${DOCS_URL}#${finding.rule}`,
      defaultConfiguration: { level: sarifLevel(finding.severity) },
      properties: { tags: ["security", "mcp"] },
    });
  }

  const results = result.findings.map((finding) => ({
    ruleId: finding.rule,
    ruleIndex: ruleIndex.get(finding.rule),
    level: sarifLevel(finding.severity),
    message: { text: `${finding.message}. Fix: ${finding.fix}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.file.replace(/\\/g, "/") },
          region: { startLine: 1, startColumn: 1 },
        },
        logicalLocations: [{ fullyQualifiedName: finding.server, kind: "member" }],
      },
    ],
    properties: { server: finding.server, location: finding.location },
  }));

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcp-audit",
              version: VERSION,
              informationUri: REPOSITORY,
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}

/** Renders the rule catalogue. */
export function renderRules(rules: ReadonlyArray<{ id: string; severity: Severity; title: string; rationale: string }>): string {
  const lines: string[] = [];
  for (const rule of rules) {
    lines.push(`${SEVERITY_LABEL[rule.severity].padEnd(8)} ${rule.id.padEnd(26)} ${rule.title}`);
  }
  return lines.join("\n");
}
