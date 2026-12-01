import { readFileSync } from "node:fs";

import { parseConfig } from "./parse.js";
import { defaultRules } from "./rules/index.js";
import type { AuditResult, AuditSummary, ConfigFile, Finding, McpServer, Rule, Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";

/** Options shared by the audit entry points. */
export interface AuditOptions {
  /** Rule set to apply. Defaults to every built-in rule. */
  rules?: readonly Rule[];
}

function severityRank(severity: Severity): number {
  const rank = SEVERITY_ORDER.indexOf(severity);
  return rank < 0 ? SEVERITY_ORDER.length : rank;
}

/** Runs every rule against a single server. */
export function auditServer(server: McpServer, rules: readonly Rule[] = defaultRules): Finding[] {
  const findings: Finding[] = [];

  for (const rule of rules) {
    for (const hit of rule.check(server)) {
      const severity = hit.severity ?? rule.severity;
      const finding: Finding = {
        rule: rule.id,
        title: rule.title,
        severity,
        severityRank: severityRank(severity),
        file: server.file,
        server: server.name,
        location: server.location,
        message: hit.message,
        fix: rule.fix,
        rationale: rule.rationale,
      };
      if (hit.evidence !== undefined) finding.evidence = hit.evidence;
      findings.push(finding);
    }
  }

  return findings;
}

/** Parses config text and audits every server it declares. */
export function auditText(text: string, file: string, options: AuditOptions = {}): ConfigFile {
  const rules = options.rules ?? defaultRules;
  const servers = parseConfig(text, file);
  const findings = servers.flatMap((server) => auditServer(server, rules));
  return { path: file, servers, findings };
}

/** Counts findings per severity. */
export function summarize(findings: readonly Finding[]): AuditSummary {
  const summary: AuditSummary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }
  return summary;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    if (a.severityRank !== b.severityRank) return a.severityRank - b.severityRank;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if (a.server !== b.server) return a.server < b.server ? -1 : 1;
    return a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0;
  });
}

/**
 * Audits config files on disk.
 *
 * A file that cannot be read or parsed is reported in `files[].error` rather
 * than aborting the run, so one broken config does not hide the rest.
 */
export function auditFiles(paths: readonly string[], options: AuditOptions = {}): AuditResult {
  const rules = options.rules ?? defaultRules;
  const files: ConfigFile[] = [];
  const findings: Finding[] = [];
  let serverCount = 0;

  for (const path of paths) {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (error) {
      files.push({
        path,
        servers: [],
        findings: [],
        error: error instanceof Error ? error.message : String(error),
      });
      continue;
    }

    try {
      const servers = parseConfig(text, path);
      const fileFindings = servers.flatMap((server) => auditServer(server, rules));
      serverCount += servers.length;
      files.push({ path, servers, findings: fileFindings });
      findings.push(...fileFindings);
    } catch (error) {
      files.push({
        path,
        servers: [],
        findings: [],
        error: `invalid JSON: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  const sorted = sortFindings(findings);
  return {
    files,
    findings: sorted,
    summary: summarize(sorted),
    serverCount,
    ruleCount: rules.length,
  };
}

/** Findings at or above the given severity, used for exit codes and filtering. */
export function findingsAtOrAbove(findings: readonly Finding[], severity: Severity): Finding[] {
  const threshold = severityRank(severity);
  return findings.filter((finding) => finding.severityRank <= threshold);
}
