/** Severity of a finding, ordered from most to least urgent. */
export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Severities ordered from most to least urgent. */
export const SEVERITY_ORDER: readonly Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
] as const;

/** A single MCP server as declared in a client config file. */
export interface McpServer {
  /** Server name exactly as written in the config. */
  name: string;
  /** Dotted path inside the config, e.g. `projects./work.mcpServers.github`. */
  location: string;
  /** How this server is launched or reached. */
  transport: "stdio" | "remote" | "unknown";
  /** Executable for stdio servers. */
  command?: string;
  /** Arguments passed to the executable. */
  args: string[];
  /** Environment variables declared for the server. */
  env: Record<string, string>;
  /** Endpoint for remote servers. */
  url?: string;
  /** Headers sent to remote servers. */
  headers: Record<string, string>;
  /** Owning config file. */
  file: string;
  /** Raw config object, for rules that need fields this tool does not model. */
  raw: Record<string, unknown>;
}

/** One parsed config file. */
export interface ConfigFile {
  path: string;
  servers: McpServer[];
  findings: Finding[];
  /** Set when the file could not be read or parsed. */
  error?: string;
}

/** A partial finding returned by a rule. */
export interface RuleHit {
  message: string;
  /** Redacted snippet that triggered the rule. Never contains raw secrets. */
  evidence?: string;
  /** Overrides the rule's default severity for this specific hit. */
  severity?: Severity;
}

/** A single audit rule. */
export interface Rule {
  /** Stable id, kebab-case, used in output, docs anchors and SARIF. */
  id: string;
  /** Short human title. */
  title: string;
  /** Default severity. */
  severity: Severity;
  /** Why this is a problem, in one sentence. */
  rationale: string;
  /** Concrete remediation. */
  fix: string;
  /** Inspect one server and return zero or more hits. */
  check(server: McpServer): RuleHit[];
}

/** A fully attributed finding. */
export interface Finding {
  rule: string;
  title: string;
  severity: Severity;
  severityRank: number;
  file: string;
  server: string;
  location: string;
  message: string;
  evidence?: string;
  fix: string;
  rationale: string;
}

/** Counts per severity. */
export interface AuditSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

/** Result of auditing one or more config files. */
export interface AuditResult {
  files: ConfigFile[];
  findings: Finding[];
  summary: AuditSummary;
  serverCount: number;
  ruleCount: number;
}

/** IO hooks, injected so the CLI is testable without touching process globals. */
export interface AuditIo {
  readFile(path: string): string;
  exists(path: string): boolean;
}
