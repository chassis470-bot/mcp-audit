#!/usr/bin/env node
import { homedir } from "node:os";
import { relative, resolve, sep } from "node:path";
import process from "node:process";

import { auditFiles, findingsAtOrAbove } from "./audit.js";
import { discoverConfigs, expandTarget } from "./discover.js";
import { renderJson, renderRules, renderSarif, renderText } from "./report.js";
import { defaultRules } from "./rules/index.js";
import type { Severity } from "./types.js";
import { VERSION } from "./version.js";

const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

const USAGE = `mcp-audit ${VERSION} — static security audit for MCP server configs

Usage
  mcp-audit [options] [paths...]

  With no paths, every known client config is scanned: Claude Desktop,
  Claude Code, Cursor, Windsurf, Cline, VS Code and Zed. Pass a directory
  to scan the configs inside it, or a file to scan that file.

Options
  --json                machine-readable findings
  --sarif               SARIF 2.1.0 for GitHub code scanning
  --fail-on <severity>  exit 1 at or above this severity (default: high, "none" disables)
  --quiet               print the summary only
  --list-rules          print the rule catalogue
  --no-color            disable ANSI colour
  -h, --help            show this help
  -v, --version         print the version

Exit codes
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage or I/O error

Examples
  mcp-audit
  mcp-audit ~/.claude.json
  mcp-audit . --fail-on medium
  mcp-audit --sarif > mcp-audit.sarif`;

/** Output hooks, injected so tests can capture the CLI without process globals. */
export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  isTty: boolean;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
}

interface ParsedArgs {
  paths: string[];
  json: boolean;
  sarif: boolean;
  quiet: boolean;
  noColor: boolean;
  listRules: boolean;
  help: boolean;
  version: boolean;
  failOn: Severity | "none";
  error?: string;
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const parsed: ParsedArgs = {
    paths: [],
    json: false,
    sarif: false,
    quiet: false,
    noColor: false,
    listRules: false,
    help: false,
    version: false,
    failOn: "high",
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;

    if (arg === "--json") parsed.json = true;
    else if (arg === "--sarif") parsed.sarif = true;
    else if (arg === "--quiet") parsed.quiet = true;
    else if (arg === "--no-color") parsed.noColor = true;
    else if (arg === "--list-rules") parsed.listRules = true;
    else if (arg === "--help" || arg === "-h") parsed.help = true;
    else if (arg === "--version" || arg === "-v") parsed.version = true;
    else if (arg === "--fail-on") {
      const value = argv[i + 1];
      if (value === undefined) {
        parsed.error = "--fail-on needs a severity: critical, high, medium, low, info or none";
        continue;
      }
      i += 1;
      if (value === "none") parsed.failOn = "none";
      else if (SEVERITIES.includes(value as Severity)) parsed.failOn = value as Severity;
      else parsed.error = `unknown severity "${value}"`;
    } else if (arg.startsWith("-") && arg !== "-") {
      parsed.error = `unknown option "${arg}"`;
    } else {
      parsed.paths.push(arg);
    }
  }

  return parsed;
}

/** Shortens a path for display: relative for project files, ~ for the home directory. */
export function displayPath(path: string, cwd: string): string {
  const absolute = resolve(path);
  const current = resolve(cwd);

  if (absolute === current) return ".";
  if (absolute.startsWith(current + sep)) return relative(current, absolute);

  const home = homedir();
  if (absolute === home) return "~";
  if (absolute.startsWith(home + sep)) return `~${absolute.slice(home.length)}`;

  return path;
}

/** Runs the CLI and returns the process exit code. */
export function run(argv: readonly string[], io: CliIo): number {
  const args = parseArgs(argv);

  if (args.error !== undefined) {
    io.stderr(`mcp-audit: ${args.error}\n`);
    io.stderr("Run mcp-audit --help for usage.\n");
    return 2;
  }

  if (args.help) {
    io.stdout(`${USAGE}\n`);
    return 0;
  }

  if (args.version) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }

  if (args.listRules) {
    io.stdout(`${renderRules(defaultRules)}\n`);
    return 0;
  }

  const cwd = io.cwd ?? process.cwd();
  const targets: string[] = [];

  if (args.paths.length === 0) {
    targets.push(...discoverConfigs({ cwd }));
    if (targets.length === 0) {
      io.stdout("No MCP config files found in the usual locations.\n");
      io.stdout("Pass a config path explicitly, for example: mcp-audit ./mcp.json\n");
      return 0;
    }
  } else {
    let problems = 0;
    for (const path of args.paths) {
      const expanded = expandTarget(path);
      if (expanded.error !== undefined) {
        io.stderr(`mcp-audit: ${expanded.error}\n`);
        problems += 1;
        continue;
      }
      targets.push(...expanded.files);
    }
    if (targets.length === 0 && problems > 0) return 2;
  }

  const result = auditFiles([...new Set(targets)]);

  const env = io.env ?? process.env;
  const color = !args.noColor && env.NO_COLOR === undefined && io.isTty;

  if (args.json) {
    io.stdout(`${renderJson(result)}\n`);
  } else if (args.sarif) {
    io.stdout(`${renderSarif(result)}\n`);
  } else if (args.quiet) {
    const { critical, high, medium, low, info, total } = result.summary;
    io.stdout(`${total} findings (${critical} critical, ${high} high, ${medium} medium, ${low} low, ${info} info)\n`);
  } else {
    io.stdout(`${renderText(result, { color, display: (path) => displayPath(path, cwd) })}\n`);
  }

  if (args.failOn === "none") return 0;
  return findingsAtOrAbove(result.findings, args.failOn).length > 0 ? 1 : 0;
}

const invokedDirectly =
  process.argv[1] !== undefined && /cli\.(?:js|ts)$/.test(process.argv[1]);

if (invokedDirectly) {
  const code = run(process.argv.slice(2), {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    isTty: process.stdout.isTTY === true,
  });
  process.exitCode = code;
}
