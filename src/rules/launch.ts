import type { McpServer, Rule, RuleHit } from "../types.js";
import { commandBase, firstPositional, isRootPath } from "./helpers.js";

/** Launchers that resolve a package by name at start-up. */
const PACKAGE_LAUNCHERS = new Set(["npx", "bunx", "uvx", "pipx", "pnpm", "yarn", "npm"]);

/** Subcommands that mean "run this package" rather than "operate on a project". */
const RUN_SUBCOMMANDS = new Set(["dlx", "exec", "x", "run", "tool"]);

/** Flags that consume the next token, so it is not the package name. */
const VALUE_FLAGS = new Set([
  "-p",
  "--package",
  "-c",
  "--call",
  "--shell",
  "--registry",
  "--cache",
  "--node-options",
  "--prefix",
  "--from",
  "--with",
  "--index-url",
  "--python",
  "--spec",
]);

const FLOATING_TAGS = new Set(["latest", "next", "beta", "canary", "nightly", "stable", "*", ""]);

/** Returns the tag/version part of a package spec, if the spec pins one. */
function pinnedVersion(spec: string): string | undefined {
  const eq = spec.indexOf("==");
  if (eq > 0) return spec.slice(eq + 2) || undefined;

  const at = spec.lastIndexOf("@");
  if (at <= 0) return undefined;
  return spec.slice(at + 1) || undefined;
}

function launchedPackage(server: McpServer): string | undefined {
  const base = commandBase(server.command ?? "");
  if (!PACKAGE_LAUNCHERS.has(base)) return undefined;

  const args = server.args;
  let start = 0;
  while (start < args.length) {
    const token = (args[start] as string).toLowerCase();
    if (RUN_SUBCOMMANDS.has(token)) {
      start += 1;
      continue;
    }
    break;
  }

  const spec = firstPositional(args, start, VALUE_FLAGS);
  if (spec === undefined || spec.includes("://")) return undefined;
  return spec;
}

export const unpinnedPackage: Rule = {
  id: "unpinned-package",
  title: "Package resolved at every start-up",
  severity: "medium",
  rationale:
    "An unpinned npx/uvx/pipx package runs whatever the registry serves that day, so a compromised or yanked release reaches your machine without any config change.",
  fix: "Pin an exact version (npx -y @scope/server@1.4.2, uvx server==1.4.2) and bump it deliberately, ideally after reviewing the diff.",
  check(server) {
    const spec = launchedPackage(server);
    if (spec === undefined) return [];

    const version = pinnedVersion(spec);
    if (version !== undefined && !FLOATING_TAGS.has(version)) return [];

    const detail = version === undefined ? "no version pinned" : `floating tag "${version}"`;
    return [
      {
        message: `${spec} is fetched from the registry on each launch (${detail})`,
        evidence: `command: ${server.command ?? ""} ${server.args.join(" ")}`.trim(),
      },
    ];
  },
};

const SHELL_PATTERNS: ReadonlyArray<{ re: RegExp; label: string }> = [
  { re: /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/, label: "pipes a response into a shell" },
  { re: /\b(?:curl|wget)\b[^|]*\|\s*\S+/, label: "downloads remote code and executes it" },
  { re: /\b(?:ba|z|k|da)?sh\s+-c\b/, label: "runs an inline shell command" },
  { re: /\bcmd(?:\.exe)?\s+\/c\b/i, label: "runs an inline cmd.exe command" },
  { re: /\b(?:powershell|pwsh)(?:\.exe)?\b.*\s-(?:c|command|enc|encodedcommand)\b/i, label: "runs an inline PowerShell command" },
  { re: /\b(?:iex|invoke-expression)\b/i, label: "evaluates downloaded PowerShell" },
  { re: /\bosascript\b/, label: "runs AppleScript" },
  { re: /\beval\s+/, label: "evaluates a constructed command" },
  { re: /\bnc\b\s+-\w*e/, label: "can spawn a reverse shell" },
];

export const shellExecution: Rule = {
  id: "shell-execution",
  title: "Server command builds a shell pipeline",
  severity: "critical",
  rationale:
    "The MCP server binary is the one thing you explicitly trust; a command that downloads and executes code has no pinned artifact to review and can change after your audit.",
  fix: "Install the server as a pinned package or a pinned container image and invoke the binary directly, with no shell in between.",
  check(server) {
    if (server.command === undefined) return [];

    const parts = [server.command, ...server.args];
    const hits: RuleHit[] = [];
    const seen = new Set<string>();

    for (const part of parts) {
      for (const { re, label } of SHELL_PATTERNS) {
        if (seen.has(label) || !re.test(part)) continue;
        seen.add(label);
        hits.push({ message: `command ${label}`, evidence: part });
      }
    }

    return hits;
  },
};

/**
 * Shell metacharacters are not passed literally by every client: Windows
 * clients go through cmd.exe, and several wrappers re-join argv into a string.
 */
const METACHARACTER = /(?:;|&&|\|\||\$\(|`|\|)/;

export const shellMetacharacters: Rule = {
  id: "shell-metacharacters",
  title: "Shell metacharacters in arguments",
  severity: "high",
  rationale:
    "Arguments are re-quoted into a shell command by some clients; on Windows a single `;` or `&&` turns a data argument into a second command.",
  fix: "Pass the value as a dedicated flag or env variable, or escape it for the platform, and prefer servers that take structured config instead of free-form strings.",
  check(server) {
    const hits: RuleHit[] = [];
    for (const arg of server.args) {
      if (arg.startsWith("http://") || arg.startsWith("https://")) continue;
      if (!METACHARACTER.test(arg)) continue;
      hits.push({ message: "argument contains shell metacharacters", evidence: arg });
    }
    return hits;
  },
};

const CONTAINER_CLIS = new Set(["docker", "podman", "nerdctl"]);

const CONTAINER_VALUE_FLAGS = new Set([
  "-v",
  "--volume",
  "-e",
  "--env",
  "--env-file",
  "-p",
  "--publish",
  "--name",
  "--network",
  "--net",
  "--mount",
  "--cap-add",
  "--cap-drop",
  "--user",
  "-u",
  "--workdir",
  "-w",
  "--entrypoint",
  "--label",
  "-l",
  "--restart",
  "--memory",
  "--cpus",
  "--platform",
  "--pull",
  "--ulimit",
  "--security-opt",
  "--add-host",
  "--hostname",
  "-h",
  "--log-driver",
  "--log-opt",
  "--device",
  "--dns",
  "--ipc",
  "--pid",
  "--userns",
  "--tmpfs",
  "--stop-signal",
  "--stop-timeout",
  "--group-add",
  "--link",
  "--expose",
]);

function containerImage(server: McpServer): string | undefined {
  const base = commandBase(server.command ?? "");
  if (!CONTAINER_CLIS.has(base)) return undefined;

  const runIndex = server.args.findIndex((arg) => /^(?:run|create)$/i.test(arg));
  if (runIndex < 0) return undefined;

  return firstPositional(server.args, runIndex + 1, CONTAINER_VALUE_FLAGS);
}

export const unpinnedImage: Rule = {
  id: "unpinned-image",
  title: "Container image is not pinned",
  severity: "medium",
  rationale:
    "Without a tag or digest the container runtime resolves `latest` again on every launch, so the code you audited is not necessarily the code that runs.",
  fix: "Pin the image by digest (image@sha256:…) or at least an immutable version tag, and update it deliberately.",
  check(server) {
    const image = containerImage(server);
    if (image === undefined || image.includes("@sha256:")) return [];

    const lastSegment = image.split("/").pop() ?? image;
    const hasTag = lastSegment.includes(":");
    const tag = hasTag ? (lastSegment.split(":").pop() ?? "") : "";

    if (hasTag && !FLOATING_TAGS.has(tag.toLowerCase())) return [];

    return [
      {
        message: hasTag ? `image ${image} uses the floating tag "${tag}"` : `image ${image} has no tag or digest`,
        evidence: image,
      },
    ];
  },
};

const SCRIPT_EXTENSION = /\.(?:ps1|bat|cmd|sh|bash|zsh|py|rb|pl)$/i;
const MUTABLE_DIRECTORY = /(?:^|[\\/])(?:Downloads|Temp|tmp|Desktop|AppData[\\/]Local[\\/]Temp)(?:[\\/]|$)/i;

export const mutableLocalPath: Rule = {
  id: "mutable-local-path",
  title: "Server runs a local script file",
  severity: "low",
  rationale:
    "A script on disk can be edited by anything with write access to that folder, and files in Downloads or temp directories are often replaced.",
  fix: "Install the server as a package or container, or keep the script in the repo and pin it by hash in CI.",
  check(server) {
    const command = server.command ?? "";
    if (command.length === 0) return [];

    const isRelative = command.startsWith("./") || command.startsWith("../") || command.startsWith(".\\") || command.startsWith("..\\");
    const isScript = SCRIPT_EXTENSION.test(command);
    if (!isRelative && !isScript) return [];

    const inMutableDirectory = MUTABLE_DIRECTORY.test(command);
    const hit: RuleHit = {
      message: inMutableDirectory
        ? "server executes a script from a downloads or temp directory"
        : "server executes a script file rather than an installed binary",
      evidence: command,
      ...(inMutableDirectory ? { severity: "medium" as const } : {}),
    };
    return [hit];
  },
};

/** Filesystem roots handed to a stdio server (e.g. the official filesystem server). */
export const overbroadFilesystem: Rule = {
  id: "overbroad-filesystem",
  title: "Server granted the whole filesystem",
  severity: "high",
  rationale:
    "A filesystem server pointed at / or C:\\ can read every SSH key, browser cookie and credential file on the machine, and an injected prompt can exfiltrate them.",
  fix: "Scope the server to the specific project directory it needs, e.g. /Users/you/src/my-app, and grant additional paths one at a time.",
  check(server) {
    const hits: RuleHit[] = [];
    for (const arg of server.args) {
      if (!isRootPath(arg)) continue;
      hits.push({ message: `argument grants access to ${arg.trim()}`, evidence: arg });
    }
    return hits;
  },
};
