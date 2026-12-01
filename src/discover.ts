import { existsSync, statSync } from "node:fs";
import { homedir, platform as currentPlatform } from "node:os";
import { join } from "node:path";

/** Environment and platform inputs, injectable for tests. */
export interface DiscoverOptions {
  home?: string;
  cwd?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}

/** Config file names recognised inside a directory the user passes explicitly. */
export const KNOWN_FILE_NAMES = [
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
  "cline_mcp_settings.json",
  "mcp_config.json",
] as const;

/** Relative paths checked inside a project directory. */
const KNOWN_SUBDIRECTORIES = [join(".cursor", "mcp.json"), join(".vscode", "mcp.json")] as const;

function appData(env: NodeJS.ProcessEnv): string {
  return env.APPDATA ?? join(env.USERPROFILE ?? "", "AppData", "Roaming");
}

function xdgConfig(env: NodeJS.ProcessEnv, home: string): string {
  return env.XDG_CONFIG_HOME ?? join(home, ".config");
}

/**
 * Every config path this tool knows about. Paths are returned whether or not
 * they exist, so callers can report "looked here" diagnostics.
 */
export function candidatePaths(options: DiscoverOptions = {}): string[] {
  const env = options.env ?? process.env;
  const home = options.home ?? homedir();
  const cwd = options.cwd ?? process.cwd();
  const os = options.platform ?? currentPlatform();
  const configDir = xdgConfig(env, home);

  const paths: string[] = [];

  // Claude Desktop
  if (os === "darwin") {
    paths.push(join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
  } else if (os === "win32") {
    paths.push(join(appData(env), "Claude", "claude_desktop_config.json"));
  } else {
    paths.push(join(configDir, "Claude", "claude_desktop_config.json"));
  }

  // Claude Code
  paths.push(join(home, ".claude.json"), join(cwd, ".mcp.json"), join(home, ".mcp.json"));

  // Cursor
  paths.push(join(home, ".cursor", "mcp.json"), join(cwd, ".cursor", "mcp.json"));

  // Windsurf
  paths.push(join(home, ".codeium", "windsurf", "mcp_config.json"));

  // VS Code and the Cline extension
  const vscodeUser =
    os === "darwin"
      ? join(home, "Library", "Application Support", "Code", "User")
      : os === "win32"
        ? join(appData(env), "Code", "User")
        : join(configDir, "Code", "User");
  paths.push(
    join(vscodeUser, "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
    join(vscodeUser, "mcp.json"),
  );

  // Zed
  const zedSettings =
    os === "darwin"
      ? join(home, "Library", "Application Support", "Zed", "settings.json")
      : os === "win32"
        ? join(appData(env), "Zed", "settings.json")
        : join(configDir, "zed", "settings.json");
  paths.push(zedSettings);

  return paths;
}

/** Existing config files from the known locations, de-duplicated. */
export function discoverConfigs(options: DiscoverOptions = {}): string[] {
  const seen = new Set<string>();
  const found: string[] = [];
  for (const path of candidatePaths(options)) {
    if (seen.has(path) || !existsSync(path)) continue;
    seen.add(path);
    found.push(path);
  }
  return found;
}

/** Expands one CLI argument into the config files it refers to. */
export function expandTarget(target: string): { files: string[]; error?: string } {
  let isDirectory: boolean;
  try {
    isDirectory = statSync(target).isDirectory();
  } catch (error) {
    return { files: [], error: `cannot read ${target}: ${error instanceof Error ? error.message : String(error)}` };
  }

  if (!isDirectory) {
    if (!/\.jsonc?$/i.test(target)) {
      return { files: [], error: `${target} is not a JSON config file` };
    }
    return { files: [target] };
  }

  const files: string[] = [];
  for (const relative of [...KNOWN_FILE_NAMES, ...KNOWN_SUBDIRECTORIES]) {
    const path = join(target, relative);
    if (existsSync(path)) files.push(path);
  }

  if (files.length === 0) {
    return { files: [], error: `no MCP config found in ${target}` };
  }

  return { files: [...new Set(files)] };
}
