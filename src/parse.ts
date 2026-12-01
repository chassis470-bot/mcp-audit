import { parseJsonc } from "./jsonc.js";
import type { McpServer } from "./types.js";

/**
 * Keys that hold a map of server name to server config across the clients we
 * support:
 *
 * - `mcpServers`: Claude Desktop, Claude Code, Cursor, Windsurf, Cline
 * - `servers`: VS Code (`mcp.servers` or root)
 * - `context_servers`: Zed
 */
const SERVER_MAPS = new Set(["mcpServers", "servers", "context_servers"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => (typeof item === "string" ? item : String(item)));
}

function asStringRecord(value: unknown): Record<string, string> {
  if (!isPlainObject(value)) return {};
  const out: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === "string") {
      out[key] = entry;
    } else if (typeof entry === "number" || typeof entry === "boolean") {
      out[key] = String(entry);
    }
  }
  return out;
}

/** True when an object looks like a server declaration rather than a wrapper. */
function looksLikeServer(value: Record<string, unknown>): boolean {
  return (
    typeof value.command === "string" ||
    typeof value.url === "string" ||
    typeof value.serverUrl === "string" ||
    typeof value.type === "string" ||
    typeof value.transport === "string"
  );
}

function toServer(
  name: string,
  raw: Record<string, unknown>,
  location: string,
  file: string,
): McpServer {
  const url = asString(raw.url) ?? asString(raw.serverUrl);
  const command = asString(raw.command);
  const transport: McpServer["transport"] = url ? "remote" : command ? "stdio" : "unknown";

  const server: McpServer = {
    name,
    location,
    transport,
    args: asStringArray(raw.args),
    env: asStringRecord(raw.env),
    headers: asStringRecord(raw.headers),
    file,
    raw,
  };

  if (command !== undefined) server.command = command;
  if (url !== undefined) server.url = url;
  return server;
}

/**
 * Collects every server declaration in a parsed config document.
 *
 * Walks the whole tree so that the same function handles flat configs
 * (`{ mcpServers: {...} }`) and nesting such as Claude Code's per-project
 * blocks (`{ projects: { "/repo": { mcpServers: {...} } } }`).
 */
export function collectServers(
  document: unknown,
  file: string,
  path: string[] = [],
  out: McpServer[] = [],
): McpServer[] {
  if (!isPlainObject(document)) return out;

  for (const [key, value] of Object.entries(document)) {
    if (!isPlainObject(value)) continue;

    if (SERVER_MAPS.has(key)) {
      for (const [name, config] of Object.entries(value)) {
        if (!isPlainObject(config) || !looksLikeServer(config)) continue;
        out.push(toServer(name, config, [...path, key, name].join("."), file));
      }
    }

    // Keep descending so nested project scopes are found. A server config
    // itself has nothing below it worth walking, but the cost is negligible
    // and this keeps the traversal uniform.
    collectServers(value, file, [...path, key], out);
  }

  return out;
}

/** Parses config text into servers. Throws on invalid JSON/JSONC. */
export function parseConfig(text: string, file: string): McpServer[] {
  const document = parseJsonc(text);
  return collectServers(document, file);
}
