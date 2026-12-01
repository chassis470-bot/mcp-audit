import type { McpServer } from "../src/types.js";

/** Builds a server with sensible defaults so each test states only what matters. */
export function server(overrides: Partial<McpServer> = {}): McpServer {
  const base: McpServer = {
    name: "test",
    location: "mcpServers.test",
    transport: "stdio",
    args: [],
    env: {},
    headers: {},
    file: "/tmp/config.json",
    raw: {},
  };
  return { ...base, ...overrides };
}

/** A GitHub-looking token, valid enough for the credential patterns. */
export const FAKE_GITHUB_TOKEN = `ghp_${"a1B2c3D4e5F6g7H8i9J0".repeat(2)}`;
