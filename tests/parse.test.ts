import { describe, expect, it } from "vitest";

import { parseConfig } from "../src/parse.js";

describe("parseConfig", () => {
  it("reads Claude Desktop and Cursor style configs", () => {
    const servers = parseConfig(
      JSON.stringify({
        mcpServers: {
          github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"] },
          remote: { url: "https://mcp.example.com/sse", type: "sse" },
        },
      }),
      "config.json",
    );

    expect(servers).toHaveLength(2);
    expect(servers[0]?.name).toBe("github");
    expect(servers[0]?.transport).toBe("stdio");
    expect(servers[1]?.transport).toBe("remote");
  });

  it("reads VS Code style `servers` maps", () => {
    const servers = parseConfig(
      JSON.stringify({ mcp: { servers: { fs: { command: "node", args: ["server.js"] } } } }),
      "settings.json",
    );
    expect(servers.map((entry) => entry.name)).toEqual(["fs"]);
  });

  it("reads Zed style `context_servers` maps", () => {
    const servers = parseConfig(
      JSON.stringify({ context_servers: { zed: { command: "uvx", args: ["mcp-server-git==0.6.2"] } } }),
      "settings.json",
    );
    expect(servers.map((entry) => entry.name)).toEqual(["zed"]);
  });

  it("finds per-project blocks in ~/.claude.json", () => {
    const servers = parseConfig(
      JSON.stringify({
        numStartups: 12,
        projects: {
          "/home/me/app": { mcpServers: { local: { command: "node", args: ["index.js"] } } },
          "/home/me/other": { mcpServers: { other: { command: "bun", args: ["run", "serve"] } } },
        },
      }),
      ".claude.json",
    );

    expect(servers.map((entry) => entry.name)).toEqual(["local", "other"]);
    expect(servers[0]?.location).toBe("projects./home/me/app.mcpServers.local");
  });

  it("uses serverUrl for remote transport", () => {
    const servers = parseConfig(JSON.stringify({ mcpServers: { r: { serverUrl: "https://x.dev/mcp" } } }), "c.json");
    expect(servers[0]?.transport).toBe("remote");
    expect(servers[0]?.url).toBe("https://x.dev/mcp");
  });

  it("accepts comments and trailing commas", () => {
    const text = `{
      // VS Code allows comments in settings
      "mcpServers": {
        "local": { "command": "node", "args": ["server.js"], },
      },
    }`;
    const servers = parseConfig(text, "settings.json");
    expect(servers).toHaveLength(1);
  });

  it("keeps comment-like text inside strings intact", () => {
    const servers = parseConfig(
      JSON.stringify({ mcpServers: { s: { command: "node", args: ["--url", "https://x.dev//a"] } } }),
      "c.json",
    );
    expect(servers[0]?.args[1]).toBe("https://x.dev//a");
  });

  it("ignores objects that only look like a server map", () => {
    const servers = parseConfig(JSON.stringify({ mcpServers: { comments: { note: "hi" } } }), "c.json");
    expect(servers).toEqual([]);
  });

  it("coerces env values to strings", () => {
    const servers = parseConfig(
      JSON.stringify({ mcpServers: { s: { command: "node", env: { PORT: 3000, DEBUG: true } } } }),
      "c.json",
    );
    expect(servers[0]?.env).toEqual({ PORT: "3000", DEBUG: "true" });
  });

  it("throws on documents that are not JSON", () => {
    expect(() => parseConfig("{ not json", "bad.json")).toThrow();
  });
});
