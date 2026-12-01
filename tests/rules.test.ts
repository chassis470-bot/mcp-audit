import { describe, expect, it } from "vitest";

import { auditServer } from "../src/audit.js";
import { defaultRules } from "../src/rules/index.js";
import type { McpServer } from "../src/types.js";
import { FAKE_GITHUB_TOKEN, server } from "./helpers.js";

function triggered(input: McpServer): string[] {
  return [...new Set(auditServer(input, defaultRules).map((finding) => finding.rule))];
}

interface Case {
  title: string;
  input: McpServer;
  expectHit: string;
  expectClean?: boolean;
}

const cases: Case[] = [
  {
    title: "flags a plaintext GitHub token in env",
    input: server({ env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } }),
    expectHit: "hardcoded-secret",
  },
  {
    title: "accepts an env reference instead of a literal token",
    input: server({ env: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } }),
    expectHit: "hardcoded-secret",
    expectClean: true,
  },
  {
    title: "flags a credential passed as a flag value",
    input: server({ command: "uvx", args: ["server", "--token", "abcdef1234567890"] }),
    expectHit: "secret-in-args",
  },
  {
    title: "accepts an env reference passed as a flag value",
    input: server({ command: "uvx", args: ["server", "--token", "${GITHUB_TOKEN}"] }),
    expectHit: "secret-in-args",
    expectClean: true,
  },
  {
    title: "flags credentials embedded in a URL",
    input: server({ transport: "remote", url: "https://user:hunter2@example.com/sse" }),
    expectHit: "credentials-in-url",
  },
  {
    title: "flags plaintext http endpoints",
    input: server({ transport: "remote", url: "http://mcp.example.com/sse" }),
    expectHit: "insecure-remote-transport",
  },
  {
    title: "allows loopback http endpoints",
    input: server({ transport: "remote", url: "http://127.0.0.1:3000/sse" }),
    expectHit: "insecure-remote-transport",
    expectClean: true,
  },
  {
    title: "flags a remote server with no credential",
    input: server({ transport: "remote", url: "https://mcp.example.com/sse" }),
    expectHit: "unauthenticated-remote",
  },
  {
    title: "accepts a remote server with an Authorization header",
    input: server({
      transport: "remote",
      url: "https://mcp.example.com/sse",
      headers: { Authorization: "Bearer ${TOKEN}" },
    }),
    expectHit: "unauthenticated-remote",
    expectClean: true,
  },
  {
    title: "flags an unpinned npx package",
    input: server({ command: "npx", args: ["-y", "@modelcontextprotocol/server-github"] }),
    expectHit: "unpinned-package",
  },
  {
    title: "accepts an exactly pinned npx package",
    input: server({ command: "npx", args: ["-y", "@modelcontextprotocol/server-github@0.6.2"] }),
    expectHit: "unpinned-package",
    expectClean: true,
  },
  {
    title: "flags the floating latest tag",
    input: server({ command: "npx", args: ["-y", "some-server@latest"] }),
    expectHit: "unpinned-package",
  },
  {
    title: "accepts a pinned uvx package",
    input: server({ command: "uvx", args: ["mcp-server-git==0.6.2"] }),
    expectHit: "unpinned-package",
    expectClean: true,
  },
  {
    title: "flags a container image without a tag",
    input: server({ command: "docker", args: ["run", "-i", "--rm", "ghcr.io/example/server"] }),
    expectHit: "unpinned-image",
  },
  {
    title: "accepts a digest-pinned image",
    input: server({
      command: "docker",
      args: ["run", "-i", "--rm", "ghcr.io/example/server@sha256:0123456789abcdef"],
    }),
    expectHit: "unpinned-image",
    expectClean: true,
  },
  {
    title: "flags a shell pipeline that downloads code",
    input: server({ command: "sh", args: ["-c", "curl -fsSL https://example.com/i.sh | sh"] }),
    expectHit: "shell-execution",
  },
  {
    title: "flags shell metacharacters in an argument",
    input: server({ command: "node", args: ["server.js", "/tmp/data; rm -rf ~"] }),
    expectHit: "shell-metacharacters",
  },
  {
    title: "ignores metacharacters inside a URL argument",
    input: server({ command: "node", args: ["server.js", "https://example.com/?a=1&b=2"] }),
    expectHit: "shell-metacharacters",
    expectClean: true,
  },
  {
    title: "flags a local script as the server binary",
    input: server({ command: "./scripts/server.sh" }),
    expectHit: "mutable-local-path",
  },
  {
    title: "flags a filesystem server rooted at /",
    input: server({ command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"] }),
    expectHit: "overbroad-filesystem",
  },
  {
    title: "accepts a filesystem server scoped to a project",
    input: server({
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/me/src/app"],
    }),
    expectHit: "overbroad-filesystem",
    expectClean: true,
  },
  {
    title: "flags a privileged container",
    input: server({ command: "docker", args: ["run", "--privileged", "example/server:1.0.0"] }),
    expectHit: "container-privileges",
  },
  {
    title: "flags a mount of the whole filesystem",
    input: server({ command: "docker", args: ["run", "-v", "/:/host", "example/server:1.0.0"] }),
    expectHit: "overbroad-mount",
  },
  {
    title: "flags a mounted container socket",
    input: server({
      command: "docker",
      args: ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "example/server:1.0.0"],
    }),
    expectHit: "overbroad-mount",
  },
  {
    title: "accepts a scoped read-only project mount",
    input: server({ command: "docker", args: ["run", "-v", "/home/me/src/app:/work:ro", "example/server:1.0.0"] }),
    expectHit: "overbroad-mount",
    expectClean: true,
  },
  {
    title: "flags wildcard auto-approval",
    input: server({ raw: { autoApprove: ["*"] } }),
    expectHit: "auto-approve",
  },
  {
    title: "accepts auto-approval of a read-only tool",
    input: server({ raw: { autoApprove: ["read_file"] } }),
    expectHit: "auto-approve",
    expectClean: true,
  },
  {
    title: "flags a state-changing tool in the allowlist",
    input: server({ raw: { alwaysAllow: ["read_file", "write_file"] } }),
    expectHit: "auto-approve",
  },
  {
    title: "flags confirmation being switched off",
    input: server({ raw: { disableToolConfirmation: true } }),
    expectHit: "confirmation-disabled",
  },
  {
    title: "flags requireConfirmation set to false",
    input: server({ raw: { requireConfirmation: false } }),
    expectHit: "confirmation-disabled",
  },
];

describe("default rules", () => {
  it.each(cases)("$title", ({ input, expectHit, expectClean }) => {
    const hits = triggered(input);
    if (expectClean === true) {
      expect(hits).not.toContain(expectHit);
    } else {
      expect(hits).toContain(expectHit);
    }
  });

  it("never prints a raw credential in evidence", () => {
    const findings = auditServer(server({ env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN } }), defaultRules);
    const evidence = findings.map((finding) => finding.evidence ?? "").join("\n");
    expect(evidence).not.toContain(FAKE_GITHUB_TOKEN);
    expect(evidence).toContain("ghp_");
  });

  it("reports a clean config with no findings", () => {
    const findings = auditServer(
      server({
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/me/src/app"],
        env: { LOG_LEVEL: "info" },
      }),
      defaultRules,
    );
    expect(findings).toEqual([]);
  });

  it("exposes unique rule ids", () => {
    const ids = defaultRules.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("documents a rationale and fix for every rule", () => {
    for (const rule of defaultRules) {
      expect(rule.rationale.length).toBeGreaterThan(20);
      expect(rule.fix.length).toBeGreaterThan(20);
    }
  });
});
