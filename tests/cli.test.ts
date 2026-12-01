import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { run } from "../src/cli.js";
import type { CliIo } from "../src/cli.js";
import { FAKE_GITHUB_TOKEN } from "./helpers.js";

const directory = mkdtempSync(join(tmpdir(), "mcp-audit-test-"));

const risky = join(directory, "risky.json");
writeFileSync(
  risky,
  JSON.stringify({
    mcpServers: {
      github: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-github", "/tmp/data; rm -rf ~"],
        env: { GITHUB_TOKEN: FAKE_GITHUB_TOKEN },
      },
      containers: {
        command: "docker",
        args: ["run", "--privileged", "-v", "/:/host", "ghcr.io/example/server"],
      },
    },
  }),
);

const clean = join(directory, "clean.json");
writeFileSync(
  clean,
  JSON.stringify({
    mcpServers: {
      docs: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/me/src/app"],
        env: { LOG_LEVEL: "info" },
      },
    },
  }),
);

const broken = join(directory, "broken.json");
writeFileSync(broken, "{ nope");

afterAll(() => {
  rmSync(directory, { recursive: true, force: true });
});

function capture(): CliIo & { out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    isTty: false,
    cwd: directory,
    stdout: (text: string) => out.push(text),
    stderr: (text: string) => err.push(text),
  };
}

describe("run", () => {
  it("prints the version", () => {
    const io = capture();
    expect(run(["--version"], io)).toBe(0);
    expect(io.out.join("")).toMatch(/^\d+\.\d+\.\d+\n$/);
  });

  it("prints help", () => {
    const io = capture();
    expect(run(["--help"], io)).toBe(0);
    expect(io.out.join("")).toContain("Usage");
  });

  it("lists every rule", () => {
    const io = capture();
    expect(run(["--list-rules"], io)).toBe(0);
    expect(io.out.join("")).toContain("hardcoded-secret");
  });

  it("exits 1 when high severity findings are present", () => {
    const io = capture();
    expect(run([risky], io)).toBe(1);
    expect(io.out.join("")).toContain("CRITICAL");
  });

  it("exits 0 for a clean config", () => {
    const io = capture();
    expect(run([clean], io)).toBe(0);
  });

  it("honours --fail-on none", () => {
    const io = capture();
    expect(run([risky, "--fail-on", "none"], io)).toBe(0);
  });

  it("honours --fail-on critical while only medium findings exist", () => {
    const io = capture();
    expect(run([clean, "--fail-on", "critical"], io)).toBe(0);
    expect(run([risky, "--fail-on", "critical"], io)).toBe(1);
  });

  it("rejects an unknown severity", () => {
    const io = capture();
    expect(run(["--fail-on", "urgent"], io)).toBe(2);
    expect(io.err.join("")).toContain("unknown severity");
  });

  it("rejects unknown options", () => {
    const io = capture();
    expect(run(["--nope"], io)).toBe(2);
  });

  it("reports a missing path as an I/O error", () => {
    const io = capture();
    expect(run([join(directory, "does-not-exist.json")], io)).toBe(2);
    expect(io.err.join("")).toContain("cannot read");
  });

  it("still audits the remaining files when one is invalid", () => {
    const io = capture();
    const code = run([broken, risky], io);
    expect(code).toBe(1);
    expect(io.out.join("")).toContain("invalid JSON");
    expect(io.out.join("")).toContain("github");
  });

  it("never writes the raw credential to stdout", () => {
    const io = capture();
    run([risky, "--json"], io);
    const output = io.out.join("");
    expect(output).not.toContain(FAKE_GITHUB_TOKEN);
    expect(output).toContain("ghp_");
  });

  it("emits parseable JSON", () => {
    const io = capture();
    run([risky, "--json"], io);
    const parsed = JSON.parse(io.out.join("")) as {
      summary: { total: number; critical: number };
      findings: Array<{ rule: string; severity: string }>;
    };
    expect(parsed.summary.total).toBeGreaterThan(0);
    expect(parsed.summary.critical).toBeGreaterThan(0);
    expect(parsed.findings.some((finding) => finding.rule === "hardcoded-secret")).toBe(true);
  });

  it("emits SARIF 2.1.0", () => {
    const io = capture();
    run([risky, "--sarif"], io);
    const parsed = JSON.parse(io.out.join("")) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(parsed.version).toBe("2.1.0");
    expect(parsed.runs[0]?.results.length).toBeGreaterThan(0);
  });

  it("prints only the summary with --quiet", () => {
    const io = capture();
    run([risky, "--quiet"], io);
    const output = io.out.join("");
    expect(output).toMatch(/findings \(/);
    expect(output).not.toContain("CRITICAL");
  });

  it("does not use colour when stdout is not a TTY", () => {
    const io = capture();
    run([risky], io);
    expect(io.out.join("")).not.toContain("\u001b[");
  });
});
