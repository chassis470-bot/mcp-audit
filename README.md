# mcp-audit

**Static security audit for MCP server configs.** Point it at your Claude, Cursor, VS Code, Windsurf, Cline or Zed config and it flags the things that quietly hand a third-party server your shell, your keys or your whole disk.

[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)

```
$ mcp-audit

~/.config/Claude/claude_desktop_config.json
  CRITICAL github  hardcoded-secret
           env.GITHUB_PERSONAL_ACCESS_TOKEN contains a GitHub token in plaintext
           env.GITHUB_PERSONAL_ACCESS_TOKEN = ghp_…(40 chars)
           fix: Reference the value from the environment instead, e.g.
                "GITHUB_TOKEN": "${GITHUB_TOKEN}", and keep the real key in your
                shell profile, OS keychain or a secret manager.
  HIGH     github  auto-approve
           autoApprove approves every tool, including destructive ones
           autoApprove: ["*"]
           fix: Remove the auto-approve entry for tools that write, delete or
                execute anything, and require confirmation for those calls.

Summary 1 critical · 1 high (2 findings)
Rules: https://github.com/chassis470-bot/mcp-audit/blob/main/docs/rules.md
```

## Why this exists

An MCP server is a program your assistant will launch and talk to. Installing one usually means pasting a JSON snippet from a blog post, a tweet or a Discord message into a config file, and that snippet decides three things you probably did not read closely:

1. **What code runs** — `npx -y some-server` fetches whatever the registry serves that day.
2. **What it can touch** — a filesystem server rooted at `/`, a container with `--privileged`, a mount of `docker.sock`.
3. **What it knows** — API keys typed straight into `env`, tokens passed on the command line, plaintext endpoints.

None of that is visible after you paste it, and none of it is reviewed by the client. `mcp-audit` reads the config the way an attacker or a careless copy-paste would and reports the blast radius before you start your assistant.

It is a static check: **no network calls, no code execution, and findings never print the credential they found.**

## Install

Install from GitHub (the npm package will be published as `@chassis470-bot/mcp-audit`):

```bash
# run without installing
npx -y github:chassis470-bot/mcp-audit

# or install globally
npm install -g github:chassis470-bot/mcp-audit
mcp-audit --version
```

From a checkout:

```bash
git clone https://github.com/chassis470-bot/mcp-audit
cd mcp-audit
npm install
npm run build
node dist/cli.js
```

Requires Node 22 or newer. The published package has **zero runtime dependencies** — the CLI is plain Node, so auditing your MCP config does not add a dependency graph of its own to trust.

## Usage

```bash
mcp-audit                       # scan every known client config
mcp-audit ~/.claude.json        # one file
mcp-audit .                     # configs inside a project
mcp-audit .claude.json --json   # machine-readable
mcp-audit . --sarif > out.sarif # GitHub code scanning
mcp-audit . --fail-on medium    # stricter CI gate
```

With no arguments it looks in the default locations for:

| Client | Path |
| --- | --- |
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS), `%APPDATA%\Claude\claude_desktop_config.json` (Windows), `~/.config/Claude/claude_desktop_config.json` (Linux) |
| Claude Code | `~/.claude.json`, `./.mcp.json`, `~/.mcp.json` |
| Cursor | `~/.cursor/mcp.json`, `./.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Cline | VS Code `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` |
| VS Code | `.../Code/User/mcp.json` |
| Zed | `.../Zed/settings.json` |

Any JSON file with `mcpServers`, `servers` or `context_servers` works if you pass it explicitly, including Claude Code's per-project blocks inside `~/.claude.json`.

### Options

| Flag | Meaning |
| --- | --- |
| `--json` | JSON findings (server configs are never included) |
| `--sarif` | SARIF 2.1.0 for GitHub code scanning |
| `--fail-on <severity>` | Exit 1 at or above this severity: `critical`, `high` (default), `medium`, `low`, `info`, `none` |
| `--quiet` | Summary line only |
| `--list-rules` | Print the rule catalogue |
| `--no-color` | Disable ANSI colour (also honours `NO_COLOR`) |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` usage or I/O error.

## What it checks

15 rules across five categories. Full detail, examples and remediations in [docs/rules.md](docs/rules.md).

| Severity | Rule | Catches |
| --- | --- | --- |
| Critical | `shell-execution` | `curl … \| sh`, `bash -c`, `powershell -enc`, `eval`, reverse shells |
| Critical | `hardcoded-secret` | GitHub, Anthropic, OpenAI, AWS, Slack, Google, npm, Stripe, GitLab keys and JWTs in `env` |
| Critical | `secret-in-args` | Credentials passed as `--token …` or embedded in arguments |
| Critical | `credentials-in-url` | `https://user:password@host` endpoints |
| Critical | `container-privileges` | `--privileged`, `--cap-add=ALL`, host PID/IPC namespaces |
| High | `shell-metacharacters` | `;`, `&&`, `\|`, `$(…)` and backticks in arguments |
| High | `insecure-remote-transport` | `http://` / `ws://` endpoints that are not loopback |
| High | `overbroad-filesystem` | A server granted `/`, `C:\`, `~` or `$HOME` |
| High | `overbroad-mount` | `docker.sock`, `~/.ssh`, `~/.aws`, whole-disk bind mounts |
| High | `auto-approve` | `autoApprove: ["*"]` or state-changing tools allowed without confirmation |
| High | `confirmation-disabled` | `disableToolConfirmation`, `requireConfirmation: false` |
| Medium | `unpinned-package` | `npx -y server` with no version, or a floating `@latest` tag |
| Medium | `unpinned-image` | Container images with no tag or digest |
| Medium | `unauthenticated-remote` | Remote endpoints with no header, token argument or credential variable |
| Low | `mutable-local-path` | Servers that execute a local `.sh`/`.ps1` script, or one from Downloads/temp |

## In CI

Fail a pull request that introduces a risky server definition:

```yaml
name: mcp-audit
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npx -y github:chassis470-bot/mcp-audit . --fail-on high
```

Or use the bundled composite action and upload results to code scanning:

```yaml
      - uses: chassis470-bot/mcp-audit@main
        with:
          paths: .
          fail-on: high
```

```yaml
      - run: npx -y github:chassis470-bot/mcp-audit . --sarif > mcp-audit.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-audit.sarif
```

## Programmatic use

```ts
import { auditFiles, renderText, defaultRules } from "mcp-audit";

const result = auditFiles([".mcp.json"]);
console.log(renderText(result, { color: false }));

// Or run one rule set against your own server objects
const severities = result.findings.map((finding) => finding.severity);
```

Every export is typed, and `defaultRules` is an array you can filter or extend:

```ts
import { auditFiles } from "mcp-audit";

const result = auditFiles([".mcp.json"], {
  rules: defaultRules.filter((rule) => rule.id !== "unauthenticated-remote"),
});
```

## Limits, stated plainly

- **It is a linter, not a sandbox.** It reads configuration. It does not inspect package contents, verify signatures, or prove a server is safe.
- **Heuristics have false positives.** A public remote endpoint legitimately has no credential; a script path may be intentional. Every rule explains itself and `--fail-on` lets you gate only what you care about.
- **It cannot see what the server does at runtime.** Tool schemas, prompt-injection behaviour and data exfiltration are out of scope.
- **New client formats need new parsing.** If a client invents another config key, open an issue — the parser is one small file.

## Contributing

Rule proposals are the most useful contribution: open an issue with the config snippet that should be flagged, why it is dangerous, and the fix. See [CONTRIBUTING.md](CONTRIBUTING.md) for the layout, test conventions and how to run everything locally.

Security issues in this tool itself: please read [SECURITY.md](SECURITY.md) before opening a public issue.

## License

MIT © Alistair
