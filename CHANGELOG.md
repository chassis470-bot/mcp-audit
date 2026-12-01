# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-01

First release.

### Added

- CLI (`mcp-audit`) with automatic discovery of configs for Claude Desktop, Claude Code, Cursor, Windsurf, Cline, VS Code and Zed.
- Tolerant config parsing: `mcpServers`, `servers`, `context_servers`, per-project blocks, comments, trailing commas and BOM.
- 15 rules across five categories: launching code, credentials, network exposure, container escape and blast radius.
- Output as a human-readable report, JSON, or SARIF 2.1.0.
- `--fail-on` severity gate for CI; `--json`, `--sarif`, `--quiet`, `--list-rules`, `--no-color`.
- Programmatic API: `auditFiles`, `auditText`, `auditServer`, discovery helpers and the rule registry.
- 60 tests covering every rule with positive and negative cases, parser shapes and CLI exit codes.
- Composite GitHub Action for pipelines that gate on config risk.
