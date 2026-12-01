# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability in `mcp-audit` itself.

Report it privately through GitHub's [private vulnerability reporting](https://github.com/chassis470-bot/mcp-audit/security/advisories/new), including a minimal config that triggers the problem and the version you ran. You can expect an initial reply within a week.

## Scope

In scope:

- A finding that prints a credential, token or key in plaintext (masking failure).
- A config that causes the tool to read, execute or send something it should not.
- A crash or hang on untrusted config input (JSON bombs, deep nesting, huge files).
- A rule that can be trivially bypassed to make a dangerous server look safe.

Out of scope:

- False positives and false negatives of individual rules. These are linter behaviour, not vulnerabilities — open a regular issue with the snippet.
- The safety of the MCP servers themselves. `mcp-audit` does not run them and cannot make them safe.

## Design commitments

These are promises the code is expected to keep, and regressions are security bugs:

1. **No network access.** No rule, parser or reporter opens a socket.
2. **No execution.** Config values are never passed to a shell, `eval` or a subprocess.
3. **No raw secrets in output.** Evidence is masked at the point it is produced.
4. **No dependencies.** Nothing is installed at run time, so the audit itself adds no supply-chain surface.
