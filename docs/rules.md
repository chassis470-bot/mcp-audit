# Rules

Every rule has a stable id, a default severity and a remediation. Ids are used in terminal output, JSON, SARIF and as anchors on this page.

`--fail-on <severity>` decides which of these fail a build; the default is `high`, so `critical` and `high` findings fail and `medium` and below are reported only.

| Severity | Rules |
| --- | --- |
| Critical | `shell-execution`, `hardcoded-secret`, `secret-in-args`, `credentials-in-url`, `container-privileges` |
| High | `shell-metacharacters`, `insecure-remote-transport`, `overbroad-filesystem`, `overbroad-mount`, `auto-approve`, `confirmation-disabled` |
| Medium | `unpinned-package`, `unpinned-image`, `unauthenticated-remote` |
| Low | `mutable-local-path` |

---

## shell-execution

**Critical.** The server command downloads or constructs the code it runs.

Triggers on `| sh`, `| bash`, `curl … | …`, `wget … | …`, `sh -c`, `bash -c`, `cmd /c`, `powershell -Command/-EncodedCommand`, `iex`, `Invoke-Expression`, `osascript`, `eval`, and `nc -e` style reverse shells.

```json
{ "command": "sh", "args": ["-c", "curl -fsSL https://example.com/install.sh | sh"] }
```

You cannot review what this runs: the script is fetched at start-up and can change at any time. Install the server as a pinned package or image and invoke it directly.

```json
{ "command": "npx", "args": ["-y", "@example/mcp-server@1.4.2"] }
```

## hardcoded-secret

**Critical.** A credential is typed into the config instead of referenced.

Detects Anthropic (`sk-ant-`), OpenAI (`sk-`), GitHub (`ghp_`, `gho_`, `github_pat_`), GitLab (`glpat-`), AWS (`AKIA`), Slack (`xox[abprs]-`), Google (`AIza`), npm (`npm_`), Stripe (`sk_live_`/`rk_live_`), JWTs, bearer tokens and PEM private keys in `env`. Values that are environment references (`${VAR}`, `$VAR`, `%VAR%`) are ignored.

```json
{ "env": { "GITHUB_TOKEN": "ghp_example…" } }        // flagged
{ "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" } }     // fine
```

Config files get pasted into issues, synced to dotfiles repos and screenshotted. Evidence is masked in output; the config still holds the real key, so **rotate anything this rule reports.**

## secret-in-args

**High.** A credential is passed on the command line, either as `--token VALUE`, `--token=VALUE`, or inside an argument.

Command lines are readable by every process on the machine (`ps`, Activity Monitor, `/proc`) and are often written to client logs. Pass credentials through `env` instead.

## credentials-in-url

**Critical.** The endpoint embeds a username and password: `https://user:pass@host/sse`.

URLs end up in proxy logs, error messages and crash reports. Move the credential to an `Authorization` header sourced from an env reference, and rotate what was exposed.

## container-privileges

**Critical.** A container is started with `--privileged`, `--cap-add=ALL`, `--cap-add=SYS_ADMIN`, `--pid=host` or `--ipc=host`.

These give the process host-level reach; from there a container escape is a known technique rather than a hypothetical. `--net=host` and `--userns=host` are reported as high. Grant the single capability the server needs, or run it as a normal process.

## shell-metacharacters

**High.** An argument contains `;`, `&&`, `||`, `|`, `$(…)` or a backtick.

Some clients re-quote argv into a shell command before spawning, and on Windows the process is launched through `cmd.exe`. In that path a `;` or `&&` inside a data argument becomes a second command. URLs are excluded to avoid noise on query strings.

## insecure-remote-transport

**High.** A remote server uses `http://` or `ws://` and is not on loopback.

Prompts, tool results and any token the server holds cross the network in clear text and can be modified in transit. Use `https://` or `wss://`; keep genuinely local servers on `127.0.0.1`.

## overbroad-filesystem

**High.** A stdio server is given `/`, `C:\`, `~`, `$HOME` or `%USERPROFILE%` as an allowed directory.

A filesystem server scoped that way can read SSH keys, browser session stores and cloud credentials anywhere on the machine — and a prompt injection can ask it to. Scope it to the project.

```json
{ "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"] }              // flagged
{ "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/me/src/app"] } // fine
```

## overbroad-mount

**High**, critical for the socket and credential directories. A container bind-mounts a sensitive host path.

Reported: `/var/run/docker.sock` (critical — container escape), `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube` (critical), whole-disk mounts `/`, `C:\`, `~` (high).

Mount the project directory, read-only where possible: `-v /home/me/src/app:/work:ro`.

## auto-approve

**High.** `autoApprove`, `autoApproveTools`, `alwaysAllow`, `alwaysAllowTools`, `autoApprovedTools` or `trustedTools` includes `*` or a tool whose name suggests it writes, deletes or executes.

Auto-approval removes the confirmation step, which is the main defence against prompt injection turning a read-through into a write or a shell command. Allowlist read-only tools only.

## confirmation-disabled

**High.** `disableToolConfirmation`, `disableConfirmation`, `skipConfirmation` or `allowWithoutConfirmation` is `true`, or `requireConfirmation` is `false`.

This turns confirmation off for every tool the server exposes, including destructive ones.

## unpinned-package

**Medium.** `npx`, `bunx`, `uvx`, `pipx`, `pnpm dlx`, `yarn dlx` or `npm exec` resolves a package with no version, or with a floating tag such as `@latest`, `@next` or `@beta`.

The registry decides what runs each time the client starts, so a compromised or yanked release reaches you with no config change. Pin an exact version and bump it deliberately.

```json
{ "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] }          // flagged
{ "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@0.6.2"] }    // fine
{ "command": "uvx", "args": ["mcp-server-git==0.6.2"] }                              // fine
```

## unpinned-image

**Medium.** A `docker`/`podman`/`nerdctl run` image has no tag, or uses `latest`.

Without a digest the audited image is not necessarily the one that starts. Pin `image@sha256:…` or an immutable version tag.

## unauthenticated-remote

**Medium.** A remote endpoint has no `Authorization`/`X-API-Key` header, no credential in the URL, no credential-shaped env variable and no token argument.

Fine for a public read-only endpoint; wrong for anything that acts on your behalf, because the URL becomes the only secret. If the endpoint is intentionally public, ignore this finding.

## mutable-local-path

**Low**, medium inside Downloads or temp. The server command is a script file (`.sh`, `.ps1`, `.bat`, `py`, …) or a relative path.

A file on disk can be edited by anything with write access to that folder, and files in `Downloads` or `Temp` are routinely replaced by browser downloads. Ship the server as a package or container, or keep the script in the repository.
