/** Shared helpers used by the rules. */

/** Basename of a command, lowercased, with a Windows launcher extension removed. */
export function commandBase(command: string): string {
  const base = command.split(/[\\/]/).pop() ?? command;
  return base.replace(/\.(exe|cmd|bat|ps1|com)$/i, "").toLowerCase();
}

/** Credential shapes worth flagging. Order matters: first match names the finding. */
const SECRET_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { label: "OpenAI API key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/ },
  { label: "GitHub fine-grained token", re: /\bgithub_pat_[A-Za-z0-9_]{20,}/ },
  { label: "GitHub token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/ },
  { label: "GitLab token", re: /\bglpat-[A-Za-z0-9_-]{16,}/ },
  { label: "AWS access key id", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Slack token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/ },
  { label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{30,}/ },
  { label: "npm token", re: /\bnpm_[A-Za-z0-9]{30,}/ },
  { label: "Stripe key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/ },
  { label: "JSON Web Token", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./ },
  { label: "private key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { label: "bearer token", re: /\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*/ },
];

/** Returns the credential type found in `value`, if any. */
export function detectSecret(value: string): string | undefined {
  for (const { label, re } of SECRET_PATTERNS) {
    if (re.test(value)) return label;
  }
  return undefined;
}

/**
 * Redacts a credential for display: enough prefix to identify the key type,
 * never enough to reconstruct it.
 */
export function maskSecret(value: string): string {
  const trimmed = value.trim();
  const prefixMatch = /^(sk-ant-|sk-|ghp_|gho_|ghs_|github_pat_|glpat-|AKIA|xox[abprs]-|AIza|npm_|eyJ)/.exec(
    trimmed,
  );
  const prefix = prefixMatch?.[1] ?? trimmed.slice(0, 2);
  return `${prefix}…(${trimmed.length} chars)`;
}

/** True when a value is an indirection to the environment rather than a literal. */
export function isEnvReference(value: string): boolean {
  const v = value.trim();
  return /^\$\{[^}]+\}$/.test(v) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v) || /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v);
}

/** True when a path grants access to an entire filesystem or home directory. */
export function isRootPath(value: string): boolean {
  const v = value.trim().replace(/^['"]|['"]$/g, "");
  if (v === "/" || v === "\\" || v === "//") return true;
  if (v === "~" || v === "~/" || v === "$HOME" || v === "${HOME}" || v === "%USERPROFILE%") return true;
  return /^[A-Za-z]:[\\/]?$/.test(v);
}

/** A single bind mount extracted from a docker-style argument list. */
export interface Mount {
  host?: string;
  container?: string;
  raw: string;
}

const VOLUME_VALUE_FLAGS = new Set(["-v", "--volume"]);
const MOUNT_VALUE_FLAGS = new Set(["--mount"]);

function splitBindSpec(spec: string): Mount {
  const driveLetter = /^[A-Za-z]:[\\/]/.test(spec);
  const start = driveLetter ? 2 : 0;
  const idx = spec.indexOf(":", start);
  if (idx < 0) return { container: spec, raw: spec };
  const host = spec.slice(0, idx);
  const rest = spec.slice(idx + 1);
  const container = rest.split(":")[0] ?? rest;
  return { host, container, raw: spec };
}

/** Extracts bind mounts from docker/podman style arguments. */
export function extractMounts(args: readonly string[]): Mount[] {
  const mounts: Mount[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] as string;
    let spec: string | undefined;

    if (VOLUME_VALUE_FLAGS.has(arg) || MOUNT_VALUE_FLAGS.has(arg)) {
      spec = args[i + 1];
      i += 1;
    } else if (arg.startsWith("--volume=")) {
      spec = arg.slice("--volume=".length);
    } else if (arg.startsWith("--mount=")) {
      spec = arg.slice("--mount=".length);
    } else if (arg.startsWith("-v") && arg.length > 2) {
      spec = arg.slice(2);
    }

    if (spec === undefined || spec.length === 0) continue;

    if (spec.includes("=") && /(?:^|,)(?:source|src|target|dst|destination|type)=/.test(spec)) {
      const parts = new Map<string, string>();
      for (const segment of spec.split(",")) {
        const eq = segment.indexOf("=");
        if (eq < 0) continue;
        parts.set(segment.slice(0, eq), segment.slice(eq + 1));
      }
      const host = parts.get("source") ?? parts.get("src");
      const container = parts.get("target") ?? parts.get("dst") ?? parts.get("destination");
      const mount: Mount = { raw: spec };
      if (host !== undefined) mount.host = host;
      if (container !== undefined) mount.container = container;
      mounts.push(mount);
      continue;
    }

    mounts.push(splitBindSpec(spec));
  }

  return mounts;
}

/** First non-flag token at or after `from`, skipping flags that take a value. */
export function firstPositional(
  args: readonly string[],
  from: number,
  valueFlags: ReadonlySet<string>,
): string | undefined {
  for (let i = from; i < args.length; i += 1) {
    const arg = args[i] as string;
    if (valueFlags.has(arg)) {
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) continue;
    return arg;
  }
  return undefined;
}
