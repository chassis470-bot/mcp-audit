import type { Rule, RuleHit } from "../types.js";
import { detectSecret, isEnvReference, maskSecret } from "./helpers.js";

/** Credentials typed directly into a config file. */
export const hardcodedSecret: Rule = {
  id: "hardcoded-secret",
  title: "Credential hardcoded in config",
  severity: "critical",
  rationale:
    "MCP config files are copied between machines, pasted into issues and synced to dotfiles repos, so a literal key is one screenshot away from being public.",
  fix: "Reference the value from the environment instead, e.g. \"GITHUB_TOKEN\": \"${GITHUB_TOKEN}\", and keep the real key in your shell profile, OS keychain or a secret manager.",
  check(server) {
    const hits: RuleHit[] = [];
    for (const [key, value] of Object.entries(server.env)) {
      if (value.length === 0 || isEnvReference(value)) continue;
      const kind = detectSecret(value);
      if (kind === undefined) continue;
      hits.push({
        message: `env.${key} contains a ${kind} in plaintext`,
        evidence: `env.${key} = ${maskSecret(value)}`,
      });
    }
    return hits;
  },
};

/** Credentials passed as command-line arguments. */
export const secretInArgs: Rule = {
  id: "secret-in-args",
  title: "Credential passed as an argument",
  severity: "high",
  rationale:
    "Command lines are visible to every process on the machine (ps, Activity Monitor, /proc) and are frequently written to client logs.",
  fix: "Pass the credential through env and let the server read it there, or load it from a file with restrictive permissions.",
  check(server) {
    const hits: RuleHit[] = [];
    const credentialFlag = /^--?(?:api[-_]?key|token|auth[-_]?token|secret|password|passwd|access[-_]?key)$/i;

    for (let i = 0; i < server.args.length; i += 1) {
      const arg = server.args[i] as string;

      const inline = /^--?[A-Za-z0-9_-]+=(.+)$/.exec(arg);
      if (inline !== null) {
        const value = inline[1] as string;
        const kind = detectSecret(value);
        if (kind !== undefined) {
          hits.push({ message: `argument ${arg.split("=")[0]} carries a ${kind}`, evidence: `${arg.split("=")[0]}=${maskSecret(value)}` });
          continue;
        }
        if (/^--?[A-Za-z0-9_-]*(?:key|token|secret|password)$/i.test(arg.split("=")[0] as string) && value.length >= 8) {
          hits.push({ message: `argument ${arg.split("=")[0]} carries a credential value`, evidence: `${arg.split("=")[0]}=…(${value.length} chars)` });
        }
        continue;
      }

      if (credentialFlag.test(arg)) {
        const value = server.args[i + 1];
        if (value !== undefined && value.length >= 8 && !value.startsWith("-") && !isEnvReference(value)) {
          hits.push({ message: `argument ${arg} carries a credential value`, evidence: `${arg} ${maskSecret(value)}` });
        }
        continue;
      }

      const kind = detectSecret(arg);
      if (kind !== undefined) {
        hits.push({ message: `argument contains a ${kind}`, evidence: maskSecret(arg) });
      }
    }

    return hits;
  },
};
