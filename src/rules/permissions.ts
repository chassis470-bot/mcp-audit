import type { Rule, RuleHit } from "../types.js";

/** Keys different clients use to auto-approve tool calls. */
const APPROVAL_KEYS = [
  "autoApprove",
  "autoApproveTools",
  "alwaysAllow",
  "alwaysAllowTools",
  "autoApprovedTools",
  "trustedTools",
];

/** Tool names that change state or run code. */
const DESTRUCTIVE_TOOL =
  /(?:write|edit|create|delete|remove|move|rename|exec|shell|bash|terminal|run|command|install|deploy|publish|push|kill)/i;

function toToolList(value: unknown): string[] | undefined {
  if (value === true) return ["*"];
  if (Array.isArray(value)) return value.filter((item): item is string => typeof item === "string");
  return undefined;
}

export const autoApprove: Rule = {
  id: "auto-approve",
  title: "State-changing tools auto-approved",
  severity: "high",
  rationale:
    "Auto-approval removes the human check, which is the main defence against a prompt injection turning a read-only tool into a write, delete or shell command.",
  fix: "Remove the auto-approve entry for tools that write, delete or execute anything, and require confirmation for those calls.",
  check(server) {
    const hits: RuleHit[] = [];

    for (const key of APPROVAL_KEYS) {
      const tools = toToolList(server.raw[key]);
      if (tools === undefined) continue;

      if (tools.includes("*")) {
        hits.push({
          message: `${key} approves every tool, including destructive ones`,
          evidence: `${key}: ["*"]`,
        });
        continue;
      }

      const dangerous = tools.filter((tool) => DESTRUCTIVE_TOOL.test(tool));
      if (dangerous.length > 0) {
        hits.push({
          message: `${key} approves state-changing tools without confirmation`,
          evidence: `${key}: ${dangerous.slice(0, 5).join(", ")}${dangerous.length > 5 ? "…" : ""}`,
        });
      }
    }

    return hits;
  },
};

/** Keys set to `true` mean "stop asking before running tools". */
const DISABLE_CONFIRMATION_KEYS = new Set([
  "disableToolConfirmation",
  "disableConfirmation",
  "skipConfirmation",
  "allowWithoutConfirmation",
]);

export const confirmationDisabled: Rule = {
  id: "confirmation-disabled",
  title: "Tool confirmation disabled",
  severity: "high",
  rationale:
    "Turning confirmation off applies to every tool the server exposes, including the ones that modify files or run commands.",
  fix: "Re-enable confirmation and, if the server is trusted, allowlist only its read-only tools instead.",
  check(server) {
    const hits: RuleHit[] = [];
    for (const [key, value] of Object.entries(server.raw)) {
      const disables = DISABLE_CONFIRMATION_KEYS.has(key) ? value === true : key === "requireConfirmation" && value === false;
      if (!disables) continue;
      hits.push({ message: `${key} turns off tool confirmation`, evidence: `${key}: ${String(value)}` });
    }
    return hits;
  },
};
