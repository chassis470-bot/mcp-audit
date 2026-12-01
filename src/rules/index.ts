import type { Rule } from "../types.js";
import { containerPrivileges, overbroadMount } from "./docker.js";
import {
  mutableLocalPath,
  overbroadFilesystem,
  shellExecution,
  shellMetacharacters,
  unpinnedImage,
  unpinnedPackage,
} from "./launch.js";
import { credentialsInUrl, insecureRemoteTransport, unauthenticatedRemote } from "./network.js";
import { autoApprove, confirmationDisabled } from "./permissions.js";
import { hardcodedSecret, secretInArgs } from "./secrets.js";

/** Every rule, in the order they are documented. */
export const defaultRules: readonly Rule[] = [
  // Launching code
  shellExecution,
  unpinnedPackage,
  unpinnedImage,
  shellMetacharacters,
  mutableLocalPath,
  // Credentials
  hardcodedSecret,
  secretInArgs,
  credentialsInUrl,
  // Network exposure
  insecureRemoteTransport,
  unauthenticatedRemote,
  // Container escape
  containerPrivileges,
  overbroadMount,
  // Blast radius
  overbroadFilesystem,
  autoApprove,
  confirmationDisabled,
];

export function ruleById(id: string, rules: readonly Rule[] = defaultRules): Rule | undefined {
  return rules.find((rule) => rule.id === id);
}
