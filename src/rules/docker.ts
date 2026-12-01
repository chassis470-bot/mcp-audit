import type { Rule, RuleHit } from "../types.js";
import { commandBase, extractMounts } from "./helpers.js";

const CONTAINER_CLIS = new Set(["docker", "podman", "nerdctl"]);

function flags(args: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const arg of args) out.add(arg.toLowerCase());
  return out;
}

export const containerPrivileges: Rule = {
  id: "container-privileges",
  title: "Container runs with elevated privileges",
  severity: "critical",
  rationale:
    "A privileged container can reach the host kernel and its devices; combined with a mounted container socket it is a straight path to root on the host.",
  fix: "Drop the privilege flags and grant only the specific capability the server needs (for example --cap-add=NET_BIND_SERVICE), or run it as a normal process instead.",
  check(server) {
    if (!CONTAINER_CLIS.has(commandBase(server.command ?? ""))) return [];

    const hits: RuleHit[] = [];
    const present = flags(server.args);
    const joined = server.args.join(" ").toLowerCase();

    const critical: Array<[boolean, string]> = [
      [present.has("--privileged"), "--privileged gives the container full host access"],
      [/--cap-add[= ](?:all|sys_admin)/.test(joined), "--cap-add ALL/SYS_ADMIN is equivalent to root on the host"],
      [present.has("--pid=host") || present.has("--ipc=host"), "the host PID/IPC namespace is shared"],
    ];

    for (const [match, message] of critical) {
      if (match) hits.push({ message, evidence: server.args.join(" ") });
    }

    if (present.has("--net=host") || present.has("--network=host") || present.has("--userns=host")) {
      hits.push({
        message: "the container shares the host network or user namespace",
        severity: "high",
        evidence: server.args.join(" "),
      });
    }

    return hits;
  },
};

export const overbroadMount: Rule = {
  id: "overbroad-mount",
  title: "Container mounts a sensitive host path",
  severity: "high",
  rationale:
    "A bind mount of /, the home directory or the docker socket hands a third-party server the host's files and control plane.",
  fix: "Mount only the project directory the server needs, read-only where possible: -v /path/to/project:/workspace:ro.",
  check(server) {
    if (!CONTAINER_CLIS.has(commandBase(server.command ?? ""))) return [];

    const hits: RuleHit[] = [];
    for (const mount of extractMounts(server.args)) {
      const host = mount.host;
      if (host === undefined) continue;

      if (/(?:^|[\\/])\.(?:ssh|aws|gnupg|kube)(?:[\\/]|$)/i.test(host)) {
        hits.push({ message: `mount exposes credential directory ${host}`, severity: "critical", evidence: mount.raw });
        continue;
      }

      if (/docker\.sock|podman\.sock|containerd\.sock/i.test(host)) {
        hits.push({ message: `mount exposes the container socket ${host}, allowing container escape`, severity: "critical", evidence: mount.raw });
        continue;
      }

      if (/^[A-Za-z]:[\\/]?$/.test(host) || /^[\\/]+$/.test(host) || /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[\\/]?$/i.test(host)) {
        hits.push({ message: `mount exposes the whole filesystem (${host})`, evidence: mount.raw });
      }
    }

    return hits;
  },
};
