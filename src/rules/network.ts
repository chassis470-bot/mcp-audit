import { URL } from "node:url";

import type { Rule, RuleHit } from "../types.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"]);

function parseUrl(value: string): URL | undefined {
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
}

function isLoopback(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return LOOPBACK_HOSTS.has(host) || host.endsWith(".localhost");
}

export const insecureRemoteTransport: Rule = {
  id: "insecure-remote-transport",
  title: "Remote server reached over plaintext",
  severity: "high",
  rationale:
    "MCP requests carry your prompts and whatever credentials the server holds; over http:// or ws:// anyone on the network path can read and rewrite them.",
  fix: "Use an https:// (or wss://) endpoint. If the server is local, point at 127.0.0.1 and keep it on loopback.",
  check(server) {
    if (server.url === undefined) return [];

    const parsed = parseUrl(server.url);
    if (parsed === undefined) return [];

    const plaintext = parsed.protocol === "http:" || parsed.protocol === "ws:";
    if (!plaintext || isLoopback(parsed.hostname)) return [];

    return [
      {
        message: `${parsed.protocol.replace(":", "")} endpoint is not encrypted`,
        evidence: `${parsed.protocol}//${parsed.host}`,
      },
    ];
  },
};

const CREDENTIAL_HEADER = /^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token)$/i;
const CREDENTIAL_ENV = /(?:api[_-]?key|token|secret|password|credential|bearer)/i;
const CREDENTIAL_ARG = /--?(?:api[-_]?key|token|auth[-_]?token|header|bearer)/i;

export const unauthenticatedRemote: Rule = {
  id: "unauthenticated-remote",
  title: "Remote server has no credential configured",
  severity: "medium",
  rationale:
    "An endpoint with no auth is usually fine for public data, but any server that acts on your behalf needs a credential, or it will act for whoever finds the URL.",
  fix: "If the endpoint is private, add an Authorization header fed from an env reference, and confirm the server rejects anonymous requests. If it is intentionally public, ignore this finding.",
  check(server) {
    if (server.url === undefined) return [];

    const parsed = parseUrl(server.url);
    if (parsed === undefined) return [];

    const hasHeader = Object.entries(server.headers).some(
      ([key, value]) => CREDENTIAL_HEADER.test(key) && value.trim().length > 0,
    );
    if (hasHeader) return [];

    if (parsed.username.length > 0) return [];

    const hasCredentialEnv = Object.keys(server.env).some((key) => CREDENTIAL_ENV.test(key));
    if (hasCredentialEnv) return [];

    const hasCredentialArg = server.args.some((arg) => CREDENTIAL_ARG.test(arg));
    if (hasCredentialArg) return [];

    const hits: RuleHit[] = [
      {
        message: "no Authorization header, token argument or credential variable is configured",
        evidence: `${parsed.protocol}//${parsed.host}`,
      },
    ];
    return hits;
  },
};

export const credentialsInUrl: Rule = {
  id: "credentials-in-url",
  title: "Username and password embedded in URL",
  severity: "critical",
  rationale:
    "Credentials in a URL are logged by proxies, client logs and crash reports, and are shown in tool output.",
  fix: "Move the credential to an Authorization header sourced from an env reference and rotate the exposed password.",
  check(server) {
    if (server.url === undefined) return [];
    const parsed = parseUrl(server.url);
    if (parsed === undefined || parsed.username.length === 0) return [];

    return [
      {
        message: "URL contains embedded credentials",
        evidence: `${parsed.protocol}//${parsed.username}:***@${parsed.host}`,
      },
    ];
  },
};
