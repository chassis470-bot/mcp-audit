/**
 * Minimal JSON-with-comments support.
 *
 * Several MCP clients keep their config next to editor settings that allow
 * `//` comments and trailing commas (VS Code, Zed). We accept those rather
 * than failing on a file the user cannot easily fix.
 */

/** Removes `//` and block comments while respecting string literals. */
export function stripJsonComments(input: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  let inLine = false;
  let inBlock = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i] as string;
    const next = input[i + 1];

    if (inLine) {
      if (ch === "\n") {
        inLine = false;
        out += ch;
      }
      continue;
    }

    if (inBlock) {
      if (ch === "*" && next === "/") {
        inBlock = false;
        i += 1;
      }
      continue;
    }

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLine = true;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      inBlock = true;
      i += 1;
      continue;
    }

    out += ch;
  }

  return out;
}

/** Removes commas that sit directly before a closing brace or bracket. */
export function removeTrailingCommas(input: string): string {
  let out = "";
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i] as string;

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < input.length && /\s/.test(input[j] as string)) j += 1;
      const after = input[j];
      if (after === "}" || after === "]") continue;
    }

    out += ch;
  }

  return out;
}

/** Parses JSON that may contain comments, trailing commas or a BOM. */
export function parseJsonc(text: string): unknown {
  const withoutBom = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const cleaned = removeTrailingCommas(stripJsonComments(withoutBom));
  return JSON.parse(cleaned) as unknown;
}
