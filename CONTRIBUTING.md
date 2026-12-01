# Contributing

Thanks for taking a look. The most valuable contribution is a **rule**: a config pattern that looks harmless and is not.

## Proposing a rule

Open an issue with:

1. A minimal config snippet that should be flagged.
2. What goes wrong if it runs (credential theft, host escape, unpinned code, …).
3. The one-line fix you would give a user.
4. A config that is *similar but safe*, so the rule does not become a false-positive machine.

A rule without a safe counter-example will be sent back for one.

## Layout

```
src/
  audit.ts       runs rules over parsed servers, sorts and summarises findings
  cli.ts         argument parsing, exit codes, output selection
  discover.ts    known config locations per client and platform
  jsonc.ts       tolerant JSON parsing (comments, trailing commas, BOM)
  parse.ts       extracts servers from mcpServers / servers / context_servers
  report.ts      text, JSON and SARIF renderers
  rules/         one file per category; helpers.ts holds shared detection
  types.ts       public types
tests/           vitest, fixture-driven where possible
docs/rules.md    one section per rule, anchor matches the rule id
```

## Adding a rule

1. Add a `Rule` object to the matching file in `src/rules/`, with a stable kebab-case `id`, a `rationale` and a `fix` written for a user who has never seen this codebase.
2. Register it in `src/rules/index.ts` **and** document it in `docs/rules.md` under a heading `## <id>` so the anchor used by SARIF and the terminal output resolves.
3. Add cases to `tests/rules.test.ts`: one that must match, one that must not.
4. If the rule can see a credential, its evidence must be masked. `maskSecret` exists for exactly that; a raw secret in output is a bug.

## Local checks

```bash
npm ci
npm run typecheck
npm run build
npm test
node dist/cli.js examples/risky-config.json --fail-on none
```

All four must pass before a pull request is ready. A change that passes tests but fails typecheck or the dogfood run is not finished.

## Style

- TypeScript strict mode, no runtime dependencies. Please keep it that way: auditing a supply chain should not add one.
- No network access from rules. Detect from the config alone.
- Prefer an explicit `RuleHit` with evidence over a bare boolean; the message is the product.
- Rule behaviour must not depend on the machine it runs on.

## Commits and releases

Conventional-ish commit subjects (`fix:`, `feat:`, `docs:`, `test:`) keep the changelog readable. Version numbers follow semver; a new rule is a minor bump, a changed rule id is a major one.
