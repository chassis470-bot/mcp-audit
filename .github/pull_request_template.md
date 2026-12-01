## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Type

- [ ] New rule
- [ ] Rule fix (false positive / false negative)
- [ ] Parser or discovery
- [ ] Reporter or CLI
- [ ] Docs, tests or CI only

## If this adds or changes a rule

- Rule id:
- Default severity:
- Safe counter-example covered by a test: yes / no
- Documented in `docs/rules.md` under the matching `## <id>` heading: yes / no

## Checks

- [ ] `npm run typecheck`
- [ ] `npm run build`
- [ ] `npm test`
- [ ] `node dist/cli.js examples/risky-config.json --fail-on none` still reports what it should
- [ ] No credential appears in output (masking intact)
