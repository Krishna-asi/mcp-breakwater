---
name: "Good first issue: mask another kind of key"
about: Give the keys of one more service their own name, such as [REDACTED:SLACK_TOKEN]
title: "Mask <service> keys"
labels: ["good first issue", "enhancement"]
---

<!-- Never paste a real key here, not even an old one. -->

**Service:** <!-- such as Slack -->
**What its keys look like:** <!-- the fixed start, then which characters and how many, such as xoxb- and 50 or more letters, digits and dashes -->
**Where the service documents this:** <!-- link -->

## Why

Without a pattern of its own, a key is masked only if it has 32 characters or more and looks random. It is then called `[REDACTED:HIGH_ENTROPY]`, and `block_secrets` does not stop it in arguments.

## Steps

`stripe_key` is a good example to follow in each file.

1. `src/policy/schema.ts`: add the name to `DETECTORS`, before `high_entropy`.
2. `src/redact/detectors.ts`: write the pattern with `secret()` and `atLeast()`, and add it to `SECRETS`.
3. `src/config/probe.ts`: add a made-up key to `makeSamples()`, which `doctor` tests with.
4. `tests/fixtures/fakes.ts` and `tests/unit/detectors.test.ts`: add a made-up key, and examples under `masks`, `tricks` and `keeps`.
5. `SPEC.md`: add a row to the table in section 6, and the name to the list in section 5.

`npm run typecheck` fails until steps 1, 3 and 4 fit together.

## Done when

- The key is masked in text, in JSON and in the disguises that the other keys are tested with.
- The service's public keys, its documentation's placeholders (`xoxb-your-token`) and ordinary words that start the same are left alone.
- `npm run typecheck` and `npm test` pass.
