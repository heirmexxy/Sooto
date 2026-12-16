# Contributing to Sooto and Open Financial Proof

Thank you for helping. Sooto is the reference implementation of an open standard, so contributions to the specification count as much as contributions to the code.

## Where help matters most

- **Statement formats.** Exports from African banks and wallets that Sooto can't read yet. Redact them first (see below), then open an issue with the bank, the format (CSV, PDF, Excel) and a redacted sample.
- **Live connections.** Provider adapters for Mono, Stitch, Okra and national open-banking registries ([docs/architecture.md](docs/architecture.md#adding-a-live-connection-provider)).
- **Scam patterns.** Messages and scripts used in your country that `check_message` misses.
- **The specification.** Questions, gaps and proposals for [OFP](docs/ofp/SPEC.md): new templates, risk signals, alignment with W3C Verifiable Credentials.
- **Verifier libraries.** OFP verification in Python, Go, Java, PHP or Kotlin, so lenders can accept proofs in their own stack.
- **Translations.** The websites and the assistant-facing text, into Hausa, Yoruba, Igbo, Swahili, French and Portuguese.

## Working on the code

```bash
git clone https://github.com/heirmexxy/Sooto.git
cd Sooto
npm ci
npm test && npm run typecheck
npm run demo
```

Node 24 runs the TypeScript directly, so there is no build step while developing.

Before you open a pull request:

1. Add or update tests in `test/` for what you changed.
2. Run `npm test` and `npm run typecheck`. CI runs both.
3. Keep claims deterministic. Nothing that decides what a proof says may depend on a language model or on third-party text such as narrations.
4. Keep it read-only. Pull requests that move money will not be merged.
5. Update the README or `docs/` if behaviour changes.

## Changing the specification

Open an issue first, labelled `spec`, describing the problem before the solution. Changes that break existing proofs or verifiers need a new `ofp` version. Additive changes are recorded as a revision in the spec's header. Every normative change should land together with the reference implementation and its tests.

## Never share real financial data

Don't put real statements, account numbers, BVNs, NINs or phone numbers in issues, pull requests or test fixtures. Replace names, numbers and narrations with invented ones, and keep the arithmetic consistent so the sample still verifies.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Licence

By contributing, you agree that your contributions are licensed under the MIT License. Contributions to the specification are licensed so that anyone can implement it royalty-free.
