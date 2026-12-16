# Architecture

Sooto is a single Node.js process written in TypeScript and run directly on Node 24, with four runtime dependencies: the MCP SDK, Express, Zod and `selfsigned`. Cryptography uses `node:crypto` (Ed25519) and PDF reading is built in, so there are no native modules and no third-party crypto.

## How a proof is made

```
 statement (CSV / PDF / M-Pesa / MoMo)
        │  providers/statement.ts, providers/pdf*.ts      parse into rows; narrations pass through guard/injection.ts
        ▼
 verify/statement.ts                                      running balance, totals, dates, duplicates, padding → verdict
        │  only "consistent" statements may be proved
        ▼
 ofp/metrics.ts + ofp/templates.ts                        deterministic claims: bands, yes/no, risk signals
        ▼
 ofp/proof.ts                                             envelope, canonical JSON, Ed25519 signature
        ▼
 signed proof ──► verifier checks it against /.well-known/ofp-issuer and /.well-known/ofp-revoked
```

No language model sits on this path. The assistant decides *which* tool to call, at the owner's request. Code decides *what* a proof says.

## Modules

### Sooto (verify, prove, protect)

| Path | Responsibility |
|---|---|
| `src/sooto-tools.ts` | The verify / prove / protect MCP tools, the in-memory statement cache, upload links, the issuer and revocation documents |
| `src/providers/statement.ts` | Statement importer: header detection for Nigerian bank layouts, M-Pesa and MTN MoMo, amounts, dates, running-balance checks |
| `src/providers/pdf.ts`, `pdf-table.ts` | Dependency-free PDF reader (text, fonts, RC4/AES decryption) and table reconstruction |
| `src/providers/types.ts` | Provider interface and the trust level each source carries |
| `src/verify/statement.ts` | Consistency and padding checks that produce the `consistent / inconsistent / unverifiable` verdict |
| `src/ofp/metrics.ts` | Cash-flow profile and daily balances |
| `src/ofp/templates.ts` | The `funds_held` and `cashflow` templates (SPEC §8) and risk signals (§9) |
| `src/ofp/proof.ts` | Envelope, canonical form, signing, verification (§5–7) and revocation lists (§10) |
| `src/identity/` | BVN/NIN checks through Dojah or Prembly, and name matching against statements |
| `src/shield/scam.ts` | Message and payee risk checks |
| `src/guard/injection.ts` | Cleans and flags third-party text (narrations, names) before any model sees it |

### Server

| Path | Responsibility |
|---|---|
| `src/mcp.ts` | Builds the MCP server and its instructions |
| `src/app.ts` | Express app: `/mcp`, OAuth, setup pages, upload links, `/.well-known/*` |
| `src/server.ts`, `src/stdio.ts` | Hosted (HTTP) and local (stdio) entry points |
| `src/auth.ts` | Single-user OAuth 2.1 authorisation server for remote MCP connectors |
| `src/store.ts` | The one JSON state file, written atomically |
| `src/config.ts`, `src/setup.ts`, `src/pages.ts`, `src/local.ts`, `src/cli.ts` | Configuration, first-run setup, HTML pages, localhost TLS, command line |

### Inherited bank connections

Sooto began as a fork of [BankMCP](https://github.com/noskillish/bankmcp), a read-only MCP server for European banks through Enable Banking (PSD2). That code is kept and still works, and it is the template for the African live-connection providers on the roadmap.

| Path | Responsibility |
|---|---|
| `src/tools.ts`, `src/enablebanking.ts`, `src/data.ts` | Bank-connection tools and the Enable Banking client |
| `src/watcher.ts`, `src/prompts.ts` | Balance and transaction watches |
| `src/attestation.ts` | The issuer key, and IBAN-ownership attestations ([ATTESTATION.md](../ATTESTATION.md)) |
| `src/register.ts`, `src/controlpanel.ts` | Registering an Enable Banking application from the setup page |

## Data and privacy

| What | Where | Why |
|---|---|---|
| Statements and transactions | Memory, 24 hours at most | Needed to compute proofs; never needed afterwards |
| Issued proofs | `bank.json`: id, type, verifier, purpose, dates, revocation time | So the owner can see who holds a proof and revoke it. No figures are kept |
| Verified identity | Names only | So proofs can carry a verified name. The BVN/NIN itself is discarded |
| Issuer key | Data directory, mode 0600 | Proofs must stay verifiable after a restart |

The revocation list publishes proof ids only. Ids are random UUIDs, so the list reveals nothing about any person.

## Adding a live connection provider

A provider turns an institution's API into the same normalised transactions the statement importer produces, with a higher trust level (L2). Implement the interface in `src/providers/types.ts`, give it an id (`mono`, `stitch` and `nibss_ob` are reserved), and the existing templates, verification and proofs work unchanged.

## Tests

`test/*.test.ts` uses `node:test` with no framework. Fixtures in `test/fixtures` cover Nigerian bank CSV and PDF layouts (including RC4, AES-128, AES-256 and object-stream PDFs), M-Pesa, and MTN MoMo for Ghana and Uganda. CI runs the type check and all tests on every push.
