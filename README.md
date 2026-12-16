# Sooto

[![Tests](https://github.com/heirmexxy/Sooto/actions/workflows/ci.yml/badge.svg)](https://github.com/heirmexxy/Sooto/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![OFP v0.1](https://img.shields.io/badge/Open%20Financial%20Proof-v0.1-2f6f4f.svg)](docs/ofp/SPEC.md)

**Sooto lets people prove facts about their money, to a lender, landlord, university or AI agent, without handing over their bank statements.**

It is an open-source, read-only [MCP](https://modelcontextprotocol.io) server that any AI assistant can use to **verify** African bank and mobile-money statements, **prove** what they show with a signed, narrow, revocable proof, and **protect** their owner from scams. It is the reference implementation of **[Open Financial Proof (OFP)](docs/ofp/SPEC.md)**, an open standard anyone can implement.

*Sooto* comes from the Yoruba *òótọ́*, "truth".

> **Status: v0.3, early and working.** Statement verification (bank CSV and PDF, including password-protected PDFs, M-Pesa, MTN MoMo), BVN/NIN identity checks, OFP proofs with revocation, the scam shield and the injection guard all work today, with tests. Live African bank connections (Mono, Stitch, the NIBSS open-banking registry) are next. Sooto cannot move money.

## Try it in one minute

No accounts, keys or network needed. You need Node 24 or newer.

```bash
git clone https://github.com/heirmexxy/Sooto.git
cd Sooto
npm run demo
```

The demo plays all three roles in OFP with a sample Nigerian bank statement:

1. **Subject:** loads and checks the statement. It is internally consistent (trust level L1).
2. **Issuer:** signs a cash-flow proof for one lender: *average monthly inflow ₦500k–₦1m, steady, meets the ₦200k threshold*. No transactions leave.
3. **Verifier:** the lender checks the signature, expiry, addressee and nonce. ✔ Valid.
4. **Tampering:** someone edits a claim to look richer. ✘ Signature fails.
5. **Misuse:** another lender tries to use the proof. ✘ Wrong verifier.
6. **Withdrawal:** the subject revokes the proof. ✘ Every verifier now rejects it.

See the full output in [docs/demo.md](docs/demo.md).

## Why this exists

Across Africa, a person's financial record is split across bank accounts, wallets, PDFs, SMS alerts and cash. So:

1. **Honest people can't prove what they earn**, so they can't get credit. This is the root of the MSME finance gap.
2. **Dishonest people can fake it.** Edited bank statements are the document lenders, landlords and consulates are most often deceived with.
3. **Everyone over-shares.** To answer one question ("can this person repay ₦200k a month?"), people hand over every transaction they've made, to whoever asks, with no way to take it back.
4. **Criminals talk people into sending money themselves.** Social engineering is the largest category of payment fraud in Nigeria, and bank controls don't see it coming.

AI agents are about to start making credit, commerce and onboarding decisions. If African financial data can't reach them, Africans are left out. If it reaches them as raw statements, surveillance becomes the default. OFP is a third way: agents and institutions get **verifiable answers**, and people keep their data.

## What it does

| | Tool | What it does |
|---|---|---|
| **Verify** | `verify_statement` | Loads a bank or wallet statement (CSV, text or PDF, including password-protected PDFs) and checks it: running balance, totals, dates, duplicates, padding (large late deposits, money in and straight out), and narrations that try to instruct an AI |
| | `request_statement_upload` | A one-time link where the owner uploads a statement and its password from their browser, so neither passes through the chat |
| | `list_statements` | Statements loaded in the last 24 hours (held in memory only) |
| | `cashflow_profile` | The owner's own view: monthly in/out, average and median inflow, steadiness, payer count and concentration, balance range |
| | `verify_identity` | Checks the owner's own BVN or NIN with a licensed KYC provider (Dojah or Prembly), so proofs carry a verified name. Keeps the names, never the number |
| | `identity_status`, `forget_identity` | What is verified, and deleting it |
| **Prove** | `issue_proof` | A signed **Open Financial Proof** for one named verifier and one purpose. `funds_held` covers visa proof of funds and deposits; `cashflow` covers lending, tenancy and employment. Bands, not transactions, and risk signals are always included |
| | `verify_proof` | Checks a proof's signature, expiry, addressee, nonce and revocation |
| | `list_proofs` | Every unexpired proof issued: who holds it, for what, until when |
| | `revoke_proof` | Withdraws a proof before it expires. Published on a signed revocation list that verifiers check |
| **Protect** | `check_message` | Scam check for messages and calls: OTP/PIN/BVN requests, fake CBN/EFCC/bank officials, "wrong transfer, send it back", advance fees, guaranteed returns, remote-access apps |
| | `check_payee` | Before paying: first-time payee, unusual amount, and whether the account name matches who you think you're paying |
| **Secure** | built in | **Injection guard:** narrations and counterparty names are cleaned, capped and flagged when they look like instructions, and nothing that decides what a proof says ever reads them |
| **Connect** | `list_banks`, `start_consent`, `get_transactions`, … | Live read-only bank connections (Enable Banking/PSD2 today; African providers next) |

**Formats read:** bank statements in CSV or PDF (common Nigerian column headers, wrapped narrations, repeated page headers, RC4 and AES password protection), M-Pesa full statements, and MTN MoMo exports (Ghana and Uganda layouts).

**Public endpoints** on a hosted server, for verifiers:

- `/.well-known/ofp-issuer`: the issuer's public key
- `/.well-known/ofp-revoked`: the signed list of revoked proofs

## What's open

Everything:

- the **OFP specification** ([docs/ofp/SPEC.md](docs/ofp/SPEC.md)), royalty-free for anyone to implement;
- the **Sooto reference server**, parsers, verification checks, proof templates, scam shield and injection guard (this repository, MIT);
- the **verifier logic**, in a few dozen lines with no dependencies ([docs/verifying-proofs.md](docs/verifying-proofs.md)), plus an in-browser verifier on the [OFP site](site/ofp/index.html).

Anyone can run their own issuer, inspect exactly what a proof reveals, or verify proofs without asking Sooto's permission. Financial proof is infrastructure, and infrastructure owned by one company ends up serving that company.

## Run it

### With an AI assistant on your own machine

```bash
git clone https://github.com/heirmexxy/Sooto.git
cd Sooto
npm ci && npm run build
claude mcp add sooto -- node "$(pwd)/bin/sooto.js"     # Claude Code
```

For Claude Desktop or another MCP client, add a stdio server with the command `node /path/to/Sooto/bin/sooto.js`. Then ask your assistant something like:

> "Here is my GTBank statement export. Check it, then make a proof for the University of Leeds that I held at least £15,000 for 28 days, using the CBN rate of 0.00048."

State lives in `~/.sooto`. Statements are never written to disk.

### Hosted

Deploy with the Docker image or the Railway, Fly or Render configurations (`Dockerfile`, `fly.toml`, `render.yaml`, `railway.json`). Open the server's address, choose **Start with statements**, and set the password your assistant will use. The verify, prove and protect tools work immediately, with no bank account or aggregator contract needed. Add your assistant as a remote MCP connector at `https://YOUR-HOST/mcp`.

Full setup, configuration and environment variables: [docs/getting-started.md](docs/getting-started.md).

## Documentation

| | |
|---|---|
| [docs/getting-started.md](docs/getting-started.md) | Install, connect an assistant, deploy, configure |
| [docs/demo.md](docs/demo.md) | The one-minute demo and its output, step by step |
| [docs/ofp/SPEC.md](docs/ofp/SPEC.md) | The Open Financial Proof specification |
| [docs/verifying-proofs.md](docs/verifying-proofs.md) | For lenders and other verifiers: how to check a proof |
| [docs/architecture.md](docs/architecture.md) | How the code is organised, what is stored and why |
| [ATTESTATION.md](ATTESTATION.md) | Signed account attestations for European bank connections |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to help |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities privately |

## Websites

Two self-contained pages you can host anywhere static (a GitHub Pages workflow is included):

- `site/index.html`: **Sooto**, the product, for people and businesses who need to prove their money.
- `site/ofp/index.html`: **Open Financial Proof**, the standard, for verifiers, issuers and regulators. Deliberately neutral, with a live verifier that checks a real signed proof in the browser (Web Crypto Ed25519).

![Sooto landing page](docs/landing-hero.png)

## Roadmap

1. **Connect:** provider adapters for Mono and Stitch; NIBSS open banking once licensed; SMS bank-alert ingestion through a companion app; more mobile-money formats; OCR for scanned statements.
2. **Prove:** OFP v0.2 as W3C Verifiable Credentials / SD-JWT with EU Digital Identity Wallet compatibility; L3 bank co-signing; QR proofs that can be checked offline; a verifier portal; farmer income proofs for agricultural lenders, piloted with Kitovu's farmer network.
3. **Protect:** real-time watches for account drains and money-mule patterns; a shared scam-account signal network; WhatsApp and USSD channels.
4. **Secure:** consent and access ledger; "know your agent" identity and scoped mandates; the OFP security profile and a conformance test suite.
5. **Govern:** move the OFP specification to a neutral foundation once three or more independent implementations exist.

## Principles

- **Read-only.** No tool moves money.
- **The owner decides.** Proofs are issued only when the owner asks, only to the verifier they name, and the owner can revoke them.
- **Minimal disclosure.** Bands and yes/no answers, not transactions. Exact figures only when the owner chooses.
- **No data trade.** Sooto never sells or reuses anyone's financial data.
- **Deterministic where it matters.** Verification and proof claims are computed by code, never by a model.

## Licence and credits

MIT. Sooto is derived from [BankMCP](https://github.com/noskillish/bankmcp) by Nils Smed, used under the MIT License. "BankMCP" is its owner's trademark, and Sooto is not affiliated with it. See [LICENSE](LICENSE).

Built by [Emeka Nwachinemere](https://linkedin.com/in/nwachinemere) in Nigeria.
