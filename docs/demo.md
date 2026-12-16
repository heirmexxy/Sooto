# The one-minute demo

`npm run demo` runs [scripts/demo.ts](../scripts/demo.ts). It needs Node 24 or newer, and no dependencies, accounts, keys or network. It plays all three roles in [Open Financial Proof](ofp/SPEC.md) in one process, using the sample statement in [test/fixtures/statement-ng.csv](../test/fixtures/statement-ng.csv): four months of a Lagos small business's current account.

To run it on your own statement export:

```bash
node scripts/demo.ts path/to/statement.csv
```

## What happens

| Step | Role | What it shows |
|---|---|---|
| 1 | Subject | The statement is parsed and checked: every running balance adds up, dates are in order, no duplicates or padding. Verdict `consistent`, trust level L1. The statement itself never leaves this step. |
| 2 | Issuer | A `cashflow` proof is computed and signed with Ed25519 for one named verifier, one purpose and one nonce. It carries bands (`500,000–1,000,000`), a yes/no answer to the lender's threshold, and a digest of the source, not the transactions. |
| 3 | Verifier | The lender runs the checks from SPEC §7 (signature, expiry, addressee, nonce) and accepts it. |
| 4 | Attacker | One claim is edited to look richer. The signature no longer matches, so the proof is rejected. |
| 5 | Wrong verifier | Another lender tries to rely on the same proof. It is addressed to someone else, so it is rejected. |
| 6 | Subject | The subject withdraws the proof. The issuer publishes a signed revocation list (SPEC §10), and the verifier rejects the proof from then on. |

The key in the demo is generated fresh each run. A real Sooto server keeps one issuer key and publishes it at `/.well-known/ofp-issuer`, with revocations at `/.well-known/ofp-revoked`.

## Output

Ids, timestamps and signatures differ on every run.

```text
1. Load and verify the statement (the subject's own data, never shared)
37 transactions, 2026-06-01 to 2026-09-26
Verdict: consistent (L1). The statement is internally consistent. This does not prove the bank issued it (trust level L1).

2. Issue a cash-flow proof for "Example Microfinance Bank" (bands only, no transactions)
{
  "proof": {
    "ofp": "0.1",
    "id": "7b8aa154-a16a-48f1-a510-bb30d9a64cd8",
    "type": "cashflow",
    "issuer": "https://sooto.example.org",
    "verifier": "Example Microfinance Bank",
    "purpose": "Working-capital loan application",
    "subject": {
      "declared_name": "Ada Obi",
      "name_verified": false
    },
    "trust_level": "L1",
    "source": {
      "provider": "statement",
      "digest": "sha256:06b4a132459492f90939f0354710d2ddb9121967ecf04bac5f69984b36b8a8c1",
      "verification": "consistent",
      "period": {
        "from": "2026-06-01",
        "to": "2026-09-26"
      }
    },
    "claims": {
      "currency": "NGN",
      "period": {
        "from": "2026-06-01",
        "to": "2026-09-26"
      },
      "months_covered": 4,
      "active_months": 4,
      "avg_monthly_inflow_band": "500,000–1,000,000",
      "inflow_consistency": "high",
      "distinct_payers_band": "2-4",
      "top_payer_share_band": "80%+",
      "min_avg_monthly_inflow": 200000,
      "meets_min_avg_monthly_inflow": true
    },
    "nonce": "loan-app-4471",
    "issued_at": 1797421474,
    "expires_at": 1800013474
  },
  "signature": "rYJtSTMoWBomZy-kUtfVXcDCNFaXG5GEkDfECJLO87Pk-p-lDTVX5TVqJg946YvgqICw105ls-yRENcKIRWjDg",
  "key_id": "BG8p_HiA5sJiE73h",
  "alg": "Ed25519"
}

3. The lender verifies it (SPEC §7)
✔ Valid. The lender learns the answer, not the statement.

4. Someone edits a claim to look richer
✘ Rejected: Signature does not match the proof.

5. Someone else tries to use the proof
✘ Rejected: Proof is addressed to "Example Microfinance Bank", not to this verifier.

6. The subject withdraws the proof; the issuer publishes a signed revocation list (SPEC §10)
✘ Rejected: Proof has been revoked by its subject.

The subject decided who saw what, for how long, and took it back. That is Open Financial Proof.
```

## Doing the same through an AI assistant

With Sooto connected to an assistant ([getting-started.md](getting-started.md)), the same flow is a conversation:

> **You:** Here's my bank statement. Check it, then make a proof for Example Microfinance Bank that my average monthly income is over ₦200,000. It's for a working-capital loan.
>
> *The assistant calls `verify_statement`, then `issue_proof` with `template: "cashflow"`, `verifier: "Example Microfinance Bank"` and `min_avg_monthly_inflow: 200000`, and hands you the signed proof to send.*
>
> **You:** I've dropped that application. Cancel the proof.
>
> *The assistant calls `list_proofs`, then `revoke_proof`.*
