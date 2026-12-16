# Verifying an Open Financial Proof

This guide is for lenders, landlords, universities, employers, consulates and AI agents that receive an Open Financial Proof (OFP) instead of a bank statement. The normative rules are in [SPEC.md §7](ofp/SPEC.md#7-verification-what-every-verifier-must-do). This page shows how to apply them.

## What you receive

A JSON object with four fields: `proof`, `signature`, `key_id` and `alg`. The `proof` says who issued it (`issuer`), who it is for (`verifier`), why (`purpose`), how far its source can be trusted (`trust_level`), when it expires, and the answer to your question (`claims`). It does not contain transactions.

## The checks

1. Fetch `{issuer}/.well-known/ofp-issuer` over HTTPS. Find the key whose `key_id` matches.
2. Check that `ofp` is `0.1` and `alg` is `Ed25519`.
3. Verify the Ed25519 signature over the canonical JSON of `proof`: keys sorted at every depth, no whitespace.
4. Check that it has not expired and was not issued in the future (allow 60 seconds of clock skew).
5. Check that `verifier` is you, and that `nonce` matches if you supplied one.
6. Check that `trust_level` meets your minimum and that `source.verification` is not `inconsistent`. If the issuer document has a `revocation` URL, fetch the list, check its signature with the same key, and reject the proof if its `id` is on it.
7. Read the `claims`, including `risk_signals`, and decide.

## In code (Node.js, no dependencies)

```ts
import { createPublicKey, verify } from "node:crypto";

const canonicalize = (v: unknown): string =>
  v === null || typeof v !== "object"
    ? JSON.stringify(v)
    : Array.isArray(v)
      ? `[${v.map(canonicalize).join(",")}]`
      : `{${Object.entries(v as object)
          .filter(([, x]) => x !== undefined)
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([k, x]) => `${JSON.stringify(k)}:${canonicalize(x)}`)
          .join(",")}}`;

const signedOk = (obj: unknown, signature: string, publicKey: string) =>
  verify(
    null,
    Buffer.from(canonicalize(obj)),
    createPublicKey({ key: Buffer.from(publicKey, "base64url"), format: "der", type: "spki" }),
    Buffer.from(signature, "base64url"),
  );

export async function checkProof(signed: any, me: string, nonce?: string) {
  const p = signed.proof;
  const issuerDoc = await (await fetch(`${p.issuer}/.well-known/ofp-issuer`)).json();
  const key = issuerDoc.keys.find((k: any) => k.key_id === signed.key_id);
  if (!key) return "Unknown signing key";
  if (p.ofp !== "0.1" || signed.alg !== "Ed25519") return "Unsupported version";
  if (!signedOk(p, signed.signature, key.public_key)) return "Bad signature";
  const now = Date.now() / 1000;
  if (p.expires_at <= now || p.issued_at > now + 60) return "Expired or not yet valid";
  if (p.verifier !== me) return "Not addressed to you";
  if (nonce !== undefined && p.nonce !== nonce) return "Wrong nonce";
  if (p.source?.verification === "inconsistent") return "Source failed checks";
  if (issuerDoc.revocation) {
    const rl = await (await fetch(issuerDoc.revocation)).json();
    if (!signedOk(rl.list, rl.signature, key.public_key)) return "Bad revocation list";
    if (rl.list.revoked.some((r: any) => r.id === p.id)) return "Revoked by its subject";
  }
  return "valid";
}
```

Sooto's own implementation, with tests, is `verifyProof` and `readRevocationList` in [src/ofp/proof.ts](../src/ofp/proof.ts). The [OFP website](../site/ofp/index.html) runs the same checks in the browser with Web Crypto.

## Reading the claims

| Field | How to read it |
|---|---|
| `trust_level` | **L1:** a statement the subject supplied, checked for internal consistency. It does not prove the bank produced it. **L2:** read live from the institution. **L3:** signed by the institution. Set the minimum you accept. |
| `*_band` | A range, not an exact figure. Exact figures appear only under `exact`, and only if the subject chose to disclose them. |
| `held`, `meets_*` | The yes/no answer to the threshold you asked about. |
| `risk_signals` | Always included, and issuers cannot suppress them. `late_large_credit` means a large deposit shortly before the window ended. `in_and_out` means a large credit followed quickly by matching debits. Treat them as reasons to ask questions, not automatic rejections. |
| `subject.name_verified` | `true` only when the name was checked against a BVN or NIN record through a licensed provider. |
| `account_holder` | The name printed on the statement, and whether it matches the verified name. |

## Asking for a proof

Tell the applicant exactly what you need, and include a nonce so an old proof can't be replayed:

> Please send an Open Financial Proof, `cashflow` template, for **Example Microfinance Bank**, purpose **working-capital loan**, minimum average monthly inflow **₦200,000**, nonce **loan-app-4471**.

If they use an AI assistant with Sooto, they can paste that request to it directly.
