// End-to-end Open Financial Proof demo. Runs offline with no dependencies and no keys to set up:
//
//   npm run demo
//
// It plays all three OFP roles in one process:
//   1. Subject + issuer: load a sample Nigerian bank statement and verify it.
//   2. Issuer: compute a cash-flow proof for one lender and sign it.
//   3. Verifier: check the proof the way any lender would (SPEC §7).
//   4. Tamper: change one claim and watch the signature fail.
//   5. Subject: revoke the proof; the verifier now rejects it (SPEC §10).
//
// The statement is the test fixture in test/fixtures, so the output is reproducible.
import { readFileSync } from "node:fs";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { parseStatement } from "../src/providers/statement.ts";
import { verifyStatement } from "../src/verify/statement.ts";
import { cashflowClaims } from "../src/ofp/templates.ts";
import { digest, newProof, readRevocationList, signProof, signRevocationList, verifyProof, OFP_VERSION } from "../src/ofp/proof.ts";

const file = process.argv[2] ?? new URL("../test/fixtures/statement-ng.csv", import.meta.url);
const text = readFileSync(file, "utf8");
const step = (n: number, title: string) => console.log(`\n\x1b[1m${n}. ${title}\x1b[0m`);
const show = (value: unknown) => console.log(JSON.stringify(value, null, 2));

// A throwaway issuer key. A real Sooto server keeps one and publishes it at /.well-known/ofp-issuer.
const { privateKey } = generateKeyPairSync("ed25519");
const publicKey = createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64url");
const signer = { key: privateKey, id: createHash("sha256").update(publicKey).digest("base64url").slice(0, 16) };
const issuer = "https://sooto.example.org";
const verifierName = "Example Microfinance Bank";

step(1, "Load and verify the statement (the subject's own data, never shared)");
const statement = parseStatement(text, { currency: "NGN" });
const check = verifyStatement(statement);
console.log(`${statement.rows.length} transactions, ${statement.from} to ${statement.to}`);
console.log(`Verdict: ${check.verdict} (${check.trust_level}). ${check.summary}`);
if (check.verdict !== "consistent") {
  console.log("No proof can be issued from a statement that is not consistent.");
  process.exit(1);
}

step(2, `Issue a cash-flow proof for "${verifierName}" (bands only, no transactions)`);
const { claims } = cashflowClaims(statement.rows, { currency: "NGN", min_avg_monthly_inflow: 200_000 }, statement.opening_balance);
const signed = signProof(
  newProof({
    type: "cashflow",
    issuer,
    verifier: verifierName,
    purpose: "Working-capital loan application",
    subject: { declared_name: "Ada Obi", name_verified: false },
    trust_level: "L1",
    source: { provider: "statement", digest: digest(text), verification: check.verdict, period: { from: statement.from!, to: statement.to! } },
    claims,
    nonce: "loan-app-4471",
  }),
  signer,
);
show(signed);

step(3, `The lender verifies it (SPEC §7)`);
const ok = verifyProof(signed, publicKey, { expectVerifier: verifierName, expectNonce: "loan-app-4471" });
console.log(ok.valid ? "✔ Valid. The lender learns the answer, not the statement." : `✘ ${ok.reasons.join(" ")}`);

step(4, "Someone edits a claim to look richer");
const forged = structuredClone(signed);
(forged.proof.claims as Record<string, unknown>).meets_min_avg_monthly_inflow = true;
(forged.proof.claims as Record<string, unknown>).avg_monthly_inflow_band = "₦5m+";
const bad = verifyProof(forged, publicKey, { expectVerifier: verifierName });
console.log(bad.valid ? "✔ Valid (this should not happen)" : `✘ Rejected: ${bad.reasons.join(" ")}`);

step(5, "Someone else tries to use the proof");
const wrong = verifyProof(signed, publicKey, { expectVerifier: "Another lender" });
console.log(wrong.valid ? "✔ Valid (this should not happen)" : `✘ Rejected: ${wrong.reasons.join(" ")}`);

step(6, "The subject withdraws the proof; the issuer publishes a signed revocation list (SPEC §10)");
const now = Math.floor(Date.now() / 1000);
const list = signRevocationList({ ofp: OFP_VERSION, issuer, updated_at: now, revoked: [{ id: signed.proof.id, revoked_at: now, expires_at: signed.proof.expires_at }] }, signer);
const revoked = readRevocationList(list, publicKey);
const after = verifyProof(signed, publicKey, { expectVerifier: verifierName, revoked });
console.log(after.valid ? "✔ Valid (this should not happen)" : `✘ Rejected: ${after.reasons.join(" ")}`);

console.log("\nThe subject decided who saw what, for how long, and took it back. That is Open Financial Proof.");
