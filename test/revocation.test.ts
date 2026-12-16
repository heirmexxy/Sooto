import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { newProof, readRevocationList, signProof, signRevocationList, verifyProof, OFP_VERSION } from "../src/ofp/proof.ts";
import { Store } from "../src/store.ts";

function keypair() {
  const { privateKey } = generateKeyPairSync("ed25519");
  const pub = createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64url");
  return { pub, signer: { key: privateKey, id: createHash("sha256").update(pub).digest("base64url").slice(0, 16) } };
}

const { pub, signer } = keypair();
const now = 1_795_000_000;

function sampleProof() {
  return newProof({
    type: "cashflow",
    issuer: "https://issuer.example",
    verifier: "Example MfB",
    purpose: "Working-capital loan",
    trust_level: "L1",
    source: { provider: "statement", verification: "consistent", period: { from: "2026-06-01", to: "2026-09-30" } },
    claims: { avg_monthly_inflow_band: "₦200k–₦500k" },
    now,
  });
}

test("a revoked proof fails verification with a clear reason", () => {
  const signed = signProof(sampleProof(), signer);
  assert.equal(verifyProof(signed, pub, { now: now + 10 }).valid, true);
  const result = verifyProof(signed, pub, { now: now + 10, revoked: new Set([signed.proof.id]) });
  assert.equal(result.valid, false);
  assert.ok(result.reasons.some((r) => /revoked/.test(r)));
});

test("the revocation list is signed and a tampered list is rejected", () => {
  const list = { ofp: OFP_VERSION, issuer: "https://issuer.example", updated_at: now, revoked: [{ id: "abc", revoked_at: now, expires_at: now + 86_400 }] };
  const signed = signRevocationList(list, signer);
  assert.deepEqual([...readRevocationList(signed, pub)], ["abc"]);

  const tampered = { ...signed, list: { ...signed.list, revoked: [] } };
  assert.throws(() => readRevocationList(tampered, pub), /signature/);

  const other = keypair();
  assert.throws(() => readRevocationList(signed, other.pub), /signature/);
});

test("the store records proofs, revokes them and drops them once expired", () => {
  const s = new Store(join(mkdtempSync(join(tmpdir(), "sooto-")), "bank.json"));
  const p = sampleProof();
  s.recordProof({ id: p.id, type: p.type, verifier: p.verifier, purpose: p.purpose, issued_at: p.issued_at, expires_at: p.expires_at }, now);
  assert.equal(s.proofs(now).length, 1);
  assert.equal(s.revokedProofs(now).length, 0);

  const r = s.revokeProof(p.id, now + 5);
  assert.equal(r?.revoked_at, now + 5);
  assert.deepEqual(s.revokedProofs(now + 6).map((x) => x.id), [p.id]);
  assert.equal(s.revokeProof("not-ours", now), undefined, "only proofs this server issued can be revoked");

  // Persisted: a fresh Store on the same file sees the revocation.
  const again = new Store(s.path);
  assert.equal(again.revokedProofs(now + 6).length, 1);

  // After expiry the proof leaves both lists and cannot be revoked again.
  assert.equal(again.proofs(p.expires_at).length, 0);
  assert.equal(again.revokedProofs(p.expires_at).length, 0);
  assert.equal(again.revokeProof(p.id, p.expires_at), undefined);
});

test("the store keeps no financial claims for issued proofs", () => {
  const s = new Store(join(mkdtempSync(join(tmpdir(), "sooto-")), "bank.json"));
  const p = sampleProof();
  s.recordProof({ id: p.id, type: p.type, verifier: p.verifier, purpose: p.purpose, issued_at: p.issued_at, expires_at: p.expires_at }, now);
  assert.equal(JSON.stringify(s.data.proofs).includes("avg_monthly_inflow"), false);
});
