import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  addTrustedKey,
  initLocalKeyPair,
  listTrustedKeys,
  loadTrustedKeys,
  resolveBelayKeysDir,
} from "../src/adapters/local/keys.ts";
import type { ExternalEvidenceReceipt } from "../src/domain/index.ts";
import {
  generateEd25519KeyPair,
  signReceipt,
  verifyReceiptSignature,
} from "../src/host/crypto/receipt-signing.ts";

const BASE_RECEIPT: Omit<ExternalEvidenceReceipt, "signature"> = {
  scenarioId: "SCN-01",
  producer: "e2e-runner",
  candidateSha: "a".repeat(40),
  treeFingerprintDigest: "b".repeat(64),
  artifactDigest: "c".repeat(64),
  controlPassed: true,
  checks: { login: true, persist: true },
  durationMs: 420,
};

describe("Ed25519 receipt signing & out-of-repo trust root", () => {
  it("roundtrips sign/verify and stays invariant to object key order", () => {
    const pair = generateEd25519KeyPair();
    const signed = signReceipt(BASE_RECEIPT, {
      keyId: "ci-key-1",
      privateKeyPem: pair.privateKeyPem,
    });
    assert.equal(signed.signature?.keyId, "ci-key-1");

    const reordered: ExternalEvidenceReceipt = {
      signature: signed.signature,
      durationMs: signed.durationMs,
      checks: { persist: true, login: true },
      controlPassed: true,
      artifactDigest: signed.artifactDigest,
      treeFingerprintDigest: signed.treeFingerprintDigest,
      candidateSha: signed.candidateSha,
      producer: signed.producer,
      scenarioId: signed.scenarioId,
    };

    assert.deepEqual(verifyReceiptSignature(reordered, { "ci-key-1": pair.publicKeyPem }), {
      valid: true,
    });
  });

  it("rejects tampered fields, missing signatures, and unknown/prototype keyIds", () => {
    const pair = generateEd25519KeyPair();
    const trusted = { "ci-key-1": pair.publicKeyPem };
    const signed = signReceipt(BASE_RECEIPT, {
      keyId: "ci-key-1",
      privateKeyPem: pair.privateKeyPem,
    });

    assert.deepEqual(verifyReceiptSignature(BASE_RECEIPT, trusted), {
      valid: false,
      reason: "MISSING_SIGNATURE",
    });
    assert.deepEqual(verifyReceiptSignature(signed, {}), {
      valid: false,
      reason: "UNKNOWN_KEY_ID",
    });
    assert.deepEqual(
      verifyReceiptSignature(
        { ...signed, signature: { keyId: "toString", value: signed.signature?.value ?? "" } },
        trusted,
      ),
      { valid: false, reason: "UNKNOWN_KEY_ID" },
    );

    assert.deepEqual(verifyReceiptSignature({ ...signed, controlPassed: false }, trusted), {
      valid: false,
      reason: "INVALID_SIGNATURE",
    });
    assert.deepEqual(
      verifyReceiptSignature({ ...signed, checks: { login: true, persist: false } }, trusted),
      { valid: false, reason: "INVALID_SIGNATURE" },
    );
    assert.deepEqual(
      verifyReceiptSignature({ ...signed, artifactDigest: "d".repeat(64) }, trusted),
      {
        valid: false,
        reason: "INVALID_SIGNATURE",
      },
    );
  });

  it("manages out-of-repo keys with 0600 private key permissions and BELAY_KEYS_DIR override", () => {
    const keysDir = mkdtempSync(path.join(tmpdir(), "belay-keys-"));
    const prevEnv = process.env.BELAY_KEYS_DIR;
    try {
      process.env.BELAY_KEYS_DIR = keysDir;
      assert.equal(resolveBelayKeysDir(), path.resolve(keysDir));

      const init = initLocalKeyPair({ keyId: "local-1" });
      const mode = statSync(init.privateKeyPath).mode & 0o777;
      assert.equal(mode, 0o600);

      assert.throws(() => initLocalKeyPair({ keyId: "local-1" }));

      const extraPair = generateEd25519KeyPair();
      addTrustedKey({ keyId: "ci-2", publicKeyPem: extraPair.publicKeyPem });

      const listed = listTrustedKeys();
      assert.deepEqual(
        listed.map((k) => k.keyId),
        ["ci-2", "local-1"],
      );

      const loaded = loadTrustedKeys();
      const privateKeyPem = readFileSync(init.privateKeyPath, "utf8");
      const signed = signReceipt(BASE_RECEIPT, { keyId: "local-1", privateKeyPem });
      assert.deepEqual(verifyReceiptSignature(signed, loaded), { valid: true });

      // P1-4: reject keyring inside repo and symlinked trusted-keys.json
      const fakeRepo = mkdtempSync(path.join(tmpdir(), "belay-keys-repo-"));
      try {
        assert.throws(
          () => resolveBelayKeysDir(path.join(fakeRepo, ".belay/keys"), fakeRepo),
          /UNTRUSTED_KEYS_DIR/u,
        );
        const symDir = mkdtempSync(path.join(tmpdir(), "belay-keys-sym-"));
        try {
          symlinkSync(
            path.join(keysDir, "trusted-keys.json"),
            path.join(symDir, "trusted-keys.json"),
          );
          assert.throws(() => loadTrustedKeys(symDir, fakeRepo), /UNTRUSTED_KEYS_DIR/u);
        } finally {
          rmSync(symDir, { recursive: true, force: true });
        }
      } finally {
        rmSync(fakeRepo, { recursive: true, force: true });
      }
    } finally {
      if (prevEnv === undefined) {
        Reflect.deleteProperty(process.env, "BELAY_KEYS_DIR");
      } else {
        process.env.BELAY_KEYS_DIR = prevEnv;
      }
      rmSync(keysDir, { recursive: true, force: true });
    }
  });

  it("parses before signing (untrimmed input) and rejects non-canonical base64 signatures", () => {
    const pair = generateEd25519KeyPair();
    const trusted = { "ci-key-1": pair.publicKeyPem };
    const signed = signReceipt(
      { ...BASE_RECEIPT, producer: "  e2e-runner  " },
      { keyId: "ci-key-1", privateKeyPem: pair.privateKeyPem },
    );
    assert.equal(signed.producer, "e2e-runner");
    assert.deepEqual(verifyReceiptSignature(signed, trusted), { valid: true });

    const origSig = signed.signature?.value ?? "";
    assert.equal(origSig.endsWith("=="), true);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const idx = origSig.length - 3;
    const ch = origSig[idx] ?? "A";
    const pos = alphabet.indexOf(ch);
    const nonCanonical = `${origSig.slice(0, idx)}${alphabet[pos ^ 1]}${origSig.slice(idx + 1)}`;
    assert.deepEqual(
      verifyReceiptSignature(
        { ...signed, signature: { keyId: "ci-key-1", value: nonCanonical } },
        trusted,
      ),
      { valid: false, reason: "INVALID_SIGNATURE" },
    );
  });
});
