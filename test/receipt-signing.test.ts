import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { verifySignedReceiptAccept } from "../src/adapters/local/accept.ts";
import {
  addTrustedKey,
  initLocalKeyPair,
  listTrustedKeys,
  loadTrustedKeys,
  resolveBelayKeysDir,
} from "../src/adapters/local/keys.ts";
import { openLocalSqlite } from "../src/adapters/local/sqlite.ts";
import { createBelayLedger } from "../src/core/index.ts";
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

  it("rejects uppercase APFS repo keys dir, writable trusted-keys.json, symlinked receipt parents, and oversized receipts", async () => {
    const repo = mkdtempSync(path.join(tmpdir(), "belay-rcpt-repo-"));
    const keysDir = mkdtempSync(path.join(tmpdir(), "belay-rcpt-keys-"));
    const realDir = mkdtempSync(path.join(tmpdir(), "belay-rcpt-real-"));
    const symParentHolder = mkdtempSync(path.join(tmpdir(), "belay-rcpt-sym-"));
    try {
      // Bonus keys.ts: APFS case-insensitive repo containment check
      if (process.platform === "darwin" || process.platform === "win32") {
        const upperRepoSubkeys = path.join(
          path.dirname(repo),
          path.basename(repo).toUpperCase(),
          "subkeys",
        );
        assert.throws(() => resolveBelayKeysDir(upperRepoSubkeys, repo), /UNTRUSTED_KEYS_DIR/u);
      }

      // Bonus keys.ts: reject group/world-writable trusted-keys.json
      const pair = generateEd25519KeyPair();
      const { keysPath } = addTrustedKey({
        keyId: "k1",
        publicKeyPem: pair.publicKeyPem,
        keysDir,
      });
      if (process.platform !== "win32") {
        chmodSync(keysPath, 0o666);
        assert.throws(() => loadTrustedKeys(keysDir, repo), /UNTRUSTED_KEYS_DIR/u);
        chmodSync(keysPath, 0o600);
      }

      // Prepare git repo + ledger for P1-3 receipt verification
      execFileSync("git", ["init", "-b", "main"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "t@example.invalid"], {
        cwd: repo,
        stdio: "ignore",
      });
      writeFileSync(path.join(repo, "a.txt"), "ok\n", "utf8");
      execFileSync("git", ["add", "a.txt"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "--no-verify", "-m", "init"], {
        cwd: repo,
        stdio: "ignore",
      });
      const headSha = execFileSync("git", ["rev-parse", "HEAD"], {
        cwd: repo,
        encoding: "utf8",
      }).trim();

      const signed = signReceipt(
        { ...BASE_RECEIPT, candidateSha: headSha },
        { keyId: "k1", privateKeyPem: pair.privateKeyPem },
      );
      const receiptInReal = path.join(realDir, "receipt.json");
      writeFileSync(receiptInReal, JSON.stringify(signed), "utf8");
      const symDir = path.join(symParentHolder, "symDir");
      symlinkSync(realDir, symDir);

      const bigReceipt = path.join(realDir, "big-receipt.json");
      writeFileSync(bigReceipt, `${JSON.stringify(signed)}${" ".repeat(260 * 1024)}`, "utf8");
      mkdirSync(path.join(repo, ".git", "belay"), { recursive: true });
      const db = openLocalSqlite(path.join(repo, ".git", "belay", "belay.db"));
      try {
        const ledger = createBelayLedger(db.db);
        ledger.init();
        ledger.putSession({
          sessionId: "ses_rcpt01",
          repoPath: repo,
          targetBranch: "main",
          title: "rcpt test",
          status: "active",
          baseSha: headSha,
          checkpointSha: null,
          createdAt: Date.now(),
          updatedAt: Date.now(),
        });
        ledger.putScenario({
          scenarioId: "SCN-01",
          sessionId: "ses_rcpt01",
          repoPath: repo,
          title: "Scenario",
          expectedProducer: "e2e-runner",
          requiredChecks: ["login"],
          verdict: "BLOCKED",
          lastReceiptDigest: null,
          updatedAt: Date.now(),
        });

        // Legit receipt under OS tmpdir (/var/folders on macOS) works
        const okRes = await verifySignedReceiptAccept({
          ledger,
          sessionId: "ses_rcpt01",
          repoPath: repo,
          scenarioId: "SCN-01",
          receiptPath: receiptInReal,
          keysDir,
        });
        assert.equal(okRes.signatureValid, true);

        // P1-3: symlinked parent dir rejected
        await assert.rejects(
          () =>
            verifySignedReceiptAccept({
              ledger,
              sessionId: "ses_rcpt01",
              repoPath: repo,
              scenarioId: "SCN-01",
              receiptPath: path.join(symDir, "receipt.json"),
              keysDir,
            }),
          /symlink/iu,
        );

        // P1-3: >256KB receipt rejected
        await assert.rejects(
          () =>
            verifySignedReceiptAccept({
              ledger,
              sessionId: "ses_rcpt01",
              repoPath: repo,
              scenarioId: "SCN-01",
              receiptPath: bigReceipt,
              keysDir,
            }),
          /RECEIPT_TOO_LARGE|exceeds maximum/iu,
        );
      } finally {
        db.close();
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
      rmSync(realDir, { recursive: true, force: true });
      rmSync(symParentHolder, { recursive: true, force: true });
    }
  });
});
