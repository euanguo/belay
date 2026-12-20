import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { createLocalAuthorityPort, signAuthorityProof } from "../src/adapters/local/authority.ts";
import { addTrustedKey } from "../src/adapters/local/keys.ts";
import { createLocalSpillPort } from "../src/adapters/local/spill.ts";
import {
  DEFAULT_CONCISE_LIMIT,
  formatAciError,
  formatAciOutput,
  formatKv,
  formatToonTable,
  redactSecrets,
} from "../src/core/index.ts";

function makeTempDir(prefix: string): string {
  return mkdtempSync(path.join(tmpdir(), prefix));
}

function makeEd25519Pair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

describe("Wave 2B: AuthorityPort, SpillPort, and pure ACI/TOON formatter", () => {
  it("enforces Ed25519 proof verification, scope/nonce/expiry binding, out-of-repo keyring, and single-use replay guard", async () => {
    const repoDir = makeTempDir("belay-auth-repo-");
    const keysDir = makeTempDir("belay-auth-keys-");
    const innerKeysDir = path.join(repoDir, ".belay-keys");
    mkdirSync(innerKeysDir, { recursive: true });

    try {
      const pair = makeEd25519Pair();
      addTrustedKey({ keyId: "human-1", publicKeyPem: pair.publicKey, keysDir });
      addTrustedKey({ keyId: "human-1", publicKeyPem: pair.publicKey, keysDir: innerKeysDir });

      let now = 1_700_000_000_000;
      const authority = createLocalAuthorityPort({ keysDir, nowMs: () => now });
      const scopeDigest = "a".repeat(64);
      const nonce = "chal_001";

      // Rejects missing / unsigned proofs even when trustedChannel=true
      const missing = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
      });
      assert.equal(missing.granted, false);
      assert.equal(missing.actorKind, "untrusted_agent");

      const unsigned = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: {
          keyId: "human-1",
          action: "p0_waiver",
          scopeDigest,
          nonce,
          expiresAt: now + 60_000,
        },
      });
      assert.equal(unsigned.granted, false);

      // Rejects repo-internal keys dir
      const innerAuthority = createLocalAuthorityPort({ keysDir: innerKeysDir, nowMs: () => now });
      const validProof = signAuthorityProof(
        {
          keyId: "human-1",
          action: "p0_waiver",
          scopeDigest,
          nonce,
          repoPath: repoDir,
          expiresAt: now + 60_000,
        },
        pair.privateKey,
      );
      const innerDecision = await innerAuthority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(innerDecision.granted, false);
      assert.match(innerDecision.reason ?? "", /UNTRUSTED_KEYS_DIR/);

      // Rejects action, scopeDigest, and nonce mismatches
      const wrongAction = await authority.authorize("debt_waive", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(wrongAction.granted, false);
      assert.equal(wrongAction.reason, "ACTION_MISMATCH");

      const wrongScope = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest: "b".repeat(64),
        nonce,
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(wrongScope.granted, false);
      assert.equal(wrongScope.reason, "SCOPE_DIGEST_MISMATCH");

      const wrongNonce = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce: "chal_999",
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(wrongNonce.granted, false);
      assert.equal(wrongNonce.reason, "NONCE_MISMATCH");

      // Rejects expired proof
      const expiredProof = signAuthorityProof(
        {
          keyId: "human-1",
          action: "p0_waiver",
          scopeDigest,
          nonce: "chal_exp",
          repoPath: repoDir,
          expiresAt: now - 1,
        },
        pair.privateKey,
      );
      const expired = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce: "chal_exp",
        trustedChannel: true,
        proof: expiredProof,
      });
      assert.equal(expired.granted, false);
      assert.equal(expired.reason, "PROOF_EXPIRED");

      // Rejects tampered signature
      const tampered = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: { ...validProof, signature: `${validProof.signature.slice(0, -2)}AA` },
      });
      assert.equal(tampered.granted, false);
      assert.equal(tampered.reason, "INVALID_SIGNATURE");

      // Accepts valid Ed25519 signed proof once
      const granted = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(granted.granted, true);
      assert.equal(granted.actorKind, "signed_artifact");
      assert.equal(granted.actorId, "human-1");

      // Rejects replay both in-process and in a fresh instance backed by persisted 0600 file
      const replaySame = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(replaySame.granted, false);
      assert.equal(replaySame.reason, "NONCE_REPLAYED");

      const freshAuthority = createLocalAuthorityPort({ keysDir, nowMs: () => now });
      const replayFresh = await freshAuthority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce,
        trustedChannel: true,
        proof: validProof,
      });
      assert.equal(replayFresh.granted, false);
      assert.equal(replayFresh.reason, "NONCE_REPLAYED");

      const nonceStorePath = path.join(keysDir, "consumed-nonces.json");
      assert.equal(existsSync(nonceStorePath), true);
      if (process.platform !== "win32") {
        assert.equal(lstatSync(nonceStorePath).mode & 0o777, 0o600);
      }

      // Expired consumed nonces get pruned on next valid proof
      now += 120_000;
      const nextProof = signAuthorityProof(
        {
          keyId: "human-1",
          action: "debt_waive",
          scopeDigest,
          nonce: "chal_002",
          repoPath: repoDir,
          expiresAt: now + 60_000,
        },
        pair.privateKey,
      );
      const grantedNext = await freshAuthority.authorize("debt_waive", {
        repoPath: repoDir,
        scopeDigest,
        nonce: "chal_002",
        trustedChannel: false,
        proof: nextProof,
      });
      assert.equal(grantedNext.granted, true);
      const persisted = JSON.parse(readFileSync(nonceStorePath, "utf8")) as {
        nonces: Record<string, number>;
      };
      assert.equal(Object.keys(persisted.nonces).length, 1);
    } finally {
      rmSync(repoDir, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
    }
  });

  it("writes 0600 spill files, blocks traversal names, prunes old spills, and keeps concise ACI output <= 1500 chars", async () => {
    const dataDir = makeTempDir("belay-spill-");
    try {
      const spillPort = createLocalSpillPort(dataDir);

      // Rejects traversal names
      await assert.rejects(() => spillPort.writeSpill("../escape", "boom"), /INVALID_SPILL_NAME/);
      await assert.rejects(() => spillPort.writeSpill("a/b", "boom"), /INVALID_SPILL_NAME/);
      await assert.rejects(() => spillPort.writeSpill("a\\b", "boom"), /INVALID_SPILL_NAME/);
      await assert.rejects(() => spillPort.writeSpill("foo\0bar", "boom"), /INVALID_SPILL_NAME/);

      // Writes mode 0600 under <dataDir>/spills/
      const res = await spillPort.writeSpill("audit-output", "hello spill");
      assert.equal(path.dirname(res.path), path.join(dataDir, "spills"));
      assert.equal(readFileSync(res.path, "utf8"), "hello spill");
      if (process.platform !== "win32") {
        assert.equal(lstatSync(res.path).mode & 0o777, 0o600);
      }

      // Prunes oldest files
      const second = await spillPort.writeSpill("second", "2");
      const third = await spillPort.writeSpill("third", "3");
      utimesSync(res.path, new Date(10_000), new Date(10_000));
      utimesSync(second.path, new Date(20_000), new Date(20_000));
      utimesSync(third.path, new Date(30_000), new Date(30_000));
      const pruned = await spillPort.pruneOldSpills?.(2);
      assert.equal(pruned, 1);
      assert.equal(existsSync(res.path), false);
      assert.equal(existsSync(second.path), true);
      assert.equal(existsSync(third.path), true);

      // ACI formatting: concise <= 1500 chars with spill handle
      const huge = [
        formatKv([
          ["base", "main"],
          ["findings", 100],
        ]),
        formatToonTable(
          "findings",
          ["severity", "rule", "path", "evidence"],
          Array.from({ length: 60 }, (_, idx) => [
            "P1",
            "silent_catch",
            `src/file_${idx}.ts`,
            `empty catch block number ${idx} with extra diagnostic detail`,
          ]),
        ),
      ].join("\n");
      assert.ok(huge.length > DEFAULT_CONCISE_LIMIT);

      const concise = await formatAciOutput({
        text: huge,
        format: "concise",
        spillName: "huge-audit",
        spillPort,
      });
      assert.ok(concise.length <= DEFAULT_CONCISE_LIMIT);
      assert.match(concise, /truncated: true/);
      assert.match(concise, /spill: .+\/spills\//);

      // Detailed > 4000 also spills cleanly
      const detailed = await formatAciOutput({
        text: "x".repeat(4500),
        format: "detailed",
        spillName: "huge-detailed",
        spillPort,
      });
      assert.match(detailed, /truncated: true/);
      const spillMatch = /^spill: (.+)$/mu.exec(detailed);
      assert.ok(spillMatch?.[1]);
      assert.equal(readFileSync(spillMatch[1], "utf8").length, 4500);

      // Error formatting stays compact 2 lines
      const errText = formatAciError(new Error("ROLE_FORBIDDEN: scenario_add blocked"));
      assert.equal(errText, "error: ROLE_FORBIDDEN\nhint: scenario_add blocked");
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });

  it("blocks concurrent cross-process replay, excessive TTL, and insecure nonce stores", async () => {
    const repoDir = makeTempDir("belay-auth-race-repo-");
    const keysDir = makeTempDir("belay-auth-race-keys-");
    try {
      const pair = makeEd25519Pair();
      addTrustedKey({ keyId: "human-race", publicKeyPem: pair.publicKey, keysDir });
      const now = Date.now();
      const scopeDigest = "c".repeat(64);
      const authority = createLocalAuthorityPort({ keysDir, nowMs: () => now });

      // P1-2: reject far-future expiresAt (non-expiring credential)
      const foreverProof = signAuthorityProof(
        {
          keyId: "human-race",
          action: "p0_waiver",
          scopeDigest,
          nonce: "chal_forever",
          repoPath: repoDir,
          expiresAt: Number.MAX_SAFE_INTEGER,
        },
        pair.privateKey,
      );
      const foreverRes = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce: "chal_forever",
        trustedChannel: true,
        proof: foreverProof,
      });
      assert.equal(foreverRes.granted, false);
      assert.equal(foreverRes.reason, "PROOF_TTL_EXCEEDED");

      // P0-2: real 2-process concurrent replay race grants at most 1
      const raceProof = signAuthorityProof(
        {
          keyId: "human-race",
          action: "p0_waiver",
          scopeDigest,
          nonce: "race-nonce-1",
          repoPath: repoDir,
          expiresAt: now + 60_000,
        },
        pair.privateKey,
      );
      const authorityUrl = pathToFileURL(path.resolve("src/adapters/local/authority.ts")).href;
      const workerCode = `
        import { createLocalAuthorityPort } from ${JSON.stringify(authorityUrl)};
        const payload = JSON.parse(process.argv[1]);
        const port = createLocalAuthorityPort({ keysDir: payload.keysDir });
        const res = await port.authorize("p0_waiver", {
          repoPath: payload.repoDir,
          scopeDigest: payload.scopeDigest,
          nonce: payload.nonce,
          trustedChannel: true,
          proof: payload.proof,
        });
        process.stdout.write(JSON.stringify(res));
      `;
      const argJson = JSON.stringify({
        keysDir,
        repoDir,
        scopeDigest,
        nonce: "race-nonce-1",
        proof: raceProof,
      });

      const runWorker = () =>
        new Promise<{ granted: boolean; reason?: string }>((resolve, reject) => {
          const child = spawn(
            process.execPath,
            ["--input-type=module", "-e", workerCode, argJson],
            {
              stdio: ["ignore", "pipe", "pipe"],
            },
          );
          let stdout = "";
          let stderr = "";
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            reject(new Error("authority race worker timed out"));
          }, 15_000);
          child.stdout.on("data", (c: Buffer) => {
            stdout += c.toString("utf8");
          });
          child.stderr.on("data", (c: Buffer) => {
            stderr += c.toString("utf8");
          });
          child.once("error", (err) => {
            clearTimeout(timer);
            reject(err);
          });
          child.once("close", (code) => {
            clearTimeout(timer);
            if (code !== 0) {
              reject(new Error(`worker exit ${code}: ${stderr}`));
              return;
            }
            resolve(JSON.parse(stdout) as { granted: boolean; reason?: string });
          });
        });

      const [r1, r2] = await Promise.all([runWorker(), runWorker()]);
      const grantedCount = [r1, r2].filter((r) => r.granted).length;
      assert.equal(grantedCount, 1, `expected exactly 1 grant, got ${JSON.stringify([r1, r2])}`);
      const loser = [r1, r2].find((r) => !r.granted);
      assert.equal(loser?.reason, "NONCE_REPLAYED");

      // P1-2: reject insecure mode and symlinked consumed-nonces.json
      const noncesPath = path.join(keysDir, "consumed-nonces.json");
      if (process.platform !== "win32") {
        chmodSync(noncesPath, 0o644);
        const freshProof = signAuthorityProof(
          {
            keyId: "human-race",
            action: "p0_waiver",
            scopeDigest,
            nonce: "chal_badmode",
            repoPath: repoDir,
            expiresAt: now + 60_000,
          },
          pair.privateKey,
        );
        const badModeRes = await authority.authorize("p0_waiver", {
          repoPath: repoDir,
          scopeDigest,
          nonce: "chal_badmode",
          trustedChannel: true,
          proof: freshProof,
        });
        assert.equal(badModeRes.granted, false);
        assert.match(badModeRes.reason ?? "", /UNTRUSTED_NONCE_STORE/);
      }
      const symTarget = path.join(repoDir, "fake-nonces.json");
      writeFileSync(symTarget, '{"nonces":{}}', { mode: 0o600 });
      rmSync(noncesPath, { force: true });
      symlinkSync(symTarget, noncesPath);
      const symProof = signAuthorityProof(
        {
          keyId: "human-race",
          action: "p0_waiver",
          scopeDigest,
          nonce: "chal_sym",
          repoPath: repoDir,
          expiresAt: now + 60_000,
        },
        pair.privateKey,
      );
      const symRes = await authority.authorize("p0_waiver", {
        repoPath: repoDir,
        scopeDigest,
        nonce: "chal_sym",
        trustedChannel: true,
        proof: symProof,
      });
      assert.equal(symRes.granted, false);
      assert.match(symRes.reason ?? "", /UNTRUSTED_NONCE_STORE/);
    } finally {
      rmSync(repoDir, { recursive: true, force: true });
      rmSync(keysDir, { recursive: true, force: true });
    }
  });

  it("tightens 0777 spills dir, guards NaN prune, auto-prunes on write, and redacts secrets", async () => {
    const dataDir = makeTempDir("belay-spill-harden-");
    try {
      const spillsDir = path.join(dataDir, "spills");
      mkdirSync(spillsDir, { recursive: true });
      if (process.platform !== "win32") {
        chmodSync(spillsDir, 0o777);
      }
      const spillPort = createLocalSpillPort(dataDir);
      const first = await spillPort.writeSpill("s1", "hello");
      if (process.platform !== "win32") {
        assert.equal(lstatSync(spillsDir).mode & 0o777, 0o700);
      }
      await spillPort.writeSpill("s2", "world");
      const prunedNan = await spillPort.pruneOldSpills?.(Number.NaN);
      assert.equal(prunedNan, 0);
      assert.equal(existsSync(first.path), true);

      // Auto-prunes on writeSpill (default cap = 50)
      for (let i = 0; i < 53; i += 1) {
        await spillPort.writeSpill(`item-${i}`, `body-${i}`);
      }
      const remaining = readdirSync(spillsDir).filter((f) => !f.startsWith("."));
      assert.ok(remaining.length <= 50, `expected <= 50 spills, got ${remaining.length}`);

      // Secret redaction in redactSecrets, spill preview, ACI spill header, and formatAciError
      const fakePem = [
        "-----BEGIN PRIVATE KEY-----",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
        "-----END PRIVATE KEY-----",
      ].join("\n");
      const fakeSk = "sk-proj-1234567890abcdefghij";
      const fakeGhp = "ghp_1234567890abcdefghijklmnop";
      const secretPayload = `Bearer mySecretToken12345 BELAY_SEAT_TOKEN=seatval999 ${fakeSk} ${fakeGhp}\n${fakePem}`;
      const redacted = redactSecrets(secretPayload);
      assert.equal(redacted.includes("mySecretToken12345"), false);
      assert.equal(redacted.includes("seatval999"), false);
      assert.equal(redacted.includes(fakeSk), false);
      assert.equal(redacted.includes(fakeGhp), false);
      assert.equal(redacted.includes("MIIEvQIBADAN"), false);

      const spilledSecret = await spillPort.writeSpill("secret-preview", secretPayload);
      assert.equal(spilledSecret.preview.includes("mySecretToken12345"), false);
      assert.equal(spilledSecret.preview.includes("seatval999"), false);
      assert.equal(spilledSecret.preview.includes(fakeSk), false);

      const aciSpilled = await formatAciOutput({
        text: `${secretPayload}\n${"z".repeat(2000)}`,
        format: "concise",
        spillName: "secret-aci",
        spillPort,
      });
      assert.equal(aciSpilled.includes("mySecretToken12345"), false);
      assert.equal(aciSpilled.includes("seatval999"), false);
      assert.equal(aciSpilled.includes(fakeSk), false);
      assert.equal(aciSpilled.includes(fakeGhp), false);
      assert.equal(aciSpilled.includes("MIIEvQIBADAN"), false);

      const errRedacted = formatAciError(
        new Error(`AUTH_FAILED: Bearer mySecretToken12345 ${fakeSk}`),
      );
      assert.equal(errRedacted.includes("mySecretToken12345"), false);
      assert.equal(errRedacted.includes(fakeSk), false);
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });
});
