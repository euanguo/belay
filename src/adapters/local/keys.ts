import { createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { z } from "zod";
import { BELAY_BRANDING } from "../../domain/index.ts";
import { generateEd25519KeyPair } from "../../host/crypto/receipt-signing.ts";
import { writeFileAtomic } from "../../host/support/fs-safe.ts";

const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}$/u;
const TRUSTED_KEYS_FILENAME = "trusted-keys.json";
const DEFAULT_KEY_ID = "local-ed25519";

const TrustedKeysFileSchema = z.strictObject({
  keys: z.record(z.string().regex(KEY_ID_PATTERN), z.string().trim().min(1)),
});

export interface TrustedKeyEntry {
  readonly keyId: string;
  readonly publicKeyPem: string;
}

export interface InitLocalKeyPairResult {
  readonly keyId: string;
  readonly keysDir: string;
  readonly privateKeyPath: string;
  readonly publicKeyPath: string;
  readonly trustedKeysPath: string;
}

function assertValidKeyId(keyId: string): string {
  const trimmed = keyId.trim();
  if (!KEY_ID_PATTERN.test(trimmed)) {
    throw new Error(`Invalid keyId: ${keyId}`);
  }
  return trimmed;
}

function assertEd25519PublicKeyPem(pem: string): string {
  const normalized = pem.trim();
  const keyObj = createPublicKey(normalized);
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected Ed25519 public key, received ${keyObj.asymmetricKeyType ?? "none"}`);
  }
  return `${normalized}\n`;
}

/**
 * Resolves the out-of-repo Belay trust keyring directory.
 * Defaults to `~/.config/belay` (overridable via `BELAY_KEYS_DIR` or explicit arg).
 */
export function resolveBelayKeysDir(overrideDir?: string): string {
  if (overrideDir !== undefined && overrideDir.trim().length > 0) {
    return path.resolve(overrideDir.trim());
  }
  const envDir = process.env.BELAY_KEYS_DIR?.trim();
  if (envDir && envDir.length > 0) {
    return path.resolve(envDir);
  }
  return path.join(homedir(), ".config", BELAY_BRANDING.id);
}

function trustedKeysFilePath(keysDir?: string): string {
  return path.join(resolveBelayKeysDir(keysDir), TRUSTED_KEYS_FILENAME);
}

export function loadTrustedKeys(keysDir?: string): Record<string, string> {
  const filePath = trustedKeysFilePath(keysDir);
  if (!existsSync(filePath)) {
    return {};
  }
  const raw = readFileSync(filePath, "utf8");
  const parsed = TrustedKeysFileSchema.parse(JSON.parse(raw));
  return { ...parsed.keys };
}

export function listTrustedKeys(keysDir?: string): readonly TrustedKeyEntry[] {
  const keys = loadTrustedKeys(keysDir);
  return Object.keys(keys)
    .sort()
    .map((keyId) => ({
      keyId,
      publicKeyPem: keys[keyId] ?? "",
    }));
}

export function addTrustedKey(input: {
  readonly keyId: string;
  readonly publicKeyPem: string;
  readonly keysDir?: string;
}): { readonly keysPath: string; readonly keyId: string } {
  const keyId = assertValidKeyId(input.keyId);
  const publicKeyPem = assertEd25519PublicKeyPem(input.publicKeyPem);
  const dir = resolveBelayKeysDir(input.keysDir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const keys = loadTrustedKeys(dir);
  const existing = Object.hasOwn(keys, keyId) ? keys[keyId] : undefined;
  if (existing !== undefined && existing.trim() !== publicKeyPem.trim()) {
    throw new Error(`Trusted key "${keyId}" already exists with a different public key`);
  }
  keys[keyId] = publicKeyPem;

  const keysPath = path.join(dir, TRUSTED_KEYS_FILENAME);
  writeFileAtomic(keysPath, `${JSON.stringify({ keys }, null, 2)}\n`, { mode: 0o600 });
  return { keysPath, keyId };
}

/**
 * Generates a local Ed25519 key pair in the out-of-repo keys directory,
 * stores the private key with mode `0600`, and registers the public key in
 * `trusted-keys.json`. Refuses to overwrite an existing private key.
 */
export function initLocalKeyPair(input?: {
  readonly keyId?: string;
  readonly keysDir?: string;
}): InitLocalKeyPairResult {
  const keyId = assertValidKeyId(input?.keyId ?? DEFAULT_KEY_ID);
  const dir = resolveBelayKeysDir(input?.keysDir);
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const privateKeyPath = path.join(dir, `${keyId}.key`);
  const publicKeyPath = path.join(dir, `${keyId}.pub`);
  if (existsSync(privateKeyPath)) {
    throw new Error(`Private key already exists at ${privateKeyPath}`);
  }

  const pair = generateEd25519KeyPair();
  writeFileAtomic(privateKeyPath, pair.privateKeyPem, { mode: 0o600 });
  writeFileAtomic(publicKeyPath, pair.publicKeyPem, { mode: 0o644 });
  const { keysPath } = addTrustedKey({ keyId, publicKeyPem: pair.publicKeyPem, keysDir: dir });

  return {
    keyId,
    keysDir: dir,
    privateKeyPath,
    publicKeyPath,
    trustedKeysPath: keysPath,
  };
}
