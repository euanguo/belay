import { readFileSync } from "node:fs";
import path from "node:path";
import type { Command } from "commander";
import { addTrustedKey, initLocalKeyPair, listTrustedKeys } from "../../adapters/local/keys.ts";

export function registerKeysCommands(program: Command): void {
  const keys = program
    .command("keys")
    .description("Manage out-of-repo Ed25519 receipt verification keys");

  keys
    .command("init")
    .description("Generate a local Ed25519 key pair in the out-of-repo keyring")
    .option("--id <keyId>", "Key identifier")
    .option("--keys-dir <dir>", "Out-of-repo keys directory override")
    .action((opts: { id?: string; keysDir?: string }) => {
      const result = initLocalKeyPair({
        ...(opts.id !== undefined ? { keyId: opts.id } : {}),
        ...(opts.keysDir !== undefined ? { keysDir: opts.keysDir } : {}),
      });
      console.log(
        `keys init: id=${result.keyId} dir=${result.keysDir} trusted=${result.trustedKeysPath}`,
      );
    });

  keys
    .command("list")
    .description("List trusted Ed25519 public keys")
    .option("--keys-dir <dir>", "Out-of-repo keys directory override")
    .option("--json", "Emit JSON output")
    .action((opts: { keysDir?: string; json?: boolean }) => {
      const entries = listTrustedKeys(opts.keysDir);
      if (opts.json) {
        console.log(JSON.stringify(entries, null, 2));
        return;
      }
      console.log(`keys[${entries.length}]:`);
      for (const entry of entries) {
        console.log(`  ${entry.keyId}`);
      }
    });

  keys
    .command("add")
    .description("Add an Ed25519 public key PEM file to the out-of-repo trusted keyring")
    .requiredOption("--id <keyId>", "Key identifier")
    .requiredOption("--public-key <pemPath>", "Path to Ed25519 public key PEM file")
    .option("--keys-dir <dir>", "Out-of-repo keys directory override")
    .action((opts: { id: string; publicKey: string; keysDir?: string }) => {
      const pem = readFileSync(path.resolve(opts.publicKey), "utf8");
      const added = addTrustedKey({
        keyId: opts.id,
        publicKeyPem: pem,
        ...(opts.keysDir !== undefined ? { keysDir: opts.keysDir } : {}),
      });
      console.log(`keys add: id=${added.keyId} trusted=${added.keysPath}`);
    });
}
