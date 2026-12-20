import { z } from "zod";

export const SessionIdSchema = z
  .string()
  .trim()
  .regex(/^ses_[a-z0-9]{6,32}$/u, "expected ses_<id>");
export type SessionId = z.infer<typeof SessionIdSchema>;

export const ScenarioIdSchema = z
  .string()
  .trim()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._:#/-]{0,127}$/u, "invalid scenarioId");
export type ScenarioId = z.infer<typeof ScenarioIdSchema>;

export const DebtIdSchema = z
  .string()
  .trim()
  .regex(/^dbt_[a-z0-9]{6,32}$/u, "expected dbt_<id>");
export type DebtId = z.infer<typeof DebtIdSchema>;

export const Sha256HexSchema = z
  .string()
  .trim()
  .regex(/^[a-f0-9]{64}$/iu, "expected 64-char SHA-256 hex");
export type Sha256Hex = z.infer<typeof Sha256HexSchema>;

export const GitCommitShaSchema = z
  .string()
  .trim()
  .regex(/^[a-f0-9]{7,64}$/iu, "expected git SHA hex");
export type GitCommitSha = z.infer<typeof GitCommitShaSchema>;
