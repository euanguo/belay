/** Clean greenfield v1 single-baseline DDL (5 minimal primitives; zero legacy migrations). */
export const BELAY_SCHEMA_V1_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS belay_sessions (
    session_id TEXT PRIMARY KEY,
    repo_path TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    base_sha TEXT,
    checkpoint_sha TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_belay_sessions_repo_branch
   ON belay_sessions(repo_path, target_branch, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS belay_acceptance_scenarios (
    session_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    title TEXT NOT NULL,
    expected_producer TEXT NOT NULL,
    required_checks_json TEXT NOT NULL,
    verdict TEXT NOT NULL DEFAULT 'BLOCKED',
    last_receipt_digest TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(session_id, scenario_id),
    FOREIGN KEY(session_id) REFERENCES belay_sessions(session_id) ON DELETE CASCADE
  )`,
  `CREATE INDEX IF NOT EXISTS idx_belay_scenarios_session
   ON belay_acceptance_scenarios(session_id)`,
  `CREATE TABLE IF NOT EXISTS belay_evidence_receipts (
    receipt_digest TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    producer TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    tree_fingerprint_digest TEXT NOT NULL,
    artifact_digest TEXT NOT NULL,
    control_passed INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_belay_receipts_scenario
   ON belay_evidence_receipts(session_id, scenario_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS belay_debt_ledger (
    debt_id TEXT PRIMARY KEY,
    repo_path TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    origin_session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    scope_ref TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    resolved_by TEXT,
    resolved_at INTEGER
  )`,
  `CREATE INDEX IF NOT EXISTS idx_belay_debt_repo_branch
   ON belay_debt_ledger(repo_path, target_branch, resolved_at)`,
  `CREATE TABLE IF NOT EXISTS belay_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_belay_events_session
   ON belay_events(session_id, created_at DESC)`,
];

export function applyBelaySchema(exec: (sql: string) => void): void {
  for (const statement of BELAY_SCHEMA_V1_STATEMENTS) {
    exec(statement);
  }
}
