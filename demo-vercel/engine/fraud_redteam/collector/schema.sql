-- Collector schema. Plain SQL that runs on SQLite (stdlib sqlite3) and on Postgres.
-- Timestamps are ISO 8601 UTC strings; JSON payloads are TEXT (JSONB on Postgres if wanted).
-- Card data: only HMAC fingerprint, BIN and last 4 digits. Never a full card number.

CREATE TABLE IF NOT EXISTS runs (
    run_id        TEXT PRIMARY KEY,
    scenario_id   TEXT NOT NULL,
    seed          BIGINT NOT NULL,
    target        TEXT NOT NULL,
    dry_run       BOOLEAN NOT NULL,
    status        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    stop_reason   TEXT,
    scenario_json TEXT NOT NULL,
    rules_json    TEXT NOT NULL,
    rules_hash    TEXT
);

CREATE TABLE IF NOT EXISTS agents (
    run_id         TEXT NOT NULL REFERENCES runs (run_id),
    agent_id       TEXT NOT NULL,
    agent_type     TEXT NOT NULL,
    persona        TEXT NOT NULL,
    is_fraud       BOOLEAN NOT NULL,
    scenario_label TEXT NOT NULL,
    params_json    TEXT NOT NULL,
    PRIMARY KEY (run_id, agent_id)
);

CREATE TABLE IF NOT EXISTS transactions (
    run_id                 TEXT NOT NULL REFERENCES runs (run_id),
    seq                    INTEGER NOT NULL,
    agent_id               TEXT NOT NULL,
    agent_type             TEXT NOT NULL,
    sim_ts                 TEXT NOT NULL,
    wall_ts                TEXT NOT NULL,
    action_kind            TEXT NOT NULL,
    method                 TEXT,
    amount_minor           BIGINT,
    currency               TEXT,
    card_fingerprint       TEXT,
    card_bin               TEXT,
    card_last4             TEXT,
    card_country           TEXT,
    bank_account_ref       TEXT,
    identity_ref           TEXT,
    account_ref            TEXT,
    device_ref             TEXT,
    ip                     TEXT,
    ip_country             TEXT,
    billing_country        TEXT,
    shipping_country       TEXT,
    payment_id             TEXT,
    status                 TEXT,
    decision               TEXT,
    reason_code            TEXT,
    three_ds_passed        BOOLEAN,
    final_status           TEXT NOT NULL,
    settlement_rail        TEXT,
    settlement_status      TEXT,
    settlement_ref         TEXT,
    settlement_live        BOOLEAN NOT NULL,
    settlement_detail_json TEXT NOT NULL,
    is_fraud               BOOLEAN NOT NULL,
    scenario_label         TEXT NOT NULL,
    is_warmup              BOOLEAN NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE INDEX IF NOT EXISTS ix_transactions_run_agent ON transactions (run_id, agent_id);
CREATE INDEX IF NOT EXISTS ix_runs_started_at ON runs (started_at);
