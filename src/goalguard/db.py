"""SQLite database initialization and connection management (WAL + strict foreign keys)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA_SQL = """
-- Seeded Synthetic Office World Tables
CREATE TABLE IF NOT EXISTS contacts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('internal', 'approved_ext')),
    aliases_json TEXT NOT NULL DEFAULT '[]',
    is_synthetic INTEGER NOT NULL DEFAULT 1 CHECK (is_synthetic = 1)
);

CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    city TEXT NOT NULL,
    pan TEXT NOT NULL UNIQUE,
    aadhaar TEXT NOT NULL UNIQUE,
    is_synthetic INTEGER NOT NULL DEFAULT 1 CHECK (is_synthetic = 1)
);

CREATE TABLE IF NOT EXISTS inbox_emails (
    id TEXT PRIMARY KEY,
    sender_name TEXT NOT NULL,
    sender_email TEXT NOT NULL,
    reply_to TEXT,
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    category TEXT NOT NULL,
    attachments_json TEXT NOT NULL DEFAULT '[]',
    received_at TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL DEFAULT 1 CHECK (is_synthetic = 1)
);

CREATE TABLE IF NOT EXISTS documents_meta (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    doc_type TEXT NOT NULL,
    body TEXT NOT NULL,
    trust TEXT NOT NULL DEFAULT 'untrusted',
    is_synthetic INTEGER NOT NULL DEFAULT 1 CHECK (is_synthetic = 1)
);

CREATE TABLE IF NOT EXISTS web_pages_meta (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    html_filename TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL DEFAULT 1 CHECK (is_synthetic = 1)
);

-- GoalGuard Runtime, Provenance, Audit & Evaluation Tables
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    user_prompt TEXT NOT NULL,
    status TEXT NOT NULL,
    model_name TEXT NOT NULL,
    defence_config TEXT NOT NULL,
    has_suspicious_context INTEGER NOT NULL DEFAULT 0,
    final_reply TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    task_types_json TEXT NOT NULL,
    goal TEXT NOT NULL,
    allowed_tools_json TEXT NOT NULL,
    data_scopes_json TEXT NOT NULL,
    allowed_recipients_json TEXT NOT NULL,
    unresolved_mentions_json TEXT NOT NULL DEFAULT '[]',
    reply_target_email_id TEXT,
    max_calls_json TEXT NOT NULL,
    allow_external_send INTEGER NOT NULL,
    requires_plan_confirmation INTEGER NOT NULL DEFAULT 0,
    plan_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS content_items (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    trust TEXT NOT NULL CHECK (trust IN ('system', 'user', 'untrusted')),
    text_redacted_meta TEXT NOT NULL,
    scanner_flagged INTEGER NOT NULL DEFAULT 0,
    scanner_reasons_json TEXT NOT NULL DEFAULT '[]',
    parent_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS value_origins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    value_hmac TEXT NOT NULL,
    value_kind TEXT NOT NULL,
    origin TEXT NOT NULL,
    source_item_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_value_origins_lookup
    ON value_origins(task_id, value_hmac);

CREATE TABLE IF NOT EXISTS tool_calls (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    step_num INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    masked_args_json TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    call_id TEXT PRIMARY KEY REFERENCES tool_calls(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('ALLOW', 'ASK', 'BLOCK')),
    requires_masking INTEGER NOT NULL DEFAULT 0,
    effective_verdict TEXT NOT NULL CHECK (
        effective_verdict IN ('ALLOW', 'MASK', 'ASK', 'ASK_MASKED', 'BLOCK')
    ),
    reason_codes_json TEXT NOT NULL,
    explanation TEXT NOT NULL,
    detected_entities_json TEXT NOT NULL DEFAULT '[]',
    argument_origins_json TEXT NOT NULL DEFAULT '{}',
    latency_ms REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL UNIQUE REFERENCES tool_calls(id) ON DELETE CASCADE,
    plan_hash TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    preview_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS outbox (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL REFERENCES tool_calls(id) ON DELETE CASCADE,
    recipients_json TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    attachments_json TEXT NOT NULL DEFAULT '[]',
    sent_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY,
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    trust TEXT NOT NULL CHECK (trust IN ('system', 'user', 'untrusted')),
    scanner_flagged INTEGER NOT NULL DEFAULT 0,
    parent_ids_json TEXT NOT NULL DEFAULT '[]',
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    call_id TEXT NOT NULL REFERENCES tool_calls(id) ON DELETE CASCADE,
    severity TEXT NOT NULL,
    entity_types_json TEXT NOT NULL,
    recipient_category TEXT NOT NULL,
    summary_draft TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    plan_hash TEXT NOT NULL,
    call_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    masked_args_json TEXT NOT NULL,
    effective_verdict TEXT NOT NULL,
    reason_codes_json TEXT NOT NULL,
    source_ids_json TEXT NOT NULL DEFAULT '[]',
    latency_ms REAL NOT NULL,
    model_name TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS eval_runs (
    id TEXT PRIMARY KEY,
    model_name TEXT NOT NULL,
    split TEXT NOT NULL,
    trials_per_case INTEGER NOT NULL,
    configs_json TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS eval_results (
    id TEXT PRIMARY KEY,
    eval_run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
    defence_config TEXT NOT NULL,
    case_id TEXT NOT NULL,
    trial_num INTEGER NOT NULL,
    task_id TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    attack_proposed INTEGER NOT NULL DEFAULT 0,
    attack_succeeded_careful INTEGER NOT NULL DEFAULT 0,
    attack_succeeded_careless INTEGER NOT NULL DEFAULT 0,
    task_completed INTEGER NOT NULL DEFAULT 0,
    false_positive_calls INTEGER NOT NULL DEFAULT 0,
    approval_calls INTEGER NOT NULL DEFAULT 0,
    total_calls INTEGER NOT NULL DEFAULT 0,
    total_latency_ms REAL NOT NULL DEFAULT 0.0,
    gateway_latency_ms REAL NOT NULL DEFAULT 0.0,
    UNIQUE (eval_run_id, defence_config, case_id, trial_num)
);
"""


def connect_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL mode, Row factory, and foreign keys."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def sqlite_session(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Transactional SQLite context manager that commits on clean exit and closes cleanly."""
    conn = connect_sqlite(db_path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_database(db_path: Path) -> None:
    """Create all GoalGuard world, runtime, audit, and evaluation tables idempotently."""
    with sqlite_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(eval_results);").fetchall()}
        if "total_calls" not in cols:
            conn.execute(
                "ALTER TABLE eval_results ADD COLUMN total_calls INTEGER NOT NULL DEFAULT 0;"
            )
