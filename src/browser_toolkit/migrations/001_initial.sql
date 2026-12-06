CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS automation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_type TEXT NOT NULL CHECK (workflow_type IN ('form', 'download', 'monitor')),
    workflow_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'changed', 'failed')),
    duration_ms INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    artifact_path TEXT,
    ran_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_automation_runs_ran_at
    ON automation_runs (ran_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_automation_runs_type
    ON automation_runs (workflow_type, ran_at DESC);

CREATE TABLE IF NOT EXISTS monitor_snapshots (
    target_id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    last_status_code INTEGER,
    last_content_hash TEXT,
    last_text_excerpt TEXT,
    last_checked_at TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0
);
