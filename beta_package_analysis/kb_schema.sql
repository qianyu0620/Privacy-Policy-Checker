-- Artifact knowledge base schema (SQLite, stdlib-only)
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS signatures (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'generic',
    pattern TEXT NOT NULL,
    value TEXT,
    source TEXT NOT NULL DEFAULT 'local',
    confidence REAL NOT NULL DEFAULT 1.0 CHECK (confidence >= 0 AND confidence <= 1),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, kind, pattern, value)
);
CREATE INDEX IF NOT EXISTS idx_signatures_lookup ON signatures(kind, pattern, value);
CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY,
    artifact_key TEXT NOT NULL,
    fact_key TEXT NOT NULL,
    fact_value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'analysis',
    confidence REAL NOT NULL DEFAULT 1.0 CHECK (confidence >= 0 AND confidence <= 1),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(artifact_key, fact_key, fact_value)
);
CREATE INDEX IF NOT EXISTS idx_facts_artifact ON facts(artifact_key);
PRAGMA user_version = 1;
