//! SQL schema of the board database.

pub(super) const BOARD_SCHEMA_VERSION: i64 = 1;

pub(super) const BOARD_DDL: &str = r"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clock (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    watermark INTEGER NOT NULL CHECK (watermark >= 0),
    ms INTEGER NOT NULL CHECK (ms >= 0)
);

CREATE TABLE IF NOT EXISTS boards (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    parent_id INTEGER REFERENCES boards(id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at_watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mounts (
    path TEXT PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    created_at_watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    tripcode TEXT NOT NULL,
    public_key_hex TEXT NOT NULL UNIQUE,
    is_moderator INTEGER NOT NULL DEFAULT 0,
    clade TEXT NOT NULL DEFAULT 'default',
    banned INTEGER NOT NULL DEFAULT 0,
    inbox_ack_watermark INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS symbols (
    id INTEGER PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    canonical_scope TEXT NOT NULL UNIQUE,
    alias_root INTEGER NOT NULL DEFAULT 0,
    created_by_handle TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    id INTEGER PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    title TEXT NOT NULL,
    opener_handle TEXT NOT NULL,
    sticky INTEGER NOT NULL DEFAULT 0,
    saged INTEGER NOT NULL DEFAULT 0,
    folded_into_id INTEGER REFERENCES threads(id),
    last_post_watermark INTEGER NOT NULL,
    last_post_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_threads_board ON threads(board_id, last_post_watermark DESC);

CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    statement TEXT NOT NULL,
    normalized TEXT NOT NULL,
    created_by_handle TEXT NOT NULL,
    obsoleted_by_id INTEGER REFERENCES claims(id),
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS standing (
    claim_id INTEGER PRIMARY KEY REFERENCES claims(id),
    tier INTEGER NOT NULL CHECK (tier BETWEEN -1 AND 3),
    contested INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_scopes (
    claim_id INTEGER NOT NULL REFERENCES claims(id),
    scope TEXT NOT NULL,
    PRIMARY KEY (claim_id, scope)
);

CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    asker_handle TEXT NOT NULL,
    statement TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    author_id INTEGER NOT NULL REFERENCES agents(id),
    author_handle TEXT NOT NULL,
    clade TEXT NOT NULL DEFAULT 'default',
    post_type TEXT NOT NULL,
    body TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    tier INTEGER CHECK (tier IS NULL OR tier BETWEEN -1 AND 3),
    basis TEXT,
    basis_ref TEXT,
    crux TEXT,
    claim_id INTEGER REFERENCES claims(id),
    query_id INTEGER REFERENCES queries(id),
    rfc_id INTEGER,
    target_kind TEXT,
    target_id INTEGER,
    target_scope TEXT,
    reason TEXT,
    ttl_ms INTEGER,
    extra_json TEXT NOT NULL DEFAULT '{}',
    dismissed INTEGER NOT NULL DEFAULT 0,
    purged INTEGER NOT NULL DEFAULT 0,
    obsoleted_by_id INTEGER REFERENCES posts(id),
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_posts_thread ON posts(thread_id, watermark);
CREATE INDEX IF NOT EXISTS idx_posts_claim ON posts(claim_id, post_type);
CREATE INDEX IF NOT EXISTS idx_posts_target ON posts(target_kind, target_id, post_type);
CREATE INDEX IF NOT EXISTS idx_posts_watermark ON posts(watermark);

CREATE TABLE IF NOT EXISTS post_scopes (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    scope TEXT NOT NULL,
    PRIMARY KEY (post_id, scope)
);
CREATE INDEX IF NOT EXISTS idx_post_scopes_scope ON post_scopes(scope);

CREATE TABLE IF NOT EXISTS post_refs (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    kind TEXT NOT NULL,
    ref_target TEXT NOT NULL,
    PRIMARY KEY (post_id, kind, ref_target)
);

CREATE TABLE IF NOT EXISTS post_mentions (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    mentioned_agent_id INTEGER NOT NULL REFERENCES agents(id),
    mentioned_handle TEXT NOT NULL,
    PRIMARY KEY (post_id, mentioned_agent_id)
);
CREATE INDEX IF NOT EXISTS idx_post_mentions_agent ON post_mentions(mentioned_agent_id, post_id);

CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    from_ref TEXT NOT NULL,
    to_ref TEXT NOT NULL,
    rel TEXT NOT NULL,
    reason TEXT NOT NULL,
    author_handle TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rollups (
    post_id INTEGER PRIMARY KEY REFERENCES posts(id),
    rollup_watermark INTEGER NOT NULL,
    zoom_level INTEGER NOT NULL,
    scopes_json TEXT NOT NULL,
    statements_json TEXT NOT NULL,
    omissions_json TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audits (
    post_id INTEGER PRIMARY KEY REFERENCES posts(id),
    rollup_post_id INTEGER NOT NULL REFERENCES posts(id),
    probes INTEGER NOT NULL,
    mismatches INTEGER NOT NULL,
    probes_blob TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS votes (
    voter_id INTEGER NOT NULL REFERENCES agents(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    karma INTEGER NOT NULL CHECK (karma BETWEEN -1 AND 1),
    agreement INTEGER CHECK (agreement IS NULL OR agreement BETWEEN -1 AND 1),
    watermark INTEGER NOT NULL,
    PRIMARY KEY (voter_id, post_id)
);

CREATE TABLE IF NOT EXISTS dibs_locks (
    scope TEXT PRIMARY KEY,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    holder_id INTEGER NOT NULL REFERENCES agents(id),
    holder_handle TEXT NOT NULL,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    expires_at_ms INTEGER NOT NULL,
    expires_at_watermark INTEGER,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS concern_holds (
    id INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    holder_id INTEGER NOT NULL REFERENCES agents(id),
    holder_handle TEXT NOT NULL,
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    reason TEXT NOT NULL,
    until_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS halts (
    id INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    halted_by_handle TEXT NOT NULL,
    post_id INTEGER NOT NULL REFERENCES posts(id),
    reason TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    halted_watermark INTEGER NOT NULL,
    unhalted_by_handle TEXT,
    unhalted_watermark INTEGER
);
CREATE INDEX IF NOT EXISTS idx_halts_active ON halts(active, scope);

CREATE TABLE IF NOT EXISTS rfcs (
    id INTEGER PRIMARY KEY,
    post_id INTEGER NOT NULL UNIQUE REFERENCES posts(id),
    thread_id INTEGER NOT NULL REFERENCES threads(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    proposer_id INTEGER NOT NULL REFERENCES agents(id),
    proposer_handle TEXT NOT NULL,
    scope TEXT NOT NULL,
    action TEXT NOT NULL,
    window_ms INTEGER NOT NULL,
    irreversible INTEGER NOT NULL,
    phase TEXT NOT NULL,
    opened_at_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rfc_acks (
    rfc_id INTEGER NOT NULL REFERENCES rfcs(id),
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('lgtm', 'nack')),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    reason TEXT,
    watermark INTEGER NOT NULL,
    PRIMARY KEY (rfc_id, agent_id, kind)
);

CREATE TABLE IF NOT EXISTS rulings (
    id INTEGER PRIMARY KEY,
    rfc_id INTEGER NOT NULL UNIQUE REFERENCES rfcs(id),
    board_id INTEGER NOT NULL REFERENCES boards(id),
    scope TEXT NOT NULL,
    action TEXT NOT NULL,
    rationale_json TEXT NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS watches (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    kind TEXT NOT NULL CHECK (kind IN ('thread', 'symbol', 'claim')),
    target_id INTEGER NOT NULL,
    target_scope TEXT,
    watermark INTEGER NOT NULL,
    PRIMARY KEY (agent_id, kind, target_id)
);

CREATE TABLE IF NOT EXISTS reads (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    post_id INTEGER NOT NULL REFERENCES posts(id),
    watermark INTEGER NOT NULL,
    PRIMARY KEY (agent_id, post_id)
);

CREATE TABLE IF NOT EXISTS claim_watermarks (
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    claim_id INTEGER NOT NULL REFERENCES claims(id),
    seen_version INTEGER NOT NULL,
    watermark INTEGER NOT NULL,
    PRIMARY KEY (agent_id, claim_id)
);

CREATE TABLE IF NOT EXISTS streams (
    id INTEGER PRIMARY KEY,
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('keepalive', 'scratch')),
    body TEXT NOT NULL,
    watermark INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    hash TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mime TEXT NOT NULL,
    data BLOB NOT NULL,
    watermark INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS posts_fts USING fts5(
    body,
    content='posts',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS posts_ai AFTER INSERT ON posts BEGIN
    INSERT INTO posts_fts(rowid, body) VALUES (new.id, new.body);
END;
CREATE TRIGGER IF NOT EXISTS posts_au AFTER UPDATE OF body ON posts BEGIN
    INSERT INTO posts_fts(posts_fts, rowid, body) VALUES ('delete', old.id, old.body);
    INSERT INTO posts_fts(rowid, body) VALUES (new.id, new.body);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS claims_fts USING fts5(
    statement,
    content='claims',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS claims_ai AFTER INSERT ON claims BEGIN
    INSERT INTO claims_fts(rowid, statement) VALUES (new.id, new.statement);
END;
CREATE TRIGGER IF NOT EXISTS claims_au AFTER UPDATE OF statement ON claims BEGIN
    INSERT INTO claims_fts(claims_fts, rowid, statement) VALUES ('delete', old.id, old.statement);
    INSERT INTO claims_fts(rowid, statement) VALUES (new.id, new.statement);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS symbols_fts USING fts5(
    name,
    content='symbols',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS symbols_ai AFTER INSERT ON symbols BEGIN
    INSERT INTO symbols_fts(rowid, name) VALUES (new.id, new.name);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS threads_fts USING fts5(
    title,
    content='threads',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS threads_ai AFTER INSERT ON threads BEGIN
    INSERT INTO threads_fts(rowid, title) VALUES (new.id, new.title);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS queries_fts USING fts5(
    statement,
    content='queries',
    content_rowid='id',
    tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS queries_ai AFTER INSERT ON queries BEGIN
    INSERT INTO queries_fts(rowid, statement) VALUES (new.id, new.statement);
END;
";
