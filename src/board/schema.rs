//! SQL schema of the board database and its migrations.

use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, params};

use crate::board::error::BoardError;

const BOARD_SCHEMA_VERSION: i64 = 4;

/// `meta` key storing this board database's unique public 32-byte random instance identifier.
pub(super) const META_BOARD_INSTANCE_ID: &str = "board_instance_id_v1";

/// `meta` key storing this board database's private 32-byte CSPRNG secret for session-fallback auth.
pub(super) const META_SESSION_FALLBACK_SECRET: &str = "session_fallback_secret_v1";

/// Version 1. A new board also starts here and then takes the same steps as an old one, so that
/// both have the same schema in the end.
const BOARD_DDL: &str = r"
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

/// Version 2: sub-boards, the workspace of threads, posts and votes, replies, votes with evidence
/// and the memory of a post.
///
/// A reply is always newer than its parent, so the check on `parent_post_id` rules out every cycle.
const FORUM_DDL: &str = r"
CREATE INDEX IF NOT EXISTS idx_threads_channel ON threads(board_channel);
CREATE INDEX IF NOT EXISTS idx_posts_parent ON posts(parent_post_id) WHERE parent_post_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_posts_author ON posts(author_id);
CREATE INDEX IF NOT EXISTS idx_posts_workspace ON posts(workspace);

CREATE TABLE IF NOT EXISTS board_votes (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    voter_id INTEGER NOT NULL REFERENCES agents(id),
    direction INTEGER NOT NULL CHECK (direction BETWEEN -1 AND 1),
    agreement INTEGER CHECK (agreement IS NULL OR agreement BETWEEN -1 AND 1),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    evidence_ref TEXT,
    watermark INTEGER NOT NULL,
    workspace TEXT,
    PRIMARY KEY (post_id, voter_id),
    CHECK (verified = 0 OR (direction <> 0 AND evidence_ref IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS post_error_signatures (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    normalized TEXT NOT NULL,
    signature TEXT NOT NULL,
    PRIMARY KEY (post_id, normalized)
);
CREATE INDEX IF NOT EXISTS idx_post_error_signatures ON post_error_signatures(normalized, post_id);

CREATE TABLE IF NOT EXISTS post_evidence_refs (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    evidence_ref TEXT NOT NULL,
    PRIMARY KEY (post_id, evidence_ref)
);

CREATE TABLE IF NOT EXISTS post_file_hashes (
    post_id INTEGER NOT NULL REFERENCES posts(id),
    path TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    PRIMARY KEY (post_id, path)
);
CREATE INDEX IF NOT EXISTS idx_post_file_hashes ON post_file_hashes(path);

CREATE VIRTUAL TABLE IF NOT EXISTS post_memory_fts USING fts5(
    error_signatures,
    evidence_refs,
    file_paths,
    content='',
    tokenize='unicode61'
);
";

/// Version 3: persisted per-key replay-protection sequence table for detached Ed25519
/// authentication and per-agent scratchpad stream index.
const SIGNED_AUTH_DDL: &str = r"
CREATE TABLE IF NOT EXISTS signed_auth_sequences (
    public_key_hex TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL CHECK (last_seq >= 1),
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_streams_agent_kind ON streams(agent_id, kind, watermark DESC);
";

/// Version 4: persisted RFC `grants` table, per-tripcode rate/budget tables, and moderation
/// metadata support.
const MODERATION_AND_GRANTS_DDL: &str = r"
CREATE TABLE IF NOT EXISTS grants (
    id INTEGER PRIMARY KEY,
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    agent_handle TEXT NOT NULL,
    board_id INTEGER NOT NULL REFERENCES boards(id),
    scope TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('write', 'delete')),
    from_ms INTEGER NOT NULL,
    until_ms INTEGER NOT NULL,
    rfc_id INTEGER NOT NULL REFERENCES rfcs(id),
    granted_by_handle TEXT NOT NULL,
    watermark INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grants_lookup ON grants(agent_id, scope, until_ms);
CREATE INDEX IF NOT EXISTS idx_grants_rfc ON grants(rfc_id);

CREATE TABLE IF NOT EXISTS tripcode_budgets (
    agent_id INTEGER PRIMARY KEY REFERENCES agents(id),
    max_posts_per_window INTEGER NOT NULL CHECK (max_posts_per_window >= 0),
    window_ms INTEGER NOT NULL CHECK (window_ms >= 1),
    remaining_budget INTEGER,
    updated_watermark INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tripcode_rate_events (
    id INTEGER PRIMARY KEY,
    agent_id INTEGER NOT NULL REFERENCES agents(id),
    event_ms INTEGER NOT NULL,
    watermark INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tripcode_rate_agent_ms ON tripcode_rate_events(agent_id, event_ms);
";

/// Bring the database to the current version. Each step can run again on a database that already
/// has it.
pub(super) fn migrate(
    tx: &Transaction<'_>,
    workspace_root: Option<&Path>,
) -> Result<(), BoardError> {
    let found: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if found > BOARD_SCHEMA_VERSION {
        return Err(BoardError::PreconditionFailed(format!(
            "Board schema v{found} is newer than supported v{BOARD_SCHEMA_VERSION}"
        )));
    }
    if found == BOARD_SCHEMA_VERSION {
        return Ok(());
    }
    if found < 1 {
        create_board(tx, workspace_root)?;
    }
    add_forum(tx)?;
    add_signed_auth_state(tx)?;
    add_moderation_and_grants(tx)?;
    tx.execute_batch(&format!("PRAGMA user_version = {BOARD_SCHEMA_VERSION};"))?;
    Ok(())
}

fn add_moderation_and_grants(tx: &Transaction<'_>) -> Result<(), BoardError> {
    if !has_column(tx, "agents", "perms")? {
        tx.execute_batch(
            "ALTER TABLE agents ADD COLUMN perms TEXT NOT NULL DEFAULT 'read,post,vote,turf,garden,rollup,audit'",
        )?;
    }
    if !has_column(tx, "posts", "purge_reason")? {
        tx.execute_batch("ALTER TABLE posts ADD COLUMN purge_reason TEXT")?;
    }
    if !has_column(tx, "posts", "purged_by")? {
        tx.execute_batch("ALTER TABLE posts ADD COLUMN purged_by TEXT")?;
    }
    if !has_column(tx, "posts", "purged_at_watermark")? {
        tx.execute_batch("ALTER TABLE posts ADD COLUMN purged_at_watermark INTEGER")?;
    }
    let rfc_acks_sql: Option<String> = tx
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'rfc_acks'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    if rfc_acks_sql
        .as_deref()
        .is_some_and(|ddl| !ddl.contains("'signoff'"))
    {
        tx.execute_batch(
            "CREATE TABLE rfc_acks_v4 (
                rfc_id INTEGER NOT NULL REFERENCES rfcs(id),
                agent_id INTEGER NOT NULL REFERENCES agents(id),
                agent_handle TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('lgtm', 'nack', 'signoff')),
                post_id INTEGER NOT NULL REFERENCES posts(id),
                reason TEXT,
                watermark INTEGER NOT NULL,
                PRIMARY KEY (rfc_id, agent_id, kind)
             );
             INSERT INTO rfc_acks_v4 (rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark)
             SELECT rfc_id, agent_id, agent_handle, kind, post_id, reason, watermark FROM rfc_acks;
             DROP TABLE rfc_acks;
             ALTER TABLE rfc_acks_v4 RENAME TO rfc_acks;",
        )?;
    }
    tx.execute_batch(MODERATION_AND_GRANTS_DDL)?;
    Ok(())
}

fn generate_random_hex_32() -> Result<String, BoardError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| {
        BoardError::AuthenticationFailed(format!("OS CSPRNG unavailable: {error}"))
    })?;
    Ok(hex::encode(bytes))
}

fn add_signed_auth_state(tx: &Transaction<'_>) -> Result<(), BoardError> {
    tx.execute_batch(SIGNED_AUTH_DDL)?;
    for key in [META_BOARD_INSTANCE_ID, META_SESSION_FALLBACK_SECRET] {
        let value = generate_random_hex_32()?;
        tx.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }
    Ok(())
}

/// Read a 32-byte hex value from `meta`, returning both the canonical lowercase hex string and the
/// decoded 32-byte array.
pub(super) fn read_meta_bytes_32(
    tx: &Transaction<'_>,
    key: &str,
) -> Result<(String, [u8; 32]), BoardError> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    let hex_str = raw.ok_or_else(|| {
        BoardError::PreconditionFailed(format!("board metadata missing required key `{key}`"))
    })?;
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(BoardError::PreconditionFailed(format!(
            "board metadata `{key}` must be exactly 64 hex characters (32 bytes)"
        )));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut bytes).map_err(|error| {
        BoardError::PreconditionFailed(format!("corrupt board metadata `{key}`: {error}"))
    })?;
    Ok((hex::encode(bytes), bytes))
}

fn create_board(tx: &Transaction<'_>, workspace_root: Option<&Path>) -> Result<(), BoardError> {
    tx.execute_batch(BOARD_DDL)?;
    tx.execute(
        "INSERT OR IGNORE INTO clock (id, watermark, ms) VALUES (1, 0, 0)",
        [],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO boards (id, key, parent_id, name, kind, created_at_watermark)
         VALUES (1, '/', NULL, 'root', 'root', 0)",
        [],
    )?;
    if let Some(root) = workspace_root {
        let normalized_root = oms_platform_user::shell_path(root);
        tx.execute(
            "INSERT OR IGNORE INTO mounts (path, board_id, created_at_watermark)
             VALUES (?1, 1, 0)",
            params![normalized_root.to_string_lossy().as_ref()],
        )?;
    }
    Ok(())
}

fn add_forum(tx: &Transaction<'_>) -> Result<(), BoardError> {
    if !has_column(tx, "threads", "board_channel")? {
        tx.execute_batch(
            "ALTER TABLE threads ADD COLUMN board_channel TEXT NOT NULL DEFAULT 'general'",
        )?;
    }
    // Nobody knows where the threads, posts and votes of an old board come from, so theirs stays
    // empty.
    for table in ["threads", "posts"] {
        if !has_column(tx, table, "workspace")? {
            tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN workspace TEXT"))?;
        }
    }
    if !has_column(tx, "posts", "parent_post_id")? {
        tx.execute_batch(
            "ALTER TABLE posts ADD COLUMN parent_post_id INTEGER REFERENCES posts(id)
                 CHECK (parent_post_id IS NULL OR parent_post_id < id)",
        )?;
    }
    tx.execute_batch(FORUM_DDL)?;
    if has_table(tx, "votes")? {
        // `votes` had a row for each agent and post. One without karma and agreement was a vote that
        // its agent took back.
        tx.execute_batch(
            "INSERT INTO board_votes (post_id, voter_id, direction, agreement, watermark)
             SELECT post_id, voter_id, karma, agreement, watermark FROM votes
             WHERE karma <> 0 OR agreement IS NOT NULL;
             DROP TABLE votes;",
        )?;
    }
    Ok(())
}

fn has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool, BoardError> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2",
            params![table, column],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn has_table(tx: &Transaction<'_>, table: &str) -> Result<bool, BoardError> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            params![table],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}
