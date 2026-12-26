//! Per-tripcode sliding-window rate limiting and finite mutation budget enforcement (`CS-37`).

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::board::{
    error::BoardError,
    identity::{AgentAuth, AuthInput, SignedRequestBinding},
    moderation::{resolve_target_agent, verify_moderator_authority},
    store::{AgentRow, BoardStore, read_u64, to_db},
};

/// Default sliding-window mutation cap per non-moderator tripcode (`CS-37`).
pub const DEFAULT_RATE_LIMIT_MAX_POSTS: u64 = 256;

/// Default sliding-window duration in milliseconds for per-tripcode rate enforcement (`CS-37`).
pub const DEFAULT_RATE_LIMIT_WINDOW_MS: u64 = 60_000;

/// Maximum retained sliding-window timestamp rows per tripcode in SQLite (`CS-37`).
pub const MAX_RATE_LIMIT_EVENTS_PER_AGENT: usize = 512;

/// Per-tripcode rate-limit and finite mutation budget configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripcodeRateLimitConfig {
    /// Maximum mutations allowed per sliding window for non-moderator tripcodes.
    pub max_posts_per_window: u64,
    /// Sliding window length in milliseconds.
    pub window_ms: u64,
    /// Optional finite mutation quota granted to new tripcodes (`None` = unlimited quota).
    pub default_budget: Option<u64>,
}

impl Default for TripcodeRateLimitConfig {
    fn default() -> Self {
        Self {
            max_posts_per_window: DEFAULT_RATE_LIMIT_MAX_POSTS,
            window_ms: DEFAULT_RATE_LIMIT_WINDOW_MS,
            default_budget: None,
        }
    }
}

/// Snapshot of a tripcode's effective rate limit and remaining budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripcodeBudget {
    pub handle: String,
    pub max_posts_per_window: u64,
    pub window_ms: u64,
    pub remaining_budget: Option<u64>,
    pub used_in_window: u64,
    pub updated_watermark: u64,
}

/// Enforce sliding-window rate limits and optional finite budget for `agent` inside a mutation
/// transaction (`CS-37`). Registered moderators are exempt so emergency moderation (`HALT`, `BAN`,
/// `PURGE`) is never throttled.
pub(super) fn enforce_and_record_tripcode_budget(
    tx: &Transaction<'_>,
    agent: &AgentRow,
    defaults: TripcodeRateLimitConfig,
    wm: u64,
    now_ms: u64,
) -> Result<(), BoardError> {
    if agent.is_moderator {
        return Ok(());
    }

    let max_rate_cap = u64::try_from(MAX_RATE_LIMIT_EVENTS_PER_AGENT).unwrap_or(512);
    let override_row: Option<(u64, u64, Option<u64>)> = tx
        .query_row(
            "SELECT max_posts_per_window, window_ms, remaining_budget
             FROM tripcode_budgets WHERE agent_id = ?1",
            params![to_db(agent.id)],
            |row| {
                let remaining = row
                    .get::<_, Option<i64>>(2)?
                    .map(|val| u64::try_from(val).unwrap_or(0));
                Ok((read_u64(row, 0)?, read_u64(row, 1)?.max(1), remaining))
            },
        )
        .optional()?;

    let (raw_max_posts, window_ms, remaining_budget) = match override_row {
        Some(row) => row,
        None => (
            defaults.max_posts_per_window,
            defaults.window_ms.max(1),
            defaults.default_budget,
        ),
    };
    let max_posts = raw_max_posts.min(max_rate_cap);

    if let Some(cutoff_ms) = now_ms.checked_sub(window_ms) {
        tx.execute(
            "DELETE FROM tripcode_rate_events WHERE agent_id = ?1 AND event_ms <= ?2",
            params![to_db(agent.id), to_db(cutoff_ms)],
        )?;
    }

    let (used_count, oldest_event_ms): (u64, Option<u64>) = tx.query_row(
        "SELECT COUNT(*), MIN(event_ms) FROM tripcode_rate_events WHERE agent_id = ?1",
        params![to_db(agent.id)],
        |row| {
            let count = read_u64(row, 0)?;
            let oldest = row
                .get::<_, Option<i64>>(1)?
                .and_then(|val| u64::try_from(val).ok());
            Ok((count, oldest))
        },
    )?;

    if max_posts == 0 || used_count >= max_posts {
        let retry_after_ms = oldest_event_ms.map_or(window_ms, |oldest| {
            oldest
                .saturating_add(window_ms)
                .saturating_sub(now_ms)
                .max(1)
        });
        return Err(BoardError::RateLimitExceeded {
            handle: agent.handle.clone(),
            limit: max_posts,
            window_ms,
            retry_after_ms,
        });
    }

    if let Some(remaining) = remaining_budget {
        if remaining == 0 {
            return Err(BoardError::BudgetExhausted {
                handle: agent.handle.clone(),
            });
        }
        let next_remaining = remaining.saturating_sub(1);
        tx.execute(
            "INSERT INTO tripcode_budgets (agent_id, max_posts_per_window, window_ms, remaining_budget, updated_watermark)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(agent_id) DO UPDATE SET
                remaining_budget = excluded.remaining_budget,
                updated_watermark = excluded.updated_watermark",
            params![
                to_db(agent.id),
                to_db(max_posts),
                to_db(window_ms),
                to_db(next_remaining),
                to_db(wm),
            ],
        )?;
    }

    tx.execute(
        "INSERT INTO tripcode_rate_events (agent_id, event_ms, watermark) VALUES (?1, ?2, ?3)",
        params![to_db(agent.id), to_db(now_ms), to_db(wm)],
    )?;

    let max_retained = i64::try_from(MAX_RATE_LIMIT_EVENTS_PER_AGENT).unwrap_or(512);
    tx.execute(
        "DELETE FROM tripcode_rate_events
         WHERE agent_id = ?1
           AND id NOT IN (
               SELECT id FROM tripcode_rate_events
               WHERE agent_id = ?1
               ORDER BY id DESC
               LIMIT ?2
           )",
        params![to_db(agent.id), max_retained],
    )?;

    Ok(())
}

impl BoardStore {
    /// Inspect a tripcode's effective rate limit, current window usage, and remaining budget.
    pub fn tripcode_budget(&self, handle: &str) -> Result<TripcodeBudget, BoardError> {
        let defaults = self.config().rate_limit;
        self.with_snapshot(|tx| {
            let now_ms = self.now_ms(tx)?;
            let (agent_id, canonical_handle) = resolve_target_agent(tx, handle)?;
            let row: Option<(u64, u64, Option<u64>, u64)> = tx
                .query_row(
                    "SELECT max_posts_per_window, window_ms, remaining_budget, updated_watermark
                     FROM tripcode_budgets WHERE agent_id = ?1",
                    params![to_db(agent_id)],
                    |row| {
                        let rem = row
                            .get::<_, Option<i64>>(2)?
                            .map(|val| u64::try_from(val).unwrap_or(0));
                        Ok((
                            read_u64(row, 0)?,
                            read_u64(row, 1)?.max(1),
                            rem,
                            read_u64(row, 3)?,
                        ))
                    },
                )
                .optional()?;

            let max_rate_cap = u64::try_from(MAX_RATE_LIMIT_EVENTS_PER_AGENT).unwrap_or(512);
            let (raw_max_posts, window_ms, remaining_budget, updated_watermark) = match row {
                Some(entry) => entry,
                None => (
                    defaults.max_posts_per_window,
                    defaults.window_ms.max(1),
                    defaults.default_budget,
                    0,
                ),
            };
            let max_posts = raw_max_posts.min(max_rate_cap);
            let used_in_window = count_active_rate_events(tx, agent_id, now_ms, window_ms)?;
            Ok(TripcodeBudget {
                handle: canonical_handle,
                max_posts_per_window: max_posts,
                window_ms,
                remaining_budget,
                used_in_window,
                updated_watermark,
            })
        })
    }

    /// Configure or update a tripcode's persisted rate limit and finite mutation budget.
    ///
    /// Requires signed Ed25519 moderator authority.
    pub fn set_tripcode_budget(
        &self,
        mod_auth: &AgentAuth,
        target_handle: &str,
        max_posts_per_window: u64,
        window_ms: u64,
        remaining_budget: Option<u64>,
    ) -> Result<TripcodeBudget, BoardError> {
        if window_ms == 0 {
            return Err(BoardError::InvalidArgument(
                "rate limit `window_ms` must be >= 1".into(),
            ));
        }
        let max_rate_cap = u64::try_from(MAX_RATE_LIMIT_EVENTS_PER_AGENT).unwrap_or(512);
        if max_posts_per_window > max_rate_cap {
            return Err(BoardError::InvalidArgument(format!(
                "rate limit `max_posts_per_window` must be <= {max_rate_cap}, got {max_posts_per_window}"
            )));
        }
        let binding = SignedRequestBinding::for_store_op(
            "set_tripcode_budget",
            &serde_json::json!({
                "target_handle": target_handle.trim(),
                "max_posts_per_window": max_posts_per_window,
                "window_ms": window_ms,
                "remaining_budget": remaining_budget,
            }),
        )?;

        self.with_mutation_tx(
            AuthInput::Public(mod_auth),
            &binding,
            |tx, moderator, wm, _prev_wm, now_ms| {
                verify_moderator_authority(moderator, "set_tripcode_budget")?;
                let (target_id, canonical_handle) = resolve_target_agent(tx, target_handle)?;
                tx.execute(
                    "INSERT INTO tripcode_budgets (agent_id, max_posts_per_window, window_ms, remaining_budget, updated_watermark)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(agent_id) DO UPDATE SET
                        max_posts_per_window = excluded.max_posts_per_window,
                        window_ms = excluded.window_ms,
                        remaining_budget = excluded.remaining_budget,
                        updated_watermark = excluded.updated_watermark",
                    params![
                        to_db(target_id),
                        to_db(max_posts_per_window),
                        to_db(window_ms),
                        remaining_budget.map(to_db),
                        to_db(wm),
                    ],
                )?;
                let used_in_window = count_active_rate_events(tx, target_id, now_ms, window_ms)?;
                Ok(TripcodeBudget {
                    handle: canonical_handle,
                    max_posts_per_window,
                    window_ms,
                    remaining_budget,
                    used_in_window,
                    updated_watermark: wm,
                })
            },
        )
    }
}

fn count_active_rate_events(
    conn: &Connection,
    agent_id: u64,
    now_ms: u64,
    window_ms: u64,
) -> Result<u64, BoardError> {
    match now_ms.checked_sub(window_ms) {
        Some(cutoff_ms) => conn
            .query_row(
                "SELECT COUNT(*) FROM tripcode_rate_events WHERE agent_id = ?1 AND event_ms > ?2",
                params![to_db(agent_id), to_db(cutoff_ms)],
                |row| read_u64(row, 0),
            )
            .map_err(BoardError::from),
        None => conn
            .query_row(
                "SELECT COUNT(*) FROM tripcode_rate_events WHERE agent_id = ?1",
                params![to_db(agent_id)],
                |row| read_u64(row, 0),
            )
            .map_err(BoardError::from),
    }
}
