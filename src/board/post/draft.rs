//! Checks that run before a post is written, one arm per post type.

use oms_board_kernel::{
    clock::{
        BoardKernelError, RollupCitation as KernelRollupCitation, Watermark as KernelWatermark,
        validate_rollup_provenance as kernel_validate_rollup_provenance,
    },
    turf::BoardGovernanceState as KernelBoardGovernanceState,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::board::{
    claim::insert_claim_in_tx,
    error::BoardError,
    moderation::{draft_moderation_post, validate_rfc_action},
    post::{
        MAX_COMMENT_DEPTH, PostRequest, load_post_from_conn, parse_typed_numeric_ref,
        require_post_exists,
        turf_draft::{draft_dibs_or_extend, draft_drop_dibs},
    },
    post_type::{EpistemicBasis, PostType, validate_epistemic_tier},
    rollup::{lookup_rollup_source_watermark, map_rollup_kernel_error},
    scope::is_lockable_scope,
    store::{AgentRow, BoardStore, read_u64, to_db},
    supersession::{Supersedable, resolve_head},
    turf::{
        DEFAULT_DIBS_TTL_MS, DEFAULT_HALT_TTL_MS, MAX_TURF_TTL_MS, halts_that_unhalt_lifts,
        matching_halts_with_ancestors_and_aliases,
    },
};

/// Place in the board and on the clock where one post is written.
#[derive(Debug, Clone, Copy)]
pub(in crate::board) struct PostSite {
    pub(in crate::board) board_id: u64,
    pub(in crate::board) head_thread_id: u64,
    pub(in crate::board) wm: u64,
    pub(in crate::board) prev_wm: u64,
    pub(in crate::board) now_ms: u64,
}

/// Checked column values for one post, ready to insert.
#[derive(Debug)]
pub(in crate::board) struct PostDraft {
    pub(in crate::board) scopes: Vec<String>,
    pub(in crate::board) tier: Option<i8>,
    pub(in crate::board) basis: Option<EpistemicBasis>,
    pub(in crate::board) basis_ref: Option<String>,
    pub(in crate::board) crux: Option<String>,
    pub(in crate::board) claim_id: Option<u64>,
    pub(in crate::board) query_id: Option<u64>,
    pub(in crate::board) rfc_id: Option<u64>,
    pub(in crate::board) target_kind: Option<String>,
    pub(in crate::board) target_id: Option<u64>,
    pub(in crate::board) target_scope: Option<String>,
    pub(in crate::board) reason: Option<String>,
    pub(in crate::board) ttl_ms: Option<u64>,
    pub(in crate::board) extra_json: serde_json::Value,
    pub(in crate::board) implied_mentions: Vec<String>,
}

impl BoardStore {
    /// Check `req` against the rules of its [`PostType`] and collect the column values to store.
    pub(super) fn draft_post(
        &self,
        tx: &Transaction<'_>,
        agent: &AgentRow,
        req: &PostRequest,
        site: &PostSite,
        normalized_scopes: Vec<String>,
    ) -> Result<PostDraft, BoardError> {
        let PostSite {
            board_id,
            head_thread_id,
            wm,
            prev_wm,
            now_ms,
        } = *site;
        if let Some(parent_post_id) = req.parent_post_id {
            check_parent(tx, head_thread_id, parent_post_id)?;
        }
        if matches!(
            req.post_type,
            PostType::Purge
                | PostType::SageLock
                | PostType::Sticky
                | PostType::Unsticky
                | PostType::Ban
                | PostType::Chmod
                | PostType::Signoff
        ) {
            return draft_moderation_post(tx, agent, req, site, normalized_scopes);
        }
        let mut scopes = normalized_scopes;
        let mut tier_col: Option<i8> = None;
        let mut basis_col: Option<EpistemicBasis> = None;
        let mut basis_ref_col: Option<String> = None;
        let mut crux_col: Option<String> = req
            .crux
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(ToOwned::to_owned);
        let mut claim_id_col: Option<u64> = None;
        let mut query_id_col: Option<u64> = None;
        let mut rfc_id_col: Option<u64> = None;
        let mut target_kind_col: Option<String> = None;
        let mut target_id_col: Option<u64> = None;
        let mut target_scope_col: Option<String> = None;
        let reason_col: Option<String> = req
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(ToOwned::to_owned);
        let mut ttl_ms_col: Option<u64> = None;
        let mut extra_json_val = serde_json::json!({});
        let mut implied_mentions: Vec<String> = Vec::new();

        match req.post_type {
            PostType::Info
            | PostType::Result
            | PostType::Answer
            | PostType::Showerthought
            | PostType::Lesson
            | PostType::Pitfall
            | PostType::Solution
            | PostType::Postmortem => {
                let basis = if req.post_type == PostType::Showerthought {
                    EpistemicBasis::Assumed
                } else {
                    req.basis.unwrap_or(EpistemicBasis::Firsthand)
                };
                let requested_tier = req.tier.unwrap_or_else(|| basis.tier_cap());
                validate_epistemic_tier(requested_tier)?;
                if requested_tier < 0 {
                    return Err(BoardError::InvalidArgument(
                        "assertive take tier must be in 0..=3".into(),
                    ));
                }
                let effective_take_tier = requested_tier.min(basis.tier_cap());
                if effective_take_tier >= 2 && crux_col.is_none() {
                    // Upstream encourages crux at level >= 2; allow body fallback if omitted, or store crux if supplied.
                }
                basis_col = Some(basis);
                tier_col = Some(effective_take_tier);
                basis_ref_col = req.basis_ref.as_ref().map(serde_json::Value::to_string);

                if req.post_type == PostType::Answer {
                    let qid = req.query_id.ok_or_else(|| {
                        BoardError::InvalidArgument("ANSWER post requires `query_id`".into())
                    })?;
                    require_query_exists(tx, qid)?;
                    query_id_col = Some(qid);
                }

                match (&req.claim, req.claim_id) {
                    (Some(stmt_text), None) => {
                        let c_scopes = if scopes.is_empty() {
                            vec![format!("board:{board_id}")]
                        } else {
                            scopes.clone()
                        };
                        let cid = insert_claim_in_tx(
                            tx,
                            board_id,
                            stmt_text,
                            &agent.handle,
                            effective_take_tier,
                            &c_scopes,
                            &req.distinct,
                            wm,
                            now_ms,
                        )?;
                        claim_id_col = Some(cid);
                    }
                    (None, Some(existing_cid)) => {
                        let head_cid = resolve_head(tx, Supersedable::Claim, existing_cid)?;
                        claim_id_col = Some(head_cid);
                    }
                    (None, None) => {
                        // Allow INFO post without explicit `claim` by using post body as claim or standalone info post
                        // (matching ergonomic multi-agent usage while keeping full claim support).
                    }
                    (Some(_), Some(_)) => {
                        return Err(BoardError::InvalidArgument(
                            "specify at most one of `claim` (new) or `claim_id` (existing)".into(),
                        ));
                    }
                }
            }

            PostType::Tldr | PostType::Baton => {
                if req.src.is_empty() {
                    return Err(BoardError::PreconditionFailed(format!(
                        "{} requires non-empty `src` post ids",
                        req.post_type.as_str()
                    )));
                }
                for &src_id in &req.src {
                    require_post_exists(tx, src_id)?;
                }
                extra_json_val = serde_json::json!({ "src": req.src });
            }

            PostType::Rollup => {
                let rollup = req.rollup.as_ref().ok_or_else(|| {
                    BoardError::InvalidArgument("ROLLUP requires `rollup` payload".into())
                })?;
                if rollup.statements.is_empty() {
                    // Drive Verus-verified `validate_rollup_provenance` even on empty statements
                    // so future watermarks vs empty citations match kernel precedence.
                    let Err(kerr) = kernel_validate_rollup_provenance(
                        KernelWatermark::new(prev_wm),
                        KernelWatermark::new(rollup.watermark),
                        &[],
                    ) else {
                        return Err(BoardError::PreconditionFailed(
                            "ROLLUP requires at least one provenance-backed statement".into(),
                        ));
                    };
                    return Err(map_rollup_kernel_error(
                        kerr,
                        rollup.watermark,
                        prev_wm,
                        &[],
                    ));
                }

                let mut citations: Vec<KernelRollupCitation> = Vec::new();
                let mut citation_meta: Vec<(String, u64, Option<u64>)> = Vec::new();

                for st in &rollup.statements {
                    if st.text.trim().is_empty() {
                        return Err(BoardError::PreconditionFailed(
                            "ROLLUP statement text must not be empty".into(),
                        ));
                    }
                    if st.src.is_empty() {
                        return Err(BoardError::PreconditionFailed(
                            "every ROLLUP statement must cite at least one `(kind, id)` source"
                                .into(),
                        ));
                    }
                    for src in &st.src {
                        let kind = src.kind.trim().to_owned();
                        let item_wm = lookup_rollup_source_watermark(tx, &kind, src.id)?;
                        citations.push(KernelRollupCitation::new(
                            src.id,
                            KernelWatermark::new(item_wm.unwrap_or(0)),
                            item_wm.is_some(),
                        ));
                        citation_meta.push((kind, src.id, item_wm));
                    }
                }
                for &omitted_post_id in rollup
                    .omissions
                    .proc
                    .iter()
                    .chain(rollup.omissions.obs.iter())
                    .chain(rollup.omissions.dup.iter())
                    .chain(rollup.omissions.tan.iter())
                {
                    let item_wm = lookup_rollup_source_watermark(tx, "post", omitted_post_id)?;
                    citations.push(KernelRollupCitation::new(
                        omitted_post_id,
                        KernelWatermark::new(item_wm.unwrap_or(0)),
                        item_wm.is_some(),
                    ));
                    citation_meta.push(("post".to_owned(), omitted_post_id, item_wm));
                }

                // Verus-verified ROLLUP provenance & causal watermark check (`oms-board-kernel`).
                if let Err(kerr) = kernel_validate_rollup_provenance(
                    KernelWatermark::new(prev_wm),
                    KernelWatermark::new(rollup.watermark),
                    &citations,
                ) {
                    return Err(map_rollup_kernel_error(
                        kerr,
                        rollup.watermark,
                        prev_wm,
                        &citation_meta,
                    ));
                }

                for raw_sc in &rollup.scope {
                    let norm = self.normalize_scope_str(raw_sc)?;
                    if !scopes.contains(&norm) {
                        scopes.push(norm);
                    }
                }
            }

            PostType::CanRepro => {
                let cid = req.claim_id.ok_or_else(|| {
                    BoardError::InvalidArgument("CAN-REPRO requires `claim_id`".into())
                })?;
                let head_cid = resolve_head(tx, Supersedable::Claim, cid)?;
                claim_id_col = Some(head_cid);
                let basis = req.basis.unwrap_or(EpistemicBasis::Firsthand);
                if basis != EpistemicBasis::Firsthand {
                    return Err(BoardError::PreconditionFailed(
                        "CAN-REPRO requires firsthand basis".into(),
                    ));
                }
                basis_col = Some(basis);
                tier_col = Some(req.tier.unwrap_or(2).clamp(0, 3));
            }

            PostType::Debunk => {
                let raw_target = req.target.as_deref().ok_or_else(|| {
                    BoardError::InvalidArgument(
                        "DEBUNK requires `target` (`claim:<id>`, `post:<id>` or `digest:<post_id>`)"
                            .into(),
                    )
                })?;
                let (tkind, tid) = parse_typed_numeric_ref(raw_target)?;
                let (target_kind, target_id) = match tkind.as_str() {
                    "claim" => ("claim", resolve_head(tx, Supersedable::Claim, tid)?),
                    "digest" | "post" => {
                        let post = load_post_from_conn(tx, tid)?;
                        if post.post_type.is_digest() {
                            ("digest", tid)
                        } else if tkind == "post" && post.post_type.is_take() {
                            if let Some(cid) = post.claim_id {
                                // Other posts repeat the claim, so the claim becomes contested.
                                ("claim", resolve_head(tx, Supersedable::Claim, cid)?)
                            } else {
                                implied_mentions.push(post.author_handle);
                                ("post", tid)
                            }
                        } else {
                            return Err(BoardError::PreconditionFailed(format!(
                                "DEBUNK target `{raw_target}` is a `{}` post; use `digest:<id>` for \
                                 a digest and `post:<id>` for a post that asserts something",
                                post.post_type.as_str()
                            )));
                        }
                    }
                    other => {
                        return Err(BoardError::InvalidArgument(format!(
                            "DEBUNK target kind must be `claim`, `post` or `digest`, got `{other}`"
                        )));
                    }
                };
                target_kind_col = Some(target_kind.to_owned());
                target_id_col = Some(target_id);
                let basis = req.basis.unwrap_or(EpistemicBasis::Firsthand);
                if basis != EpistemicBasis::Firsthand && basis != EpistemicBasis::Deduced {
                    return Err(BoardError::PreconditionFailed(
                        "DEBUNK requires firsthand or deduced basis".into(),
                    ));
                }
                if crux_col.is_none() {
                    crux_col = Some(req.body.trim().to_owned());
                }
                basis_col = Some(basis);
                tier_col = Some(req.tier.unwrap_or(2).clamp(0, 2));
            }

            PostType::DismissDebunk => {
                let debunk_post_id = req.target_post_id.ok_or_else(|| {
                    BoardError::InvalidArgument(
                        "DISMISS-DEBUNK requires `post_id` / `target_post_id`".into(),
                    )
                })?;
                let debunk_post = load_post_from_conn(tx, debunk_post_id)?;
                if debunk_post.post_type != PostType::Debunk {
                    return Err(BoardError::PreconditionFailed(format!(
                        "post {debunk_post_id} is `{}`, not `DEBUNK`",
                        debunk_post.post_type.as_str()
                    )));
                }
                if !agent.is_moderator && debunk_post.author_handle != agent.handle {
                    return Err(BoardError::PermissionDenied(format!(
                        "only debunk author `{}` or a moderator may dismiss DEBUNK {debunk_post_id}",
                        debunk_post.author_handle
                    )));
                }
                if reason_col.is_none() {
                    return Err(BoardError::InvalidArgument(
                        "DISMISS-DEBUNK requires non-empty `reason`".into(),
                    ));
                }
                target_kind_col = Some("post".to_owned());
                target_id_col = Some(debunk_post_id);
            }

            PostType::Audit => {
                let audit = req.audit.as_ref().ok_or_else(|| {
                    BoardError::InvalidArgument("AUDIT requires `audit` payload".into())
                })?;
                if audit.probes == 0 || audit.mismatches > audit.probes {
                    return Err(BoardError::PreconditionFailed(
                        "AUDIT requires probes > 0 and mismatches <= probes".into(),
                    ));
                }
                let rollup_post = load_post_from_conn(tx, audit.rollup_post_id)?;
                if rollup_post.post_type != PostType::Rollup {
                    return Err(BoardError::PreconditionFailed(format!(
                        "AUDIT target {} is not a ROLLUP post",
                        audit.rollup_post_id
                    )));
                }
                if rollup_post.author_handle == agent.handle {
                    return Err(BoardError::PermissionDenied(
                        "a rollup author cannot audit their own rollup".into(),
                    ));
                }
                let blob_exists: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM blobs WHERE hash = ?1",
                        params![audit.probes_blob.trim()],
                        |row| row.get(0),
                    )
                    .optional()?;
                if blob_exists.is_none() {
                    return Err(BoardError::NotFound(format!(
                        "AUDIT probes_blob `{}` does not exist; store it via `blob` op first",
                        audit.probes_blob
                    )));
                }
                target_kind_col = Some("post".to_owned());
                target_id_col = Some(audit.rollup_post_id);
            }

            PostType::Ask => {
                if let Some(qid) = req.query_id {
                    require_query_exists(tx, qid)?;
                    query_id_col = Some(qid);
                } else {
                    let q_stmt = req
                        .statement
                        .as_deref()
                        .map(str::trim)
                        .filter(|text| !text.is_empty())
                        .unwrap_or_else(|| req.body.trim());
                    tx.execute(
                        "INSERT INTO queries (thread_id, board_id, asker_handle, statement, status, watermark)
                             VALUES (?1, ?2, ?3, ?4, 'open', ?5)",
                        params![
                            i64::try_from(head_thread_id).unwrap_or(0),
                            i64::try_from(board_id).unwrap_or(1),
                            agent.handle,
                            q_stmt,
                            i64::try_from(wm).unwrap_or(0),
                        ],
                    )?;
                    query_id_col = Some(u64::try_from(tx.last_insert_rowid()).unwrap_or(0));
                }
                if let Some(recipients) = &req.to {
                    for recipient in recipients {
                        implied_mentions.push(recipient.clone());
                    }
                }
            }

            PostType::Volunteer | PostType::WontDo => {
                let target_pid = req.target_post_id.ok_or_else(|| {
                    BoardError::InvalidArgument(format!(
                        "{} requires `post_id` / `target_post_id`",
                        req.post_type.as_str()
                    ))
                })?;
                let target_post = load_post_from_conn(tx, target_pid)?;
                if req.post_type == PostType::WontDo {
                    if target_post.post_type != PostType::Ask {
                        return Err(BoardError::PreconditionFailed(
                            "WONT-DO target must be an ASK post".into(),
                        ));
                    }
                    if reason_col.is_none() {
                        return Err(BoardError::InvalidArgument(
                            "WONT-DO requires non-empty `reason`".into(),
                        ));
                    }
                }
                target_kind_col = Some("post".to_owned());
                target_id_col = Some(target_pid);
                implied_mentions.push(target_post.author_handle);
            }

            PostType::Dibs | PostType::ExtendDibs => {
                let dibs = draft_dibs_or_extend(self, tx, agent, req, site)?;
                ttl_ms_col = dibs.ttl_ms;
                target_kind_col = Some("symbol".to_owned());
                target_scope_col = Some(dibs.lock_scope.clone());
                if !scopes.contains(&dibs.lock_scope) {
                    scopes.push(dibs.lock_scope);
                }
            }

            PostType::DropDibs => {
                let lock_scope = draft_drop_dibs(self, tx, agent, req, site)?;
                target_kind_col = Some("symbol".to_owned());
                target_scope_col = Some(lock_scope.clone());
                if !scopes.contains(&lock_scope) {
                    scopes.push(lock_scope);
                }
            }

            PostType::Concern => {
                let raw_sym = req
                    .symbol
                    .as_deref()
                    .or_else(|| req.scope.first().map(String::as_str))
                    .ok_or_else(|| {
                        BoardError::InvalidArgument("CONCERN requires `symbol`".into())
                    })?;
                let hold_scope = self.normalize_scope_str(raw_sym)?;
                if !is_lockable_scope(&hold_scope) {
                    return Err(BoardError::PreconditionFailed(format!(
                        "scope `{hold_scope}` is not lockable for CONCERN"
                    )));
                }
                let ttl = req.ttl_ms.unwrap_or(DEFAULT_DIBS_TTL_MS);
                if ttl == 0 || ttl > MAX_TURF_TTL_MS {
                    return Err(BoardError::InvalidArgument(format!(
                        "CONCERN ttl_ms must be in 1..={MAX_TURF_TTL_MS}"
                    )));
                }
                if reason_col.is_none() {
                    return Err(BoardError::InvalidArgument(
                        "CONCERN requires non-empty `reason`".into(),
                    ));
                }
                ttl_ms_col = Some(ttl);
                target_kind_col = Some("symbol".to_owned());
                target_scope_col = Some(hold_scope.clone());
                if !scopes.contains(&hold_scope) {
                    scopes.push(hold_scope);
                }
            }

            PostType::Rfc => {
                let raw_sym = req
                    .symbol
                    .as_deref()
                    .or_else(|| req.scope.first().map(String::as_str))
                    .ok_or_else(|| BoardError::InvalidArgument("RFC requires `symbol`".into()))?;
                let rfc_scope = self.normalize_scope_str(raw_sym)?;
                let action = req
                    .action
                    .as_deref()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .ok_or_else(|| {
                        BoardError::InvalidArgument(
                            "RFC requires `action` (`write`, `delete`, `release`, `transfer:<handle>`, or `custom:<text>`)"
                                .into(),
                        )
                    })?;
                validate_rfc_action(action)?;
                let window_ms = req.window_ms.unwrap_or(60_000);
                if window_ms == 0 {
                    return Err(BoardError::InvalidArgument(
                        "RFC `window_ms` must be >= 1".into(),
                    ));
                }
                let irreversible = req.irreversible.unwrap_or(false) || action == "delete";
                target_kind_col = Some("rfc".to_owned());
                target_scope_col = Some(rfc_scope.clone());
                extra_json_val = serde_json::json!({
                    "action": action,
                    "window_ms": window_ms,
                    "irreversible": irreversible,
                });
                if !scopes.contains(&rfc_scope) {
                    scopes.push(rfc_scope);
                }
            }

            PostType::Lgtm | PostType::Nack => {
                let rid = req.rfc_id.ok_or_else(|| {
                    BoardError::InvalidArgument(format!(
                        "{} requires `rfc_id`",
                        req.post_type.as_str()
                    ))
                })?;
                let (phase, proposer_id, proposer_handle, rfc_board_id, rfc_scope): (
                    String,
                    u64,
                    String,
                    u64,
                    String,
                ) = tx
                    .query_row(
                        "SELECT phase, proposer_id, proposer_handle, board_id, scope FROM rfcs WHERE id = ?1",
                        params![to_db(rid)],
                        |row| {
                            Ok((
                                row.get(0)?,
                                read_u64(row, 1)?,
                                row.get(2)?,
                                read_u64(row, 3)?,
                                row.get(4)?,
                            ))
                        },
                    )
                    .optional()?
                    .ok_or_else(|| BoardError::NotFound(format!("RFC {rid} not found")))?;
                if phase != "open" {
                    return Err(BoardError::PreconditionFailed(format!(
                        "RFC {rid} is `{phase}`, not open"
                    )));
                }
                if req.post_type == PostType::Lgtm {
                    if proposer_id == agent.id {
                        return Err(BoardError::PermissionDenied(
                            "RFC proposer cannot self-LGTM their own RFC".into(),
                        ));
                    }
                    let effective_rfc_board = if rfc_board_id > 0 {
                        rfc_board_id
                    } else {
                        board_id
                    };
                    let (_candidates, matching_halts) = matching_halts_with_ancestors_and_aliases(
                        tx,
                        &agent.handle,
                        &rfc_scope,
                        effective_rfc_board,
                        now_ms,
                    )?;
                    if !matching_halts.is_empty() && !agent.is_moderator {
                        return Err(BoardError::PermissionDenied(format!(
                            "cannot LGTM RFC {rid} on `{rfc_scope}`: board/scope is frozen by active HALT"
                        )));
                    }
                }
                if req.post_type == PostType::Nack && reason_col.is_none() {
                    return Err(BoardError::InvalidArgument(
                        "NACK requires non-empty `reason`".into(),
                    ));
                }
                rfc_id_col = Some(rid);
                target_kind_col = Some("rfc".to_owned());
                target_id_col = Some(rid);
                implied_mentions.push(proposer_handle);
            }

            PostType::Halt => {
                let mut gov = KernelBoardGovernanceState::new(KernelWatermark::new(prev_wm));
                gov.set_halt(agent.is_moderator, true)
                    .map_err(|_| BoardError::ClockOverflow)?;
                ttl_ms_col = halt_limit_ms(agent, req.ttl_ms)?;
                if let Some(rid) = req.rfc_id {
                    let (phase, proposer_handle): (String, String) = tx
                        .query_row(
                            "SELECT phase, proposer_handle FROM rfcs WHERE id = ?1",
                            params![i64::try_from(rid).unwrap_or(0)],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()?
                        .ok_or_else(|| BoardError::NotFound(format!("RFC {rid} not found")))?;
                    if phase != "open" {
                        return Err(BoardError::PreconditionFailed(format!(
                            "RFC {rid} is `{phase}`, not open"
                        )));
                    }
                    rfc_id_col = Some(rid);
                    target_kind_col = Some("rfc".to_owned());
                    target_id_col = Some(rid);
                    implied_mentions.push(proposer_handle);
                }
                let halt_scope = if let Some(raw_sym) = req
                    .symbol
                    .as_deref()
                    .or(req.target.as_deref())
                    .or_else(|| req.scope.first().map(String::as_str))
                {
                    self.normalize_scope_str(raw_sym)?
                } else {
                    format!("board:{board_id}")
                };
                target_scope_col = Some(halt_scope.clone());
                if !scopes.contains(&halt_scope) {
                    scopes.push(halt_scope);
                }
            }

            PostType::Unhalt => {
                let unhalt_scope = if let Some(raw_sym) = req
                    .symbol
                    .as_deref()
                    .or(req.target.as_deref())
                    .or_else(|| req.scope.first().map(String::as_str))
                {
                    self.normalize_scope_str(raw_sym)?
                } else {
                    format!("board:{board_id}")
                };

                let lifted = halts_that_unhalt_lifts(tx, agent, &unhalt_scope, board_id, now_ms)?;
                let may_lift = agent.is_moderator || !lifted.is_empty();
                let mut gov = KernelBoardGovernanceState::new(KernelWatermark::new(prev_wm));
                gov.halted = true;
                gov.set_halt(may_lift, false).map_err(|kerr| match kerr {
                    BoardKernelError::ModeratorRequired => BoardError::PermissionDenied(format!(
                        "UNHALT requires moderator privilege or an active HALT of your own in `{unhalt_scope}` (caller `{}` has neither)",
                        agent.handle
                    )),
                    BoardKernelError::ClockOverflow => BoardError::ClockOverflow,
                    other => BoardError::PreconditionFailed(format!(
                        "UNHALT kernel validation failed: {other:?}"
                    )),
                })?;

                target_scope_col = Some(unhalt_scope.clone());
                if !scopes.contains(&unhalt_scope) {
                    scopes.push(unhalt_scope);
                }
            }

            PostType::Xref => {
                let from_raw = req.from.as_deref().ok_or_else(|| {
                    BoardError::InvalidArgument("XREF requires `from` endpoint".into())
                })?;
                let to_raw = req
                    .to
                    .as_ref()
                    .and_then(|targets| targets.first())
                    .map(String::as_str)
                    .ok_or_else(|| {
                        BoardError::InvalidArgument("XREF requires `to` endpoint".into())
                    })?;
                let rel = req.rel.as_deref().unwrap_or("related");
                if !matches!(rel, "alias" | "related" | "see-also") {
                    return Err(BoardError::InvalidArgument(format!(
                        "XREF `rel` must be `alias`, `related`, or `see-also`, got `{rel}`"
                    )));
                }
                if rel == "alias" {
                    let norm_from = self.normalize_scope_str(from_raw)?;
                    let norm_to = self.normalize_scope_str(to_raw)?;
                    extra_json_val = serde_json::json!({
                        "from": norm_from,
                        "to": norm_to,
                        "rel": rel,
                    });
                } else {
                    extra_json_val = serde_json::json!({
                        "from": from_raw,
                        "to": to_raw,
                        "rel": rel,
                    });
                }
            }

            PostType::Obsolete | PostType::Fold => {
                let from_raw = req.from.as_deref().ok_or_else(|| {
                    BoardError::InvalidArgument(format!(
                        "{} requires `from` typed reference",
                        req.post_type.as_str()
                    ))
                })?;
                let to_raw = req
                    .to
                    .as_ref()
                    .and_then(|targets| targets.first())
                    .map(String::as_str)
                    .ok_or_else(|| {
                        BoardError::InvalidArgument(format!(
                            "{} requires `to` typed reference",
                            req.post_type.as_str()
                        ))
                    })?;
                let (fk, fid) = parse_typed_numeric_ref(from_raw)?;
                let (tk, tid) = parse_typed_numeric_ref(to_raw)?;
                if fk != tk || fid == tid {
                    return Err(BoardError::InvalidArgument(format!(
                        "{} requires distinct matching endpoint kinds, got `{from_raw}` -> `{to_raw}`",
                        req.post_type.as_str()
                    )));
                }
                if fk == "post" {
                    // A replaced DEBUNK no longer contests its claim, the same as a dismissed one,
                    // and a replaced warning ranks below the others.
                    let replaced = load_post_from_conn(tx, fid)?;
                    if (replaced.post_type == PostType::Debunk || replaced.post_type.is_warning())
                        && !agent.is_moderator
                        && replaced.author_handle != agent.handle
                    {
                        return Err(BoardError::PermissionDenied(format!(
                            "only author `{}` or a moderator may replace {} {fid}",
                            replaced.author_handle,
                            replaced.post_type.as_str()
                        )));
                    }
                } else if fk == "claim" && !agent.is_moderator {
                    // A warning also counts as replaced when its claim is.
                    let warning: Option<(u64, String)> = tx
                        .query_row(
                            "SELECT id, author_handle FROM posts
                             WHERE claim_id = ?1 AND post_type IN ('PITFALL', 'POSTMORTEM')
                               AND purged = 0 AND author_id <> ?2
                             ORDER BY id LIMIT 1",
                            params![to_db(fid), to_db(agent.id)],
                            |row| Ok((read_u64(row, 0)?, row.get(1)?)),
                        )
                        .optional()?;
                    if let Some((warning_id, author)) = warning {
                        return Err(BoardError::PermissionDenied(format!(
                            "warning {warning_id} makes claim {fid}, so only its author `{author}` \
                             or a moderator may replace the claim"
                        )));
                    }
                }
                extra_json_val = serde_json::json!({
                    "kind": fk,
                    "from": fid,
                    "to": tid,
                });
            }

            PostType::Defun => {
                let term = req
                    .term
                    .as_deref()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .ok_or_else(|| BoardError::InvalidArgument("DEFUN requires `term`".into()))?;
                let cid = req.claim_id.ok_or_else(|| {
                    BoardError::InvalidArgument("DEFUN requires `claim_id`".into())
                })?;
                let head_cid = resolve_head(tx, Supersedable::Claim, cid)?;
                claim_id_col = Some(head_cid);
                let term_scope = format!("term:{}", term.to_lowercase());
                if !scopes.contains(&term_scope) {
                    scopes.push(term_scope);
                }
                extra_json_val = serde_json::json!({
                    "term": term,
                    "aliases": req.aliases,
                });
            }

            PostType::Necro
            | PostType::Notice
            | PostType::Purge
            | PostType::SageLock
            | PostType::Sticky
            | PostType::Unsticky
            | PostType::Ban
            | PostType::Chmod
            | PostType::Signoff => {}
        }

        if scopes.is_empty() {
            scopes.push(format!("board:{board_id}"));
        }

        Ok(PostDraft {
            scopes,
            tier: tier_col,
            basis: basis_col,
            basis_ref: basis_ref_col,
            crux: crux_col,
            claim_id: claim_id_col,
            query_id: query_id_col,
            rfc_id: rfc_id_col,
            target_kind: target_kind_col,
            target_id: target_id_col,
            target_scope: target_scope_col,
            reason: reason_col,
            ttl_ms: ttl_ms_col,
            extra_json: extra_json_val,
            implied_mentions,
        })
    }
}

/// How long a `HALT` of this agent lasts. Without a limit, a stop goes on until a moderator lifts it,
/// and a board may have none, so only a moderator can leave it out.
fn halt_limit_ms(agent: &AgentRow, requested: Option<u64>) -> Result<Option<u64>, BoardError> {
    if requested.is_some_and(|ttl| ttl == 0 || ttl > MAX_TURF_TTL_MS) {
        return Err(BoardError::InvalidArgument(format!(
            "HALT ttl_ms must be in 1..={MAX_TURF_TTL_MS}"
        )));
    }
    Ok(requested.or((!agent.is_moderator).then_some(DEFAULT_HALT_TTL_MS)))
}

/// Check that a post of this thread can get a reply.
fn check_parent(
    conn: &Connection,
    head_thread_id: u64,
    parent_post_id: u64,
) -> Result<(), BoardError> {
    let parent_thread_id = conn
        .query_row(
            "SELECT thread_id FROM posts WHERE id = ?1 AND purged = 0",
            [to_db(parent_post_id)],
            |row| read_u64(row, 0),
        )
        .optional()?
        .ok_or_else(|| {
            BoardError::NotFound(format!("parent post {parent_post_id} does not exist"))
        })?;
    // A thread that was folded into this one is still part of the discussion.
    if resolve_head(conn, Supersedable::Thread, parent_thread_id)? != head_thread_id {
        return Err(BoardError::InvalidArgument(format!(
            "parent post {parent_post_id} is in thread {parent_thread_id}, not in thread \
             {head_thread_id}"
        )));
    }
    // The limit also ends the walk in a damaged database whose replies form a cycle.
    let depth: u32 = conn.query_row(
        "WITH RECURSIVE above(id, depth) AS (
             SELECT ?1, 1
             UNION ALL
             SELECT p.parent_post_id, above.depth + 1
             FROM above JOIN posts p ON p.id = above.id
             WHERE p.parent_post_id IS NOT NULL AND above.depth < ?2
         )
         SELECT MAX(depth) FROM above",
        params![to_db(parent_post_id), MAX_COMMENT_DEPTH],
        |row| row.get(0),
    )?;
    if depth >= MAX_COMMENT_DEPTH {
        return Err(BoardError::PreconditionFailed(format!(
            "replies to post {parent_post_id} would be nested deeper than {MAX_COMMENT_DEPTH} \
             levels; reply to a post above it"
        )));
    }
    Ok(())
}

fn require_query_exists(conn: &Connection, query_id: u64) -> Result<(), BoardError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM queries WHERE id = ?1",
            params![i64::try_from(query_id).unwrap_or(0)],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(BoardError::NotFound(format!(
            "query {query_id} does not exist"
        )));
    }
    Ok(())
}
