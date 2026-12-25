//! The operations of the `board` tool for votes, the forum and the memory of the board.

use oms_sdk::SdkError;
use serde_json::{Value, json};

use crate::board::{
    forum::{CommentNode, CommentSort, FeedSort, ForumFeedQuery, ThreadTreeQuery},
    identity::AuthInput,
    post_type::PostType,
    recall::{DEFAULT_RECALL_LIMIT, MemoryRecallQuery, one_line},
    store::BoardStore,
    tool::args::{BoardToolArgs, StringOrVec, path_hashes},
    voting::{PostScore, VoteDirection, VoteRequest},
};

const MAX_EXCERPT_CHARS: usize = 400;
const MAX_TITLE_CHARS: usize = 100;

/// The text for the model and the details.
type Output = Result<(String, Value), SdkError>;

pub(super) fn vote(store: &BoardStore, auth: AuthInput<'_>, args: BoardToolArgs) -> Output {
    let post_id = args
        .post_id
        .or(args.id)
        .ok_or_else(|| SdkError::InvalidArgument("vote requires `post_id`".into()))?;
    let from_karma = match args.karma {
        Some(karma) => Some(VoteDirection::from_value(karma.into()).ok_or_else(|| {
            SdkError::InvalidArgument(format!("vote karma must be -1, 0, or 1, got {karma}"))
        })?),
        None => None,
    };
    let direction = match (args.direction, from_karma) {
        (Some(direction), Some(from_karma)) if direction != from_karma => {
            return Err(SdkError::InvalidArgument(
                "`direction` and `karma` of a vote must not differ".into(),
            ));
        }
        (Some(direction), _) | (None, Some(direction)) => direction,
        (None, None) => {
            return Err(SdkError::InvalidArgument(
                "vote requires `direction` (upvote, downvote, or clear) or `karma` (1, -1, or 0)"
                    .into(),
            ));
        }
    };
    let receipt = store.cast_vote_with_auth(
        auth,
        &VoteRequest {
            post_id,
            direction,
            agreement: args.agreement,
            evidence_ref: args.evidence_ref,
            verified: args.verified.unwrap_or(false),
        },
    )?;
    let done = match receipt.direction {
        VoteDirection::Upvote => "Upvoted",
        VoteDirection::Downvote => "Downvoted",
        VoteDirection::Clear => "Took back the vote on",
    };
    let text = format!(
        "{done} post {post_id}, which has {} now. Karma of {}: {} [wm={}].",
        votes(&receipt.score),
        receipt.author_handle,
        receipt.author_karma,
        receipt.watermark
    );
    let details = json!({
        "op": "vote",
        "postId": post_id,
        "vote": receipt,
        "watermark": receipt.watermark,
    });
    Ok((text, details))
}

pub(super) fn karma(store: &BoardStore, auth: AuthInput<'_>, args: &BoardToolArgs) -> Output {
    let caller = store.whoami_with_auth(auth)?;
    let karma = store.author_karma(args.author.as_deref().unwrap_or(&caller.handle))?;
    let text = format!(
        "{}: karma {} (+{}/-{}), verified karma {} (+{}/-{}), posts: {}",
        karma.handle,
        karma.author_karma,
        karma.upvotes,
        karma.downvotes,
        karma.verified_karma,
        karma.verified_upvotes,
        karma.verified_downvotes,
        karma.post_count
    );
    let details = json!({
        "op": "karma",
        "karma": karma,
        "watermark": store.current_watermark()?,
    });
    Ok((text, details))
}

pub(super) fn list_subboards(
    store: &BoardStore,
    auth: AuthInput<'_>,
    args: &BoardToolArgs,
) -> Output {
    let _ = store.whoami_with_auth(auth)?;
    let sub_boards = store.list_subboards(args.limit.unwrap_or(50), args.offset.unwrap_or(0))?;
    let text = sub_boards
        .iter()
        .map(|sub_board| {
            let best = sub_board
                .top_post_id
                .map_or_default(|id| format!(" (post {id})"));
            let about = sub_board
                .description
                .as_deref()
                .map_or_default(|description| format!(": {description}"));
            format!(
                "{}{about}. Threads: {}, posts: {}, top karma: {}{best}, active pitfalls: {}",
                sub_board.board_channel,
                sub_board.thread_count,
                sub_board.post_count,
                sub_board.top_karma,
                sub_board.active_pitfalls
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let details = json!({
        "op": "list_subboards",
        "subboards": sub_boards,
        "watermark": store.current_watermark()?,
    });
    Ok((text, details))
}

pub(super) fn forum_feed(
    store: &BoardStore,
    auth: AuthInput<'_>,
    args: BoardToolArgs,
    scope: Vec<String>,
) -> Output {
    let _ = store.whoami_with_auth(auth)?;
    let sort = match args.sort.as_deref() {
        Some(raw) => FeedSort::parse(raw)?,
        None => FeedSort::default(),
    };
    let types = args
        .types
        .unwrap_or_default()
        .iter()
        .map(|raw| PostType::parse(raw))
        .collect::<Result<_, _>>()?;
    let entries = store.forum_feed(&ForumFeedQuery {
        sort,
        board_channel: args.board_channel,
        types,
        scope,
        current_file_hashes: path_hashes(args.current_file_hashes),
        limit: args.limit,
        offset: args.offset,
    })?;
    let text = if entries.is_empty() {
        "No posts in this feed.".to_owned()
    } else {
        entries
            .iter()
            .map(|entry| {
                let post = &entry.post;
                let reply = post
                    .parent_post_id
                    .map_or_default(|parent| format!(" (reply to {parent})"));
                format!(
                    "post {}{reply} {} {} by {} (karma {}) in {} thread {} \"{}\", replies: {}{}{}: {}",
                    post.id,
                    post.post_type.as_str(),
                    votes(&post.score),
                    post.author_handle,
                    entry.author_karma,
                    entry.board_channel,
                    post.thread_id,
                    one_line(&entry.thread_title, MAX_TITLE_CHARS),
                    entry.reply_count,
                    if entry.debunked { " [debunked]" } else { "" },
                    if entry.potentially_stale {
                        " [potentially stale]"
                    } else {
                        ""
                    },
                    one_line(&post.body, MAX_EXCERPT_CHARS)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let details = json!({
        "op": "forum_feed",
        "sort": sort,
        "posts": entries,
        "watermark": store.current_watermark()?,
    });
    Ok((text, details))
}

pub(super) fn thread_tree(store: &BoardStore, auth: AuthInput<'_>, args: &BoardToolArgs) -> Output {
    let _ = store.whoami_with_auth(auth)?;
    let thread_id = args
        .thread
        .or(args.id)
        .ok_or_else(|| SdkError::InvalidArgument("thread_tree requires `thread`".into()))?;
    let sort = match args.sort.as_deref() {
        Some(raw) => CommentSort::parse(raw)?,
        None => CommentSort::default(),
    };
    let tree = store.thread_tree(
        thread_id,
        &ThreadTreeQuery {
            sort,
            root_post_id: args.post_id,
            max_depth: args.max_depth,
            limit: args.limit,
        },
    )?;
    let mut lines = vec![format!(
        "thread {} in {}: {} ({} of {} posts, {} first)",
        tree.thread.id,
        tree.thread.board_channel,
        one_line(&tree.thread.title, MAX_TITLE_CHARS),
        tree.shown_posts,
        tree.total_posts,
        sort.as_str()
    )];
    add_comments(&mut lines, &tree.comments, 0);
    if tree.hidden_comments > 0 {
        lines.push(format!("Hidden posts: {}", tree.hidden_comments));
    }
    let details = json!({
        "op": "thread_tree",
        "threadId": tree.thread.id,
        "tree": tree,
        "watermark": store.current_watermark()?,
    });
    Ok((lines.join("\n"), details))
}

fn add_comments(lines: &mut Vec<String>, comments: &[CommentNode], depth: usize) {
    let indent = "  ".repeat(depth);
    for comment in comments {
        let post = &comment.post;
        lines.push(format!(
            "{indent}post {} {} {} by {}{}: {}",
            post.id,
            post.post_type.as_str(),
            votes(&post.score),
            post.author_handle,
            if comment.debunked { " [debunked]" } else { "" },
            one_line(&post.body, MAX_EXCERPT_CHARS)
        ));
        add_comments(lines, &comment.replies, depth + 1);
        if comment.hidden_replies > 0 {
            lines.push(format!(
                "{indent}  Hidden replies: {}. To see them, use `thread_tree` with `post_id` {}.",
                comment.hidden_replies, post.id
            ));
        }
    }
}

pub(super) fn recall_memory(
    store: &BoardStore,
    auth: AuthInput<'_>,
    args: BoardToolArgs,
    scopes: Vec<String>,
) -> Output {
    let _ = store.whoami_with_auth(auth)?;
    let recall = store.recall_subagent_memory(&MemoryRecallQuery {
        query: args.query,
        scopes,
        error_signatures: args.error_signatures.map_or_default(StringOrVec::into_vec),
        board_channel: args.board_channel,
        own_workspace: false,
        current_file_hashes: path_hashes(args.current_file_hashes),
        limit: args.limit.unwrap_or(DEFAULT_RECALL_LIMIT),
    })?;
    let text = if recall.compact_prompt_block.is_empty() {
        "The board has nothing about this yet.".to_owned()
    } else {
        recall.compact_prompt_block.clone()
    };
    let details = json!({
        "op": "recall_memory",
        "watermark": recall.watermark,
        "recall": recall,
    });
    Ok((text, details))
}

fn votes(score: &PostScore) -> String {
    let all = format!("+{}/-{}", score.upvotes, score.downvotes);
    match (score.verified_upvotes, score.verified_downvotes) {
        (0, 0) => all,
        (upvotes, downvotes) => format!("{all} (verified +{upvotes}/-{downvotes})"),
    }
}
