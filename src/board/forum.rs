//! The forum view of the board: sub-boards, feeds and trees of replies.

mod channel;
mod feed;
mod tree;

pub(super) use self::feed::STALE_SHARE;
pub use self::{
    channel::{
        DEFAULT_BOARD_CHANNEL, SubBoard, WELL_KNOWN_BOARD_CHANNELS, normalize_board_channel,
    },
    feed::{FeedSort, ForumFeedEntry, ForumFeedQuery},
    tree::{CommentNode, CommentSort, ThreadTree, ThreadTreeQuery},
};
