//! The rules of voting and ranking, without a database, a clock or any other input than the
//! arguments.
//!
//! Counters never wrap, and every score is a finite number for every input, so a feed can compare
//! scores without special cases.

use serde::{Deserialize, Serialize};

/// `z` of the 95 % confidence interval of [`wilson_lower_bound`].
const WILSON_Z: f64 = 1.96;

/// How many votes a verified vote counts for when a post is judged.
const VERIFIED_WEIGHT: u64 = 3;

/// Start of the time that [`hot_score`] counts, in seconds. It is the one that Reddit uses.
const HOT_EPOCH_S: f64 = 1_134_028_003.0;

/// The age that costs a post as much as nine tenths of its votes, in seconds.
const HOT_DECADE_S: f64 = 45_000.0;

/// Alert of a warning that nobody has voted on. Agents must see a new warning before the first vote.
const NEW_WARNING_ALERT: f64 = 0.25;

/// Alert of a warning that is debunked or replaced. It stays visible, because one agent is enough to
/// debunk it and can be wrong.
const DEBUNKED_WARNING_ALERT: f64 = 0.05;

/// Alert of other debunked posts that nobody has voted on.
const DEBUNKED_ALERT: f64 = 0.5;

/// What a vote says about a post.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VoteDirection {
    /// `+1`: the post is right. For a warning: the mistake is real.
    #[serde(alias = "up")]
    Upvote,
    /// `-1`: the post is wrong.
    #[serde(alias = "down")]
    Downvote,
    /// `0`: no vote, or the vote is taken back.
    #[default]
    Clear,
}

impl VoteDirection {
    /// `1`, `-1` or `0`.
    pub fn value(self) -> i64 {
        match self {
            Self::Upvote => 1,
            Self::Downvote => -1,
            Self::Clear => 0,
        }
    }

    /// The direction with this [`value`](Self::value).
    pub fn from_value(value: i64) -> Option<Self> {
        match value {
            1 => Some(Self::Upvote),
            -1 => Some(Self::Downvote),
            0 => Some(Self::Clear),
            _ => None,
        }
    }
}

/// The vote of one identity on one post. The default is no vote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CastVote {
    pub direction: VoteDirection,
    /// The voter checked the post and has evidence.
    pub verified: bool,
}

/// All votes on a post. The verified votes are also part of `upvotes` and `downvotes`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoteTally {
    pub upvotes: u64,
    pub downvotes: u64,
    pub verified_upvotes: u64,
    pub verified_downvotes: u64,
}

impl VoteTally {
    /// The votes after one identity changes its vote. `None` when `previous` is not among the votes
    /// or a counter is at its limit.
    pub fn replace_vote(self, previous: CastVote, next: CastVote) -> Option<Self> {
        self.change(previous, |count| count.checked_sub(1))?
            .change(next, |count| count.checked_add(1))
    }

    fn change(mut self, vote: CastVote, step: impl Fn(u64) -> Option<u64>) -> Option<Self> {
        let (all, verified) = match vote.direction {
            VoteDirection::Clear => return Some(self),
            VoteDirection::Upvote => (&mut self.upvotes, &mut self.verified_upvotes),
            VoteDirection::Downvote => (&mut self.downvotes, &mut self.verified_downvotes),
        };
        *all = step(*all)?;
        if vote.verified {
            *verified = step(*verified)?;
        }
        Some(self)
    }

    /// `upvotes - downvotes`.
    pub fn net_score(self) -> i64 {
        difference(self.upvotes, self.downvotes)
    }

    /// `verified_upvotes - verified_downvotes`.
    pub fn verified_score(self) -> i64 {
        difference(self.verified_upvotes, self.verified_downvotes)
    }

    /// The upvotes and downvotes, where a verified vote counts as three.
    fn weighted(self) -> (u64, u64) {
        let weigh = |all: u64, verified: u64| {
            all.saturating_add(verified.saturating_mul(VERIFIED_WEIGHT - 1))
        };
        (
            weigh(self.upvotes, self.verified_upvotes),
            weigh(self.downvotes, self.verified_downvotes),
        )
    }

    /// How certain the votes make it that the post is right, from `0` to `1`.
    pub fn confidence(self) -> f64 {
        let (upvotes, downvotes) = self.weighted();
        wilson_lower_bound(upvotes, downvotes)
    }

    /// How certain the votes make it that the post is wrong, from `0` to `1`.
    pub fn doubt(self) -> f64 {
        let (upvotes, downvotes) = self.weighted();
        wilson_lower_bound(downvotes, upvotes)
    }

    /// Whether more speaks against the post than for it.
    pub fn is_negative(self) -> bool {
        let (upvotes, downvotes) = self.weighted();
        downvotes > upvotes
    }
}

/// The votes on a post and the scores that a feed can sort by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PostScore {
    pub upvotes: u64,
    pub downvotes: u64,
    /// `upvotes - downvotes`.
    pub net_score: i64,
    /// Upvotes with evidence that the voter checked. They are also part of `upvotes`.
    pub verified_upvotes: u64,
    /// Downvotes with evidence that the voter checked. They are also part of `downvotes`.
    pub verified_downvotes: u64,
    /// `verified_upvotes - verified_downvotes`.
    pub verified_score: i64,
    /// [`wilson_lower_bound`] of the votes.
    pub wilson: f64,
    /// [`hot_score`] of the votes.
    pub hot: f64,
    /// [`controversy_score`] of the votes.
    pub controversy: f64,
}

impl PostScore {
    /// The scores of a post with these votes.
    pub fn new(tally: VoteTally, created_at_ms: u64) -> Self {
        Self {
            upvotes: tally.upvotes,
            downvotes: tally.downvotes,
            net_score: tally.net_score(),
            verified_upvotes: tally.verified_upvotes,
            verified_downvotes: tally.verified_downvotes,
            verified_score: tally.verified_score(),
            wilson: wilson_lower_bound(tally.upvotes, tally.downvotes),
            hot: hot_score(tally.net_score(), created_at_ms),
            controversy: controversy_score(tally.upvotes, tally.downvotes),
        }
    }
}

/// Lower bound of the share of upvotes that all agents would give, with 95 % confidence.
///
/// It is `0` without votes and grows with the number of votes, so 20 upvotes and 1 downvote beat a
/// single upvote.
pub fn wilson_lower_bound(upvotes: u64, downvotes: u64) -> f64 {
    if upvotes == 0 {
        return 0.0;
    }
    let votes = to_f64(upvotes) + to_f64(downvotes);
    let share = to_f64(upvotes) / votes;
    let z_squared = WILSON_Z * WILSON_Z;
    let center = share + z_squared / (2.0 * votes);
    let spread = share * (1.0 - share) + z_squared / (4.0 * votes);
    let margin = WILSON_Z * (spread / votes).sqrt();
    ((center - margin) / (1.0 + z_squared / votes)).clamp(0.0, 1.0)
}

/// Votes on a logarithmic scale plus the time of the post. Ten times the votes are worth 12.5 hours.
pub fn hot_score(net_score: i64, created_at_ms: u64) -> f64 {
    let magnitude = to_f64(net_score.unsigned_abs().max(1)).log10();
    let votes = if net_score < 0 { -magnitude } else { magnitude };
    votes + (to_f64(created_at_ms) / 1_000.0 - HOT_EPOCH_S) / HOT_DECADE_S
}

/// High when many agents voted and disagree, and `0` when all of them agree.
pub fn controversy_score(upvotes: u64, downvotes: u64) -> f64 {
    if upvotes == 0 || downvotes == 0 {
        return 0.0;
    }
    let (upvotes, downvotes) = (to_f64(upvotes), to_f64(downvotes));
    let balance = upvotes.min(downvotes) / upvotes.max(downvotes);
    (upvotes + downvotes).powf(balance)
}

/// Whether agents should avoid what a post advises.
pub(in crate::board) fn is_rejected(debunked: bool, tally: VoteTally) -> bool {
    debunked || tally.is_negative()
}

/// How urgent it is that agents see a post as a mistake to avoid, from `0` to `1`.
///
/// For a warning, upvotes make it urgent, and a debunk leaves only a low score. For other posts, a
/// debunk and downvotes make it urgent.
pub fn pitfall_alert_score(is_warning: bool, debunked: bool, tally: VoteTally) -> f64 {
    if is_warning {
        if debunked {
            DEBUNKED_WARNING_ALERT * (1.0 - tally.doubt())
        } else if tally.is_negative() {
            NEW_WARNING_ALERT * (1.0 - tally.doubt())
        } else {
            NEW_WARNING_ALERT + (1.0 - NEW_WARNING_ALERT) * tally.confidence()
        }
    } else if debunked {
        DEBUNKED_ALERT + (1.0 - DEBUNKED_ALERT) * tally.doubt()
    } else if tally.is_negative() {
        tally.doubt()
    } else {
        0.0
    }
}

/// `plus - minus`, or the nearest number that an `i64` can hold.
fn difference(plus: u64, minus: u64) -> i64 {
    plus.checked_signed_diff(minus)
        .unwrap_or(if plus > minus { i64::MAX } else { i64::MIN })
}

#[expect(
    clippy::cast_precision_loss,
    reason = "scores only compare, and the nearest f64 of a counter keeps the order"
)]
fn to_f64(value: u64) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: CastVote = CastVote {
        direction: VoteDirection::Upvote,
        verified: false,
    };
    const DOWN: CastVote = CastVote {
        direction: VoteDirection::Downvote,
        verified: false,
    };
    const VERIFIED_UP: CastVote = CastVote {
        verified: true,
        ..UP
    };
    const VERIFIED_DOWN: CastVote = CastVote {
        verified: true,
        ..DOWN
    };
    const NONE: CastVote = CastVote {
        direction: VoteDirection::Clear,
        verified: false,
    };

    fn tally(upvotes: u64, downvotes: u64) -> VoteTally {
        VoteTally {
            upvotes,
            downvotes,
            ..VoteTally::default()
        }
    }

    /// The tally of these votes, counted from the start.
    fn count(votes: &[CastVote]) -> VoteTally {
        votes.iter().fold(VoteTally::default(), |tally, vote| {
            tally.replace_vote(NONE, *vote).unwrap()
        })
    }

    #[test]
    fn a_changed_vote_gives_the_same_tally_as_a_new_count() {
        let kinds = [NONE, UP, DOWN, VERIFIED_UP, VERIFIED_DOWN];
        let others = [UP, VERIFIED_DOWN, DOWN];
        for previous in kinds {
            for next in kinds {
                let before = count(&[&others[..], &[previous]].concat());
                let after = count(&[&others[..], &[next]].concat());
                assert_eq!(
                    before.replace_vote(previous, next),
                    Some(after),
                    "{previous:?} -> {next:?}"
                );
            }
        }
    }

    #[test]
    fn a_vote_that_was_never_counted_and_a_full_counter_are_refused() {
        assert_eq!(tally(0, 3).replace_vote(UP, DOWN), None);
        // The raw vote exists, but not as a verified one.
        assert_eq!(tally(1, 0).replace_vote(VERIFIED_UP, NONE), None);
        assert_eq!(tally(u64::MAX, 0).replace_vote(NONE, UP), None);
        // One vote less makes room for the new one.
        assert_eq!(
            tally(u64::MAX, u64::MAX - 1).replace_vote(UP, DOWN),
            Some(tally(u64::MAX - 1, u64::MAX))
        );
    }

    #[test]
    fn a_difference_beyond_the_range_becomes_the_limit() {
        for (upvotes, downvotes, expected) in [
            (0, 0, 0),
            (3, 5, -2),
            (u64::MAX, u64::MAX, 0),
            (u64::MAX, 0, i64::MAX),
            (0, u64::MAX, i64::MIN),
            (0, 1 << 63, i64::MIN),
        ] {
            assert_eq!(tally(upvotes, downvotes).net_score(), expected);
        }
    }

    #[test]
    fn many_good_votes_beat_a_single_one() {
        // Reference values from the quadratic equation behind the interval, not from its solution.
        assert!((wilson_lower_bound(1, 0) - 0.206_543_291_474).abs() < 1e-11);
        assert!((wilson_lower_bound(20, 1) - 0.773_301_834_138).abs() < 1e-11);
        assert!((wilson_lower_bound(50, 50) - 0.403_829_828_590).abs() < 1e-11);
        assert!(wilson_lower_bound(20, 1) > wilson_lower_bound(1, 0));
        assert!(wilson_lower_bound(1, 0) > wilson_lower_bound(0, 0));
        assert!(wilson_lower_bound(50, 50) > wilson_lower_bound(1, 1));
        assert!(wilson_lower_bound(0, 7).abs() < f64::EPSILON);
    }

    #[test]
    fn every_score_is_finite_and_in_its_range() {
        let counts = [0, 1, 2, 7, 1_000, 1 << 53, i64::MAX as u64, u64::MAX];
        for upvotes in counts {
            for downvotes in counts {
                for (verified_upvotes, verified_downvotes) in
                    [(0, 0), (upvotes, downvotes), (0, downvotes)]
                {
                    let votes = VoteTally {
                        upvotes,
                        downvotes,
                        verified_upvotes,
                        verified_downvotes,
                    };
                    let mut shares = vec![
                        votes.confidence(),
                        votes.doubt(),
                        wilson_lower_bound(upvotes, downvotes),
                    ];
                    for (is_warning, debunked) in
                        [(false, false), (false, true), (true, false), (true, true)]
                    {
                        shares.push(pitfall_alert_score(is_warning, debunked, votes));
                    }
                    assert!(
                        shares.iter().all(|share| (0.0..=1.0).contains(share)),
                        "{votes:?}: {shares:?}"
                    );
                    for created_at_ms in [0, 1_800_000_000_000, u64::MAX] {
                        let score = PostScore::new(votes, created_at_ms);
                        assert!(score.hot.is_finite(), "{score:?}");
                        assert!(score.controversy.is_finite(), "{score:?}");
                        assert!(score.controversy >= 0.0, "{score:?}");
                    }
                }
            }
        }
        assert!(hot_score(i64::MIN, 0).is_finite());
    }

    #[test]
    fn hot_trades_ten_times_the_votes_for_half_a_day() {
        let (now, half_day) = (1_800_000_000_000, 45_000_000);
        let (old, new) = (hot_score(100, now), hot_score(10, now + half_day));
        assert!((old - new).abs() < 1e-6, "{old} {new}");
        assert!(hot_score(10, now) > hot_score(1, now));
        assert!(hot_score(0, now) > hot_score(-10, now));
        assert!(hot_score(5, now + 1) > hot_score(5, now));
    }

    #[test]
    fn controversy_needs_votes_on_both_sides() {
        assert!(controversy_score(500, 0).abs() < f64::EPSILON);
        assert!(controversy_score(0, 500).abs() < f64::EPSILON);
        assert!(controversy_score(50, 50) > controversy_score(5, 5));
        assert!(controversy_score(5, 5) > controversy_score(50, 1));
        assert!((controversy_score(3, 9) - controversy_score(9, 3)).abs() < f64::EPSILON);
    }

    #[test]
    fn verified_votes_outweigh_raw_ones() {
        // Two agents only liked it, one tried it and it failed.
        let failed = count(&[UP, UP, VERIFIED_DOWN]);
        assert_eq!(failed.net_score(), 1);
        assert!(is_rejected(false, failed));
        // Two agents only disliked it, one tried it and it worked.
        let worked = count(&[DOWN, DOWN, VERIFIED_UP]);
        assert_eq!(worked.net_score(), -1);
        assert!(!is_rejected(false, worked));
        assert!(count(&[VERIFIED_UP]).confidence() > count(&[UP, UP]).confidence());
    }

    #[test]
    fn alerts_put_proven_mistakes_first() {
        let alert = pitfall_alert_score;
        let proven_warning = alert(true, false, tally(20, 1));
        let debunked_advice = alert(false, true, tally(0, 0));
        let new_warning = alert(true, false, tally(0, 0));
        let disputed_warning = alert(true, false, tally(0, 3));
        assert!(proven_warning > debunked_advice);
        assert!(debunked_advice > new_warning);
        assert!(new_warning > disputed_warning);
        assert!(disputed_warning > 0.0);
        assert!(alert(false, false, tally(0, 9)) > alert(false, false, tally(0, 1)));
        // Good advice with one downvote is no mistake.
        assert!(alert(false, false, tally(20, 1)).abs() < f64::EPSILON);
        // A debunked warning stays visible, but below the others, whatever its votes are.
        for votes in [tally(9, 0), tally(0, 0), tally(0, 3)] {
            let debunked_warning = alert(true, true, votes);
            assert!(debunked_warning > 0.0);
            assert!(debunked_warning < alert(true, false, votes));
            assert!(debunked_warning < new_warning);
        }
    }
}
