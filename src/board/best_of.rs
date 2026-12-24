//! Picks the best entries of a stream without keeping the others.

use std::cmp::Ordering;

use crate::board::voting::VoteTally;

/// The place of a post in a list. The first field that differs decides, and more is better.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rank {
    pub(super) score: f64,
    pub(super) votes: i64,
    pub(super) verified: i64,
    /// The files that the post describes did not change.
    pub(super) fresh: bool,
    pub(super) order: u64,
}

impl Rank {
    pub(super) fn by_order(order: u64) -> Self {
        Self {
            score: 0.0,
            votes: 0,
            verified: 0,
            fresh: true,
            order,
        }
    }

    pub(super) fn by_votes(score: f64, tally: VoteTally, order: u64) -> Self {
        Self {
            score,
            votes: tally.net_score(),
            verified: tally.verified_score(),
            ..Self::by_order(order)
        }
    }

    pub(super) fn compare(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| self.votes.cmp(&other.votes))
            .then_with(|| self.verified.cmp(&other.verified))
            .then_with(|| self.fresh.cmp(&other.fresh))
            .then_with(|| self.order.cmp(&other.order))
    }
}

/// The best entries so far, at most twice as many as wanted.
#[derive(Debug)]
pub(super) struct BestOf<T> {
    wanted: usize,
    entries: Vec<(Rank, T)>,
}

impl<T> BestOf<T> {
    pub(super) fn new(wanted: usize) -> Self {
        Self {
            wanted,
            entries: Vec::new(),
        }
    }

    pub(super) fn offer(&mut self, rank: Rank, entry: T) {
        self.entries.push((rank, entry));
        if self.entries.len() > self.wanted.saturating_mul(2) {
            self.drop_worst();
        }
    }

    /// The best entries, the best one first.
    pub(super) fn into_sorted(mut self) -> impl Iterator<Item = (Rank, T)> {
        self.drop_worst();
        self.entries.into_iter()
    }

    fn drop_worst(&mut self) {
        self.entries
            .sort_by(|(left, _), (right, _)| right.compare(left));
        self.entries.truncate(self.wanted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_best_entries_of_a_long_stream_are_kept_in_order() {
        // 37 has no common factor with 1000, so this gives every number once in a mixed order.
        let numbers = (0..1_000_u64).map(|step| step * 37 % 1_000);
        let mut best = BestOf::new(3);
        for number in numbers {
            best.offer(Rank::by_order(number), number);
            assert!(best.entries.len() <= 6);
        }
        let kept: Vec<u64> = best.into_sorted().map(|(_, number)| number).collect();
        assert_eq!(kept, [999, 998, 997]);
    }
}
