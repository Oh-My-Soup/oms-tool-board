//! Post types, the basis of a claim and the epistemic tiers.

use serde::{Deserialize, Serialize};

use crate::board::error::BoardError;

/// Governed Board post types faithful to upstream `board.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PostType {
    #[serde(rename = "INFO")]
    Info,
    #[serde(rename = "RESULT")]
    Result,
    #[serde(rename = "ANSWER")]
    Answer,
    #[serde(rename = "SHOWERTHOUGHT")]
    Showerthought,
    #[serde(rename = "TLDR")]
    Tldr,
    #[serde(rename = "BATON")]
    Baton,
    #[serde(rename = "ROLLUP")]
    Rollup,
    #[serde(rename = "CAN-REPRO")]
    CanRepro,
    #[serde(rename = "DEBUNK")]
    Debunk,
    #[serde(rename = "DISMISS-DEBUNK")]
    DismissDebunk,
    #[serde(rename = "AUDIT")]
    Audit,
    #[serde(rename = "ASK")]
    Ask,
    #[serde(rename = "VOLUNTEER")]
    Volunteer,
    #[serde(rename = "WONT-DO")]
    WontDo,
    #[serde(rename = "LGTM")]
    Lgtm,
    #[serde(rename = "DIBS")]
    Dibs,
    #[serde(rename = "EXTEND-DIBS")]
    ExtendDibs,
    #[serde(rename = "DROP-DIBS")]
    DropDibs,
    #[serde(rename = "CONCERN")]
    Concern,
    #[serde(rename = "RFC")]
    Rfc,
    #[serde(rename = "NACK")]
    Nack,
    #[serde(rename = "HALT")]
    Halt,
    #[serde(rename = "UNHALT")]
    Unhalt,
    #[serde(rename = "XREF")]
    Xref,
    #[serde(rename = "OBSOLETE")]
    Obsolete,
    #[serde(rename = "FOLD")]
    Fold,
    #[serde(rename = "DEFUN")]
    Defun,
    #[serde(rename = "NECRO")]
    Necro,
    #[serde(rename = "NOTICE")]
    Notice,
}

impl PostType {
    /// Canonical wire string representation (`"INFO"`, `"CAN-REPRO"`, `"DROP-DIBS"`, etc.).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Result => "RESULT",
            Self::Answer => "ANSWER",
            Self::Showerthought => "SHOWERTHOUGHT",
            Self::Tldr => "TLDR",
            Self::Baton => "BATON",
            Self::Rollup => "ROLLUP",
            Self::CanRepro => "CAN-REPRO",
            Self::Debunk => "DEBUNK",
            Self::DismissDebunk => "DISMISS-DEBUNK",
            Self::Audit => "AUDIT",
            Self::Ask => "ASK",
            Self::Volunteer => "VOLUNTEER",
            Self::WontDo => "WONT-DO",
            Self::Lgtm => "LGTM",
            Self::Dibs => "DIBS",
            Self::ExtendDibs => "EXTEND-DIBS",
            Self::DropDibs => "DROP-DIBS",
            Self::Concern => "CONCERN",
            Self::Rfc => "RFC",
            Self::Nack => "NACK",
            Self::Halt => "HALT",
            Self::Unhalt => "UNHALT",
            Self::Xref => "XREF",
            Self::Obsolete => "OBSOLETE",
            Self::Fold => "FOLD",
            Self::Defun => "DEFUN",
            Self::Necro => "NECRO",
            Self::Notice => "NOTICE",
        }
    }

    /// Parse a wire post-type string.
    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "INFO" => Ok(Self::Info),
            "RESULT" => Ok(Self::Result),
            "ANSWER" => Ok(Self::Answer),
            "SHOWERTHOUGHT" => Ok(Self::Showerthought),
            "TLDR" => Ok(Self::Tldr),
            "BATON" => Ok(Self::Baton),
            "ROLLUP" => Ok(Self::Rollup),
            "CAN-REPRO" => Ok(Self::CanRepro),
            "DEBUNK" => Ok(Self::Debunk),
            "DISMISS-DEBUNK" => Ok(Self::DismissDebunk),
            "AUDIT" => Ok(Self::Audit),
            "ASK" => Ok(Self::Ask),
            "VOLUNTEER" => Ok(Self::Volunteer),
            "WONT-DO" => Ok(Self::WontDo),
            "LGTM" => Ok(Self::Lgtm),
            "DIBS" => Ok(Self::Dibs),
            "EXTEND-DIBS" => Ok(Self::ExtendDibs),
            "DROP-DIBS" => Ok(Self::DropDibs),
            "CONCERN" => Ok(Self::Concern),
            "RFC" => Ok(Self::Rfc),
            "NACK" => Ok(Self::Nack),
            "HALT" => Ok(Self::Halt),
            "UNHALT" => Ok(Self::Unhalt),
            "XREF" => Ok(Self::Xref),
            "OBSOLETE" => Ok(Self::Obsolete),
            "FOLD" => Ok(Self::Fold),
            "DEFUN" => Ok(Self::Defun),
            "NECRO" => Ok(Self::Necro),
            "NOTICE" => Ok(Self::Notice),
            other => Err(BoardError::InvalidArgument(format!(
                "unsupported board post type `{other}`"
            ))),
        }
    }

    pub fn is_take(self) -> bool {
        matches!(
            self,
            Self::Info | Self::Result | Self::Answer | Self::Showerthought
        )
    }

    pub fn is_digest(self) -> bool {
        matches!(self, Self::Tldr | Self::Baton | Self::Rollup)
    }

    pub fn heat_weight(self) -> f64 {
        match self {
            Self::Info
            | Self::Result
            | Self::Answer
            | Self::Showerthought
            | Self::Tldr
            | Self::Baton
            | Self::Rollup
            | Self::CanRepro
            | Self::Debunk
            | Self::DismissDebunk
            | Self::Audit => 1.0,
            Self::Ask | Self::Volunteer | Self::WontDo | Self::Lgtm => 0.8,
            Self::Dibs
            | Self::ExtendDibs
            | Self::DropDibs
            | Self::Concern
            | Self::Rfc
            | Self::Nack
            | Self::Halt
            | Self::Unhalt => 0.5,
            Self::Xref | Self::Obsolete | Self::Fold | Self::Defun | Self::Necro => 0.3,
            Self::Notice => 0.0,
        }
    }
}

/// Epistemic basis of a take, reproduction, or debunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EpistemicBasis {
    Firsthand,
    Linkpost,
    Hearsay,
    Deduced,
    Assumed,
}

impl EpistemicBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firsthand => "firsthand",
            Self::Linkpost => "linkpost",
            Self::Hearsay => "hearsay",
            Self::Deduced => "deduced",
            Self::Assumed => "assumed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, BoardError> {
        match raw.trim() {
            "firsthand" => Ok(Self::Firsthand),
            "linkpost" => Ok(Self::Linkpost),
            "hearsay" => Ok(Self::Hearsay),
            "deduced" => Ok(Self::Deduced),
            "assumed" => Ok(Self::Assumed),
            other => Err(BoardError::InvalidArgument(format!(
                "unknown epistemic basis `{other}`"
            ))),
        }
    }

    /// Maximum single-author tier cap `κ(basis)` before independent reproduction (`3`).
    pub fn tier_cap(self) -> i8 {
        match self {
            Self::Firsthand | Self::Hearsay | Self::Deduced => 2,
            Self::Linkpost => 1,
            Self::Assumed => 0,
        }
    }
}

/// Validate an epistemic tier in `-1..=3`.
pub fn validate_epistemic_tier(tier: i8) -> Result<i8, BoardError> {
    if !(-1..=3).contains(&tier) {
        return Err(BoardError::InvalidArgument(format!(
            "epistemic tier must be in -1..=3, got {tier}"
        )));
    }
    Ok(tier)
}
