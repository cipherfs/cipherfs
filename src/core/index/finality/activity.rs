//! A self-authored return marker; its admitted anchor is the carrying segment's `base_anchor`.

/// Returning participation; ordinary revoked authority is never restored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberActive;
