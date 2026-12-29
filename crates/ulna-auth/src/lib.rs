//! Authentication framework, PAP and CHAP.

use ulna_proto::AttributeType;

/// Attributes to add to a reply, in order.
pub type ReplyAttributes = Vec<(AttributeType, Vec<u8>)>;

/// What to answer to one Access-Request.
#[derive(Clone)]
pub enum Outcome {
    Accept(ReplyAttributes),
    Reject(ReplyAttributes),
    /// The authentication continues: the client answers with another request.
    Challenge(ReplyAttributes),
}
