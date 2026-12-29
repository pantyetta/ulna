//! Turning an outcome into a signed reply.

use ulna_auth::Outcome;
use ulna_proto::{AttributeType, BuildError, Code, Packet, ResponseBuilder};

/// Acknowledges a report that is stored.
pub(super) fn accounting(request: &Packet<'_>, secret: &[u8]) -> Result<Vec<u8>, BuildError> {
    encode(request, Code::ACCOUNTING_RESPONSE, &[], secret)
}

pub(super) fn build(
    request: &Packet<'_>,
    outcome: Outcome,
    secret: &[u8],
) -> Result<(Code, Vec<u8>), BuildError> {
    let (code, attributes) = match outcome {
        Outcome::Accept(a) => (Code::ACCESS_ACCEPT, a),
        Outcome::Reject(a) => (Code::ACCESS_REJECT, a),
        Outcome::Challenge(a) => (Code::ACCESS_CHALLENGE, a),
    };
    match encode(request, code, &attributes, secret) {
        Ok(reply) => Ok((code, reply)),
        Err(error) => {
            tracing::error!(%error, "cannot build the reply, rejecting instead");
            encode(request, Code::ACCESS_REJECT, &[], secret).map(|r| (Code::ACCESS_REJECT, r))
        }
    }
}

fn encode(
    request: &Packet<'_>,
    code: Code,
    attributes: &[(AttributeType, Vec<u8>)],
    secret: &[u8],
) -> Result<Vec<u8>, BuildError> {
    let mut reply = ResponseBuilder::new(code, request);
    for (kind, value) in attributes {
        reply.attribute(*kind, value)?;
    }
    // RFC 2865 section 2: unmodified and in order. An empty one is invalid.
    if let Ok(received) = request.attributes() {
        for value in received
            .all(AttributeType::PROXY_STATE)
            .filter(|v| !v.is_empty())
        {
            reply.attribute(AttributeType::PROXY_STATE, value)?;
        }
    }
    Ok(reply.finish(secret))
}
