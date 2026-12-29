//! EAP methods. Each has its own module below.

mod eap_tls;

use zeroize::Zeroizing;

pub(crate) use self::eap_tls::EapTls;
use crate::session::FailureReason;

pub(crate) enum MethodStep {
    /// Type-Data for the next request.
    Request(Vec<u8>),
    Success {
        msk: Zeroizing<[u8; 64]>,
        identity: Option<String>,
    },
    Failure(FailureReason, String),
}
