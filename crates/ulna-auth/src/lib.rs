//! Checking who someone is: PAP and CHAP (design 0003), MS-CHAP-V2 (design
//! 0010), and the vocabulary shared with EAP.

mod credential;
mod decision;
mod device;
mod login;
mod mac;
mod password;
mod store;

pub use credential::{Credential, CredentialError};
pub use decision::{Decision, Method, Outcome, Reason, ReplyAttributes};
pub use device::{authenticate_device, check_device, claimed_device};
pub use login::{Login, MsChapV2Response, MsChapV2Success, Proof, Verdict};
pub use mac::MacAddress;
pub use password::{AuthError, PasswordAuthenticator, carries_password, hash_password, nt_hash};
pub use store::{CredentialStore, DeviceStore, Devices, StaticStore, StoreError};
use ulna_proto::{Attributes, Authenticator};

/// A request that has passed verification.
pub struct AccessRequest<'a> {
    pub attributes: Attributes<'a>,
    pub authenticator: &'a Authenticator,
    /// Shared with the client.
    pub secret: &'a [u8],
}
