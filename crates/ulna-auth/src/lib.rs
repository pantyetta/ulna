//! Checking who someone is: PAP and CHAP (design 0003), MS-CHAP-V2 (design
//! 0010), and the vocabulary shared with EAP.

mod accounting;
mod credential;
mod decision;
mod device;
mod login;
mod mac;
mod password;
mod store;
mod text;
mod vlan;

pub use accounting::{AccountingError, AccountingRecord, Report, Session, SessionEvent};
pub use credential::{Credential, CredentialError};
pub use decision::{Decision, Method, Outcome, Reason, ReplyAttributes};
pub use device::{authenticate_device, check_device, claimed_device};
pub use login::{Checked, Login, MsChapV2Response, MsChapV2Success, Proof, Verdict};
pub use mac::MacAddress;
pub use password::{AuthError, PasswordAuthenticator, carries_password, hash_password, nt_hash};
pub use store::{CredentialStore, Device, DeviceStore, Devices, StaticStore, StoreError, User};
pub use text::readable;
use ulna_proto::{Attributes, Authenticator};
pub use vlan::VlanId;

/// A request that has passed verification.
pub struct AccessRequest<'a> {
    pub attributes: Attributes<'a>,
    pub authenticator: &'a Authenticator,
    /// Shared with the client.
    pub secret: &'a [u8],
}
