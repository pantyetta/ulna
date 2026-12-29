//! RADIUS packet and attribute codec. No I/O, no async.
//!
//! Receiving: [`Packet::parse`], then [`Packet::attributes`], then
//! [`Attributes::verify_message_authenticator`]. Replying: [`ResponseBuilder`].

mod accounting;
pub mod attribute;
mod builder;
mod crypto;
mod mppe;
mod packet;
mod password;
mod vendor;

pub use attribute::{AttributeType, Attributes, MalformedAttributes};
pub use builder::{BuildError, RequestBuilder, ResponseBuilder};
pub use mppe::encrypt_mppe_keys;
pub use packet::{
    Authenticator, Code, IntegrityError, MessageAuthenticator, Packet, PacketError, verify_response,
};
pub use password::{PasswordError, decrypt_user_password, encrypt_user_password};
pub use vendor::{MICROSOFT, vendor_value};

/// Code, Identifier, Length and Authenticator.
pub const HEADER_LEN: usize = 20;
/// RFC 2865 section 3.
pub const MAX_PACKET_LEN: usize = 4096;
/// The one-octet Length covers Type, Length and Value.
pub const MAX_VALUE_LEN: usize = 253;
