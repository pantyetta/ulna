//! Attribute types and iteration.

use crate::MAX_VALUE_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttributeType(pub u8);

impl AttributeType {
    pub const USER_NAME: Self = Self(1);
    pub const USER_PASSWORD: Self = Self(2);
    pub const CHAP_PASSWORD: Self = Self(3);
    pub const NAS_IP_ADDRESS: Self = Self(4);
    pub const NAS_PORT: Self = Self(5);
    pub const SERVICE_TYPE: Self = Self(6);
    pub const FRAMED_MTU: Self = Self(12);
    pub const REPLY_MESSAGE: Self = Self(18);
    pub const STATE: Self = Self(24);
    pub const FRAMED_IP_ADDRESS: Self = Self(8);
    pub const CLASS: Self = Self(25);
    pub const VENDOR_SPECIFIC: Self = Self(26);
    pub const SESSION_TIMEOUT: Self = Self(27);
    pub const CALLED_STATION_ID: Self = Self(30);
    pub const CALLING_STATION_ID: Self = Self(31);
    pub const NAS_IDENTIFIER: Self = Self(32);
    pub const PROXY_STATE: Self = Self(33);
    pub const ACCT_STATUS_TYPE: Self = Self(40);
    pub const ACCT_DELAY_TIME: Self = Self(41);
    pub const ACCT_INPUT_OCTETS: Self = Self(42);
    pub const ACCT_OUTPUT_OCTETS: Self = Self(43);
    pub const ACCT_SESSION_ID: Self = Self(44);
    pub const ACCT_SESSION_TIME: Self = Self(46);
    pub const ACCT_INPUT_PACKETS: Self = Self(47);
    pub const ACCT_OUTPUT_PACKETS: Self = Self(48);
    pub const ACCT_TERMINATE_CAUSE: Self = Self(49);
    pub const ACCT_MULTI_SESSION_ID: Self = Self(50);
    pub const ACCT_INPUT_GIGAWORDS: Self = Self(52);
    pub const ACCT_OUTPUT_GIGAWORDS: Self = Self(53);
    pub const CHAP_CHALLENGE: Self = Self(60);
    pub const TUNNEL_TYPE: Self = Self(64);
    pub const TUNNEL_MEDIUM_TYPE: Self = Self(65);
    pub const EAP_MESSAGE: Self = Self(79);
    pub const TUNNEL_PRIVATE_GROUP_ID: Self = Self(81);
    pub const MESSAGE_AUTHENTICATOR: Self = Self(80);
    pub const ACCT_INTERIM_INTERVAL: Self = Self(85);
    pub const NAS_PORT_ID: Self = Self(87);
    /// RFC 3576.
    pub const ERROR_CAUSE: Self = Self(101);
    pub const NAS_IPV6_ADDRESS: Self = Self(95);
    /// RFC 6929. The value begins with an extended type.
    pub const EXTENDED_1: Self = Self(241);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("attribute at octet {offset} has an invalid length")]
pub struct MalformedAttributes {
    /// Offset from the start of the attributes.
    pub offset: usize,
}

/// A well-formed attribute list. Every length has been checked.
#[derive(Clone, Copy)]
pub struct Attributes<'a> {
    bytes: &'a [u8],
}

impl<'a> Attributes<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, MalformedAttributes> {
        let mut rest = bytes;
        while !rest.is_empty() {
            rest = split_first(rest)
                .ok_or(MalformedAttributes {
                    offset: bytes.len() - rest.len(),
                })?
                .1;
        }
        Ok(Self { bytes })
    }

    /// Types and values, in the order received.
    pub fn iter(&self) -> impl Iterator<Item = (AttributeType, &'a [u8])> + use<'a> {
        let mut rest = self.bytes;
        std::iter::from_fn(move || {
            let (attribute, tail) = split_first(rest)?;
            rest = tail;
            Some(attribute)
        })
    }

    pub fn all(&self, wanted: AttributeType) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        self.iter()
            .filter(move |(t, _)| *t == wanted)
            .map(|(_, v)| v)
    }

    #[must_use]
    pub fn first(&self, wanted: AttributeType) -> Option<&'a [u8]> {
        self.all(wanted).next()
    }

    #[must_use]
    pub fn contains(&self, wanted: AttributeType) -> bool {
        self.first(wanted).is_some()
    }

    pub(crate) fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Values may be secret, so only types and lengths are shown.
impl std::fmt::Debug for Attributes<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|(t, v)| (t.0, v.len())))
            .finish()
    }
}

type Attribute<'a> = (AttributeType, &'a [u8]);

fn split_first(bytes: &[u8]) -> Option<(Attribute<'_>, &[u8])> {
    let (&[kind, len], _) = bytes.split_first_chunk::<2>()?;
    let (attribute, rest) = bytes.split_at_checked(usize::from(len))?;
    // A Length below 2 leaves no room for its own header.
    let value = attribute.get(2..)?;
    Some(((AttributeType(kind), value), rest))
}

/// Appends an attribute. The caller has checked the value length.
pub(crate) fn push(out: &mut Vec<u8>, kind: AttributeType, value: &[u8]) {
    debug_assert!(value.len() <= MAX_VALUE_LEN);
    out.push(kind.0);
    out.push((value.len() + 2) as u8);
    out.extend_from_slice(value);
}
