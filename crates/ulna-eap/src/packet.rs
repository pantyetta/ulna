//! EAP packet format (RFC 3748 section 4).

pub(crate) const REQUEST: u8 = 1;
pub(crate) const RESPONSE: u8 = 2;
const SUCCESS: u8 = 3;
const FAILURE: u8 = 4;

pub(crate) const TYPE_IDENTITY: u8 = 1;
pub(crate) const TYPE_NAK: u8 = 3;
pub(crate) const TYPE_MD5_CHALLENGE: u8 = 4;
pub(crate) const TYPE_TLS: u8 = 13;
pub(crate) const TYPE_TTLS: u8 = 21;
pub(crate) const TYPE_PEAP: u8 = 25;
pub(crate) const TYPE_MSCHAPV2: u8 = 26;
pub(crate) const TYPE_TLV_EXTENSIONS: u8 = 33;

/// Code, Identifier, Length and Type.
pub(crate) const REQUEST_HEADER: usize = 5;

/// A Response, the only code a server accepts.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Response<'a> {
    pub identifier: u8,
    pub kind: u8,
    pub data: &'a [u8],
}

impl<'a> Response<'a> {
    /// `None` for anything but a well-formed Response. Octets beyond Length
    /// are padding and are ignored.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&[code, identifier, high, low], _) = bytes.split_first_chunk::<4>()?;
        let length = usize::from(u16::from_be_bytes([high, low]));
        let (&kind, data) = bytes.get(4..length)?.split_first()?;
        (code == RESPONSE).then_some(Self {
            identifier,
            kind,
            data,
        })
    }
}

pub(crate) fn request(identifier: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let length = ((REQUEST_HEADER + data.len()) as u16).to_be_bytes();
    let [high, low] = length;
    [&[REQUEST, identifier, high, low, kind], data].concat()
}

/// The Identifier is that of the Response being answered.
pub(crate) fn success(identifier: u8) -> Vec<u8> {
    vec![SUCCESS, identifier, 0, 4]
}

pub(crate) fn failure(identifier: u8) -> Vec<u8> {
    vec![FAILURE, identifier, 0, 4]
}
