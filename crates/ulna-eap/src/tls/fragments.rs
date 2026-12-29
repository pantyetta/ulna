//! Fragments of TLS messages (RFC 5216 section 3). Knows nothing about TLS.

use crate::packet::REQUEST_HEADER;

const LENGTH_INCLUDED: u8 = 0x80;
const MORE_FRAGMENTS: u8 = 0x40;
const START: u8 = 0x20;
/// The version in the flags of the methods that have one. Only 0 is supported.
pub(crate) const VERSION: u8 = 0x07;
/// RFC 5216 section 2.1.5 suggests this limit.
pub(super) const MAX_MESSAGE: usize = 64 * 1024;
/// Flags and TLS Message Length.
const FRAGMENT_HEADER: usize = 5;

/// Type-Data of the request that opens a method.
pub(crate) fn start() -> Vec<u8> {
    vec![START]
}

pub(crate) fn acknowledgement() -> Vec<u8> {
    vec![0]
}

/// The packet makes no sense at this point and changed nothing.
#[derive(Debug)]
pub(crate) struct Invalid;

pub(super) enum Received {
    /// The peer has more to send and waits for an acknowledgement.
    Fragment,
    Acknowledgement,
    Message(Vec<u8>),
}

/// Reassembles what the peer sends.
#[derive(Default)]
pub(super) struct Incoming {
    message: Vec<u8>,
    announced: Option<usize>,
}

impl Incoming {
    /// Takes the Type-Data of a response.
    pub fn receive(&mut self, data: &[u8]) -> Result<Received, Invalid> {
        let (&flags, mut rest) = data.split_first().ok_or(Invalid)?;
        let more = flags & MORE_FRAGMENTS != 0;
        let mut announced = self.announced;
        if flags & LENGTH_INCLUDED != 0 {
            let (length, tail) = rest.split_first_chunk::<4>().ok_or(Invalid)?;
            let length = u32::from_be_bytes(*length) as usize;
            // Some peers repeat the length in every fragment.
            if length > MAX_MESSAGE || announced.is_some_and(|a| a != length) {
                return Err(Invalid);
            }
            announced = Some(length);
            rest = tail;
        }
        if rest.is_empty() {
            let idle = self.message.is_empty() && !more;
            return if idle {
                Ok(Received::Acknowledgement)
            } else {
                Err(Invalid)
            };
        }
        let total = self.message.len() + rest.len();
        let limit = announced.unwrap_or(MAX_MESSAGE);
        if total > limit || (!more && announced.is_some_and(|a| a != total)) {
            return Err(Invalid);
        }
        self.message.extend_from_slice(rest);
        if more {
            self.announced = announced;
            return Ok(Received::Fragment);
        }
        self.announced = None;
        Ok(Received::Message(std::mem::take(&mut self.message)))
    }
}

/// Cuts what the server sends into fragments.
pub(super) struct Outgoing {
    message: Vec<u8>,
    sent: usize,
    max_fragment: usize,
}

impl Outgoing {
    pub fn new(max_packet: usize) -> Self {
        Self {
            message: Vec::new(),
            sent: 0,
            max_fragment: max_packet
                .saturating_sub(REQUEST_HEADER + FRAGMENT_HEADER)
                .max(1),
        }
    }

    pub fn is_pending(&self) -> bool {
        self.sent < self.message.len()
    }

    /// Where to append data, once the previous message is fully sent.
    pub fn buffer(&mut self) -> &mut Vec<u8> {
        if !self.is_pending() {
            self.message.clear();
            self.sent = 0;
        }
        &mut self.message
    }

    /// Type-Data of the next request.
    pub fn next(&mut self) -> Vec<u8> {
        let rest = self.message.get(self.sent..).unwrap_or_default();
        let fragment = rest.get(..self.max_fragment).unwrap_or(rest);
        let more = fragment.len() < rest.len();
        let mut data = Vec::with_capacity(FRAGMENT_HEADER + fragment.len());
        match (more, self.sent) {
            (true, 0) => {
                data.push(LENGTH_INCLUDED | MORE_FRAGMENTS);
                data.extend_from_slice(&(self.message.len() as u32).to_be_bytes());
            }
            (true, _) => data.push(MORE_FRAGMENTS),
            (false, _) => data.push(0),
        }
        data.extend_from_slice(fragment);
        self.sent += fragment.len();
        data
    }
}
