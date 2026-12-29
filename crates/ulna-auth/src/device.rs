//! MAC authentication (design 0009): devices that a switch vouches for. Kept
//! apart from users, because everyone can learn a MAC address.

use std::collections::HashSet;

use subtle::ConstantTimeEq;
use ulna_proto::{AttributeType, Attributes};

use crate::{
    AccessRequest, Decision, Login, MacAddress, Method, Outcome, Proof, Reason, ReplyAttributes,
    Verdict,
    password::{chap, request},
};

/// Whether a request is about a device: its User-Name is a MAC address.
///
/// An error if that is not the address the switch sees, which means that
/// somebody typed it.
#[must_use]
pub fn claimed_device(attributes: &Attributes<'_>) -> Option<Result<MacAddress, Reason>> {
    let claimed = MacAddress::parse(attributes.first(AttributeType::USER_NAME)?)?;
    let seen = attributes
        .first(AttributeType::CALLING_STATION_ID)
        .and_then(MacAddress::parse);
    Some(if seen == Some(claimed) {
        Ok(claimed)
    } else {
        Err(Reason::MacMismatch)
    })
}

/// The registered devices.
#[derive(Debug, Default)]
pub struct Devices(HashSet<MacAddress>);

impl Devices {
    /// Returns whether the device is new.
    pub fn insert(&mut self, device: MacAddress) -> bool {
        self.0.insert(device)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Decides a request that carries the password in its own attributes.
    #[must_use]
    pub fn authenticate(
        &self,
        claimed: Result<MacAddress, Reason>,
        request: &AccessRequest<'_>,
    ) -> Decision {
        let (method, login) = request::login(request);
        let method = match method {
            Method::Pap => Method::MacPap,
            Method::Chap => Method::MacChap,
            other => other,
        };
        let reason = match (claimed, login) {
            (Err(reason), _) | (_, Err(reason)) => reason,
            (Ok(device), Ok(login)) => self.check(device, &login).reason(),
        };
        if reason != Reason::Ok {
            return Decision::reject(method, reason);
        }
        Decision {
            outcome: Outcome::Accept(ReplyAttributes::new()),
            method,
            reason,
            identity: None,
            detail: None,
        }
    }

    /// The password must be the user name, exactly as the switch wrote it.
    #[must_use]
    pub fn check(&self, device: MacAddress, login: &Login) -> Verdict {
        if MacAddress::parse(&login.user) != Some(device) {
            return Verdict::Wrong(Reason::MacMismatch);
        }
        if !self.0.contains(&device) {
            return Verdict::Wrong(Reason::UnknownDevice);
        }
        match &login.proof {
            Proof::Password(password) => {
                Verdict::right_if(password.as_slice().ct_eq(&login.user).into())
            }
            Proof::Challenge {
                identifier,
                challenge,
                response,
            } => Verdict::right_if(chap::matches(&login.user, *identifier, challenge, response)),
            Proof::MsChapV2(_) => Verdict::Wrong(Reason::UnsupportedMethod),
        }
    }
}
