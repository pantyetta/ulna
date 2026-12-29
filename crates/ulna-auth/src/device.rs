//! MAC authentication (design 0009): devices that a switch vouches for. Kept
//! apart from users, because everyone can learn a MAC address.

use subtle::ConstantTimeEq;
use ulna_proto::{AttributeType, Attributes};

use crate::{
    AccessRequest, Checked, Decision, DeviceStore, Login, MacAddress, Method, Outcome, Proof,
    Reason, ReplyAttributes, StoreError, Verdict,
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

/// Decides a request that carries the password in its own attributes.
pub async fn authenticate_device<S: DeviceStore>(
    store: &S,
    claimed: Result<MacAddress, Reason>,
    request: &AccessRequest<'_>,
) -> Result<Decision, StoreError> {
    let (method, login) = request::login(request);
    let method = match method {
        Method::Pap => Method::MacPap,
        Method::Chap => Method::MacChap,
        other => other,
    };
    let Checked { verdict, vlan } = match (claimed, login) {
        (Err(reason), _) | (_, Err(reason)) => Checked::wrong(reason),
        (Ok(device), Ok(login)) => check_device(store, device, &login).await?,
    };
    let outcome = match verdict {
        Verdict::Right(_) => Outcome::Accept(ReplyAttributes::new()),
        Verdict::Wrong(_) => Outcome::Reject(ReplyAttributes::new()),
    };
    Ok(Decision {
        outcome,
        method,
        reason: verdict.reason(),
        vlan,
        identity: None,
        detail: None,
    })
}

/// The password must be the user name, exactly as the switch wrote it.
pub async fn check_device<S: DeviceStore>(
    store: &S,
    device: MacAddress,
    login: &Login,
) -> Result<Checked, StoreError> {
    if MacAddress::parse(&login.user) != Some(device) {
        return Ok(Checked::wrong(Reason::MacMismatch));
    }
    let known = match store.lookup(device).await {
        Err(StoreError::InvalidEntry) => return Ok(Checked::wrong(Reason::InvalidEntry)),
        Ok(None) => return Ok(Checked::wrong(Reason::UnknownDevice)),
        Ok(Some(known)) => known,
        Err(error) => return Err(error),
    };
    let verdict = match &login.proof {
        Proof::Password(password) => {
            Verdict::right_if(password.as_slice().ct_eq(&login.user).into())
        }
        Proof::Challenge {
            identifier,
            challenge,
            response,
        } => Verdict::right_if(chap::matches(&login.user, *identifier, challenge, response)),
        Proof::MsChapV2(_) => Verdict::Wrong(Reason::UnsupportedMethod),
    };
    Ok(Checked::new(verdict, known.vlan))
}
