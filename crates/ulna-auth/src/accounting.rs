//! What a NAS reports about connections (RFC 2866, design 0016).

use std::net::{Ipv4Addr, Ipv6Addr};

use ulna_proto::{AttributeType, Attributes};

use crate::{MacAddress, readable};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    Start,
    Interim,
    Stop,
}

/// From an Accounting-Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountingRecord {
    /// What the NAS calls itself; empty if it does not say.
    pub nas: String,
    /// How long the NAS has been trying to send this, in seconds.
    pub delay: u32,
    pub report: Report,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// Boxed, because it is much larger.
    Session(Box<Session>),
    /// Accounting-On.
    NasStarted,
    /// Accounting-Off.
    NasStopping,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub event: SessionEvent,
    pub session_id: String,
    pub multi_session_id: Option<String>,
    pub user_name: Option<String>,
    /// The name is known not to be the one inside EAP. If another one is
    /// stored already, that is better.
    pub user_name_is_outer: bool,
    pub calling_station: Option<String>,
    pub called_station: Option<String>,
    pub nas_port: Option<String>,
    pub framed_ip: Option<String>,
    pub duration: Option<u32>,
    pub input_octets: Option<u64>,
    pub output_octets: Option<u64>,
    pub input_packets: Option<u32>,
    pub output_packets: Option<u32>,
    pub terminate_cause: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountingError {
    #[error("Acct-Status-Type or Acct-Session-Id is missing or not valid")]
    Invalid,
    /// Such as those for tunnels.
    #[error("this Acct-Status-Type is not recorded")]
    UnsupportedStatus,
}

impl AccountingRecord {
    pub fn parse(attributes: &Attributes<'_>) -> Result<Self, AccountingError> {
        let status = number(attributes, AttributeType::ACCT_STATUS_TYPE);
        let report = match status.ok_or(AccountingError::Invalid)? {
            1 => session(attributes, SessionEvent::Start)?,
            2 => session(attributes, SessionEvent::Stop)?,
            3 => session(attributes, SessionEvent::Interim)?,
            7 => Report::NasStarted,
            8 => Report::NasStopping,
            _ => return Err(AccountingError::UnsupportedStatus),
        };
        Ok(Self {
            nas: nas(attributes),
            delay: number(attributes, AttributeType::ACCT_DELAY_TIME).unwrap_or(0),
            report,
        })
    }

    /// For metrics.
    #[must_use]
    pub fn status(&self) -> &'static str {
        match &self.report {
            Report::Session(session) => match session.event {
                SessionEvent::Start => "start",
                SessionEvent::Interim => "interim",
                SessionEvent::Stop => "stop",
            },
            Report::NasStarted => "on",
            Report::NasStopping => "off",
        }
    }
}

fn session(attributes: &Attributes<'_>, event: SessionEvent) -> Result<Report, AccountingError> {
    let count = |kind| number(attributes, kind);
    let octets = |low, high| {
        let low = u64::from(count(low)?);
        Some(u64::from(count(high).unwrap_or(0)) << 32 | low)
    };
    Ok(Report::Session(Box::new(Session {
        event,
        session_id: text(attributes, AttributeType::ACCT_SESSION_ID)
            .ok_or(AccountingError::Invalid)?,
        multi_session_id: text(attributes, AttributeType::ACCT_MULTI_SESSION_ID),
        user_name: text(attributes, AttributeType::USER_NAME),
        user_name_is_outer: false,
        calling_station: attributes
            .first(AttributeType::CALLING_STATION_ID)
            .and_then(MacAddress::parse)
            .map(|mac| mac.to_string())
            .or_else(|| text(attributes, AttributeType::CALLING_STATION_ID)),
        called_station: text(attributes, AttributeType::CALLED_STATION_ID),
        nas_port: text(attributes, AttributeType::NAS_PORT_ID)
            .or_else(|| Some(count(AttributeType::NAS_PORT)?.to_string())),
        framed_ip: ipv4(attributes, AttributeType::FRAMED_IP_ADDRESS),
        duration: count(AttributeType::ACCT_SESSION_TIME),
        input_octets: octets(
            AttributeType::ACCT_INPUT_OCTETS,
            AttributeType::ACCT_INPUT_GIGAWORDS,
        ),
        output_octets: octets(
            AttributeType::ACCT_OUTPUT_OCTETS,
            AttributeType::ACCT_OUTPUT_GIGAWORDS,
        ),
        input_packets: count(AttributeType::ACCT_INPUT_PACKETS),
        output_packets: count(AttributeType::ACCT_OUTPUT_PACKETS),
        terminate_cause: count(AttributeType::ACCT_TERMINATE_CAUSE).map(terminate_cause),
    })))
}

fn number(attributes: &Attributes<'_>, kind: AttributeType) -> Option<u32> {
    let value: [u8; 4] = attributes.first(kind)?.try_into().ok()?;
    Some(u32::from_be_bytes(value))
}

fn text(attributes: &Attributes<'_>, kind: AttributeType) -> Option<String> {
    attributes
        .first(kind)
        .filter(|v| !v.is_empty())
        .map(readable)
}

fn ipv4(attributes: &Attributes<'_>, kind: AttributeType) -> Option<String> {
    let address: [u8; 4] = attributes.first(kind)?.try_into().ok()?;
    Some(Ipv4Addr::from(address).to_string())
}

fn nas(attributes: &Attributes<'_>) -> String {
    let ipv6 = || {
        let address: [u8; 16] = attributes
            .first(AttributeType::NAS_IPV6_ADDRESS)?
            .try_into()
            .ok()?;
        Some(Ipv6Addr::from(address).to_string())
    };
    text(attributes, AttributeType::NAS_IDENTIFIER)
        .or_else(|| ipv4(attributes, AttributeType::NAS_IP_ADDRESS))
        .or_else(ipv6)
        .unwrap_or_default()
}

/// RFC 2866 section 5.10 and RFC 3580 section 2.
fn terminate_cause(number: u32) -> String {
    const NAMES: [&str; 22] = [
        "user_request",
        "lost_carrier",
        "lost_service",
        "idle_timeout",
        "session_timeout",
        "admin_reset",
        "admin_reboot",
        "port_error",
        "nas_error",
        "nas_request",
        "nas_reboot",
        "port_unneeded",
        "port_preempted",
        "port_suspended",
        "service_unavailable",
        "callback",
        "user_error",
        "host_request",
        "supplicant_restart",
        "reauthentication_failure",
        "port_reinitialized",
        "port_disabled",
    ];
    let name = (number as usize)
        .checked_sub(1)
        .and_then(|index| NAMES.get(index));
    name.map_or_else(|| number.to_string(), |name| (*name).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(attributes: &[(u8, &[u8])]) -> Result<AccountingRecord, AccountingError> {
        let mut bytes = vec![4, 0, 0, 0];
        bytes.extend([0; 16]);
        for (kind, value) in attributes {
            bytes.extend([*kind, value.len() as u8 + 2]);
            bytes.extend(*value);
        }
        bytes[3] = bytes.len() as u8;
        let packet = ulna_proto::Packet::parse(&bytes).unwrap();
        AccountingRecord::parse(&packet.attributes().unwrap())
    }

    #[test]
    fn a_stop_has_everything() {
        let record = parse(&[
            (40, &[0, 0, 0, 2]),
            (41, &[0, 0, 0, 9]),
            (44, b"8A/1"),
            (1, b"alice"),
            (31, b"02-00-5E-00-53-01"),
            (4, &[192, 0, 2, 1]),
            (5, &[0, 0, 0, 7]),
            (8, &[198, 51, 100, 3]),
            (42, &[0, 0, 0, 5]),
            (52, &[0, 0, 0, 2]),
            (43, &[255; 4]),
            (46, &[0, 0, 1, 0]),
            (49, &[0, 0, 0, 1]),
        ])
        .unwrap();
        assert_eq!((record.nas.as_str(), record.delay), ("192.0.2.1", 9));
        assert_eq!(record.status(), "stop");
        let Report::Session(session) = record.report else {
            panic!()
        };
        assert_eq!(session.session_id, "8A/1");
        assert_eq!(
            session.calling_station.as_deref(),
            Some("02:00:5e:00:53:01")
        );
        assert_eq!(session.nas_port.as_deref(), Some("7"));
        assert_eq!(session.framed_ip.as_deref(), Some("198.51.100.3"));
        assert_eq!(session.input_octets, Some((2 << 32) + 5));
        assert_eq!(session.output_octets, Some(u32::MAX.into()));
        assert_eq!(session.duration, Some(256));
        assert_eq!(session.terminate_cause.as_deref(), Some("user_request"));
    }

    #[test]
    fn what_cannot_be_recorded_is_an_error() {
        let id: (u8, &[u8]) = (44, b"1");
        for (attributes, expected) in [
            (vec![id], AccountingError::Invalid),
            (vec![(40, &[0, 0, 1][..]), id], AccountingError::Invalid),
            (vec![(40, &[0, 0, 0, 1][..])], AccountingError::Invalid),
            (
                vec![(40, &[0, 0, 0, 9][..]), id],
                AccountingError::UnsupportedStatus,
            ),
        ] {
            assert_eq!(parse(&attributes), Err(expected));
        }
        // It is about no session.
        assert_eq!(
            parse(&[(40, &[0, 0, 0, 7])]).unwrap().report,
            Report::NasStarted
        );
    }

    #[test]
    fn unknown_causes_stay_numbers() {
        assert_eq!(terminate_cause(22), "port_disabled");
        assert_eq!(terminate_cause(0), "0");
        assert_eq!(terminate_cause(99), "99");
    }
}
