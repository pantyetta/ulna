#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use md5::{Digest, Md5};
use ulna_auth::*;
use ulna_proto::*;

const SECRET: &[u8] = b"xyzzy5461";
const DEVICE: &str = "001122aabbcc";

fn devices() -> Devices {
    let mut devices = Devices::default();
    assert!(devices.insert(
        MacAddress::parse(b"00:11:22:AA:BB:CC").unwrap(),
        Device { vlan: None }
    ));
    assert!(!devices.insert(
        MacAddress::parse(DEVICE.as_bytes()).unwrap(),
        Device { vlan: None }
    ));
    devices
}

/// `None` if the request is not about a device.
async fn check(attributes: &[(AttributeType, &[u8])]) -> Option<(Method, Reason)> {
    let mut b = RequestBuilder::new(1, [9; 16]);
    for (kind, value) in attributes {
        b.attribute(*kind, value).unwrap();
    }
    let datagram = b.finish(SECRET);
    let packet = Packet::parse(&datagram).unwrap();
    let request = AccessRequest {
        attributes: packet.attributes().unwrap(),
        authenticator: &packet.authenticator,
        secret: SECRET,
    };
    let claimed = claimed_device(&request.attributes)?;
    let decision = authenticate_device(&devices(), claimed, &request)
        .await
        .unwrap();
    let accepted = matches!(decision.outcome, Outcome::Accept(_));
    assert_eq!(accepted, decision.reason == Reason::Ok);
    Some((decision.method, decision.reason))
}

async fn pap(name: &str, password: &str, station: Option<&str>) -> Option<Reason> {
    let hidden = encrypt_user_password(password.as_bytes(), SECRET, &[9; 16]).unwrap();
    let mut attributes = vec![
        (AttributeType::USER_NAME, name.as_bytes()),
        (AttributeType::USER_PASSWORD, &hidden[..]),
    ];
    if let Some(station) = station {
        attributes.push((AttributeType::CALLING_STATION_ID, station.as_bytes()));
    }
    check(&attributes).await.map(|(method, reason)| {
        assert_eq!(method, Method::MacPap);
        reason
    })
}

#[tokio::test]
async fn every_condition_must_hold() {
    let seen = Some("00-11-22-AA-BB-CC");
    for (name, password, station, expected) in [
        (DEVICE, DEVICE, seen, Some(Reason::Ok)),
        ("0011.22aa.bbcc", "0011.22aa.bbcc", seen, Some(Reason::Ok)),
        // Typed by somebody at another device.
        (
            DEVICE,
            DEVICE,
            Some("00-11-22-AA-BB-CD"),
            Some(Reason::MacMismatch),
        ),
        (DEVICE, DEVICE, None, Some(Reason::MacMismatch)),
        (DEVICE, "wrong", seen, Some(Reason::WrongPassword)),
        (DEVICE, "001122AABBCC", seen, Some(Reason::WrongPassword)),
        (DEVICE, "", seen, Some(Reason::WrongPassword)),
        (
            "001122aabbcd",
            "001122aabbcd",
            Some("001122aabbcd"),
            Some(Reason::UnknownDevice),
        ),
        ("alice", "alice", seen, None),
    ] {
        assert_eq!(
            pap(name, password, station).await,
            expected,
            "{name} {password} {station:?}"
        );
    }
}

#[tokio::test]
async fn chap_works_and_missing_credentials_do_not() {
    let digest = |password: &str| {
        let digest = Md5::new()
            .chain_update([5])
            .chain_update(password)
            .chain_update([9; 16])
            .finalize();
        [&[5][..], &digest].concat()
    };
    let name = (AttributeType::USER_NAME, DEVICE.as_bytes());
    let station = (AttributeType::CALLING_STATION_ID, DEVICE.as_bytes());
    for (password, expected) in [(DEVICE, Reason::Ok), ("wrong", Reason::WrongPassword)] {
        let result = check(&[
            name,
            station,
            (AttributeType::CHAP_PASSWORD, &digest(password)),
        ])
        .await;
        assert_eq!(result, Some((Method::MacChap, expected)));
    }
    assert_eq!(
        check(&[name, station]).await,
        Some((Method::None, Reason::NoCredentials))
    );
}
