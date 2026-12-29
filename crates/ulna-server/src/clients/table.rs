//! Finding the client for a source address or for a certificate.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap, HashSet, hash_map::Entry},
    net::IpAddr,
    sync::Arc,
};

use ipnet::IpNet;

use super::{Client, RadSecClient};

/// The effort of a search depends on how many lengths of prefixes there are,
/// not on how many clients.
#[derive(Debug, Default)]
pub struct ClientTable {
    /// `None` for a network whose client is not usable.
    by_network: HashMap<IpNet, Option<Arc<Client>>>,
    /// Longest first.
    prefix_lengths: BTreeSet<Reverse<u8>>,
    /// `None` for names that must not match an entry with `*` either.
    by_certificate: HashMap<String, Option<RadSecClient>>,
}

/// Why a valid certificate is of no use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unmatched {
    #[error("no RadSec client has the name in the certificate")]
    Unknown,
    #[error("the certificate has the names of several RadSec clients")]
    Ambiguous,
    #[error("this RadSec client may not connect from here")]
    Address,
}

impl ClientTable {
    /// Returns false, changing nothing, if the network already has a client.
    pub fn insert(&mut self, network: IpNet, client: Client) -> bool {
        if self.by_network.contains_key(&network) {
            return false;
        }
        self.prefix_lengths.insert(Reverse(network.prefix_len()));
        self.by_network.insert(network, Some(Arc::new(client)));
        true
    }

    /// Returns false, changing nothing, if the certificate already has a client.
    pub fn insert_radsec(&mut self, client: RadSecClient) -> bool {
        match self.by_certificate.entry(client.certificate_name.clone()) {
            Entry::Occupied(_) => false,
            Entry::Vacant(entry) => {
                entry.insert(Some(client));
                true
            }
        }
    }

    /// Serves nobody with this name, not even as one of many.
    pub fn block_certificate(&mut self, name: &str) {
        self.by_certificate.insert(name.to_ascii_lowercase(), None);
    }

    /// Lets nobody in this network ask, not even as part of a wider one.
    pub fn block(&mut self, network: IpNet) {
        self.prefix_lengths.insert(Reverse(network.prefix_len()));
        self.by_network.insert(network, None);
    }

    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Client>> {
        let radsec = self.by_certificate.values().flatten().map(|c| &c.client);
        self.by_address().chain(radsec)
    }

    /// Those with a shared secret of their own.
    pub fn by_address(&self) -> impl Iterator<Item = &Arc<Client>> {
        self.by_network.values().flatten()
    }

    /// The names of those that can come without TLS, too.
    pub fn with_both_ways(&self) -> impl Iterator<Item = &str> {
        let radsec: HashSet<_> = (self.by_certificate.values().flatten())
            .map(|c| c.client.name.as_str())
            .collect();
        self.by_address()
            .map(|c| c.name.as_str())
            .filter(move |name| radsec.contains(name))
    }

    /// An exact name comes before one with `*`.
    fn certificate(&self, name: &str) -> Option<&RadSecClient> {
        let entry = self.by_certificate.get(name).or_else(|| {
            let (_, parent) = name.split_once('.')?;
            self.by_certificate.get(&format!("*.{parent}"))
        });
        entry?.as_ref()
    }

    /// The entry with the longest prefix, and that length.
    fn entry(&self, source: IpAddr) -> Option<(u8, Option<&Arc<Client>>)> {
        self.prefix_lengths.iter().find_map(|Reverse(length)| {
            // An error if the length is only for IPv6.
            let network = IpNet::new(source, *length).ok()?.trunc();
            Some((*length, self.by_network.get(&network)?.as_ref()))
        })
    }
}

/// The most specific client for a source address. The first table wins a tie.
pub fn find(tables: [&ClientTable; 2], source: IpAddr) -> Option<Arc<Client>> {
    // Dual-stack sockets report IPv4 peers as ::ffff:a.b.c.d.
    let source = source.to_canonical();
    let entries = tables.into_iter().filter_map(|t| t.entry(source));
    let (_, client) = entries.reduce(|a, b| if b.0 > a.0 { b } else { a })?;
    client.cloned()
}

/// The client for the DNS names, in lower case, of a valid certificate. The
/// first table with any of them decides.
pub fn find_by_certificate(
    tables: [&ClientTable; 2],
    names: &[String],
    source: IpAddr,
) -> Result<Arc<Client>, Unmatched> {
    let mut found = tables.into_iter().filter_map(|table| {
        let mut matches = names.iter().filter_map(|name| table.certificate(name));
        let first = matches.next()?;
        let same = matches.all(|other| other.certificate_name == first.certificate_name);
        Some(if same {
            Ok(first)
        } else {
            Err(Unmatched::Ambiguous)
        })
    });
    let entry = found.next().ok_or(Unmatched::Unknown)??;
    if (entry.network).is_some_and(|network| !network.contains(&source.to_canonical())) {
        return Err(Unmatched::Address);
    }
    Ok(Arc::clone(&entry.client))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(networks: &[&str]) -> ClientTable {
        let mut table = ClientTable::default();
        for network in networks {
            assert!(
                table.insert(network.parse().unwrap(), client(network)),
                "{network}"
            );
        }
        table
    }

    fn client(network: &str) -> Client {
        Client {
            name: network.into(),
            secret: b"0123456789abcdef".to_vec().into(),
            require_message_authenticator: true,
            mac_authentication: false,
            status_server: true,
        }
    }

    #[test]
    fn most_specific_client_wins() {
        let table = table(&[
            "192.0.2.0/24",
            "192.0.2.7/32",
            "2001:db8::/32",
            "2001:db8::7/128",
        ]);
        for (source, expected) in [
            ("192.0.2.7", Some("192.0.2.7/32")),
            ("::ffff:192.0.2.7", Some("192.0.2.7/32")),
            ("192.0.2.8", Some("192.0.2.0/24")),
            ("198.51.100.1", None),
            ("2001:db8::7", Some("2001:db8::7/128")),
            ("2001:db8::8", Some("2001:db8::/32")),
            ("2001:db9::", None),
        ] {
            let found = find([&table, &ClientTable::default()], source.parse().unwrap());
            assert_eq!(
                found.as_ref().map(|c| c.name.as_str()),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn a_network_has_one_client() {
        let mut table = table(&["0.0.0.0/0"]);
        assert!(!table.insert("0.0.0.0/0".parse().unwrap(), client("0.0.0.0/0")));
        let none = ClientTable::default();
        assert!(find([&none, &table], "203.0.113.9".parse().unwrap()).is_some());
        assert!(find([&none, &table], "2001:db8::1".parse().unwrap()).is_none());
    }

    #[test]
    fn the_longer_prefix_wins_then_the_first_table() {
        let (mut file, mut stored) = (ClientTable::default(), ClientTable::default());
        file.insert("192.0.2.0/24".parse().unwrap(), client("file"));
        stored.insert("192.0.2.0/24".parse().unwrap(), client("stored"));
        stored.insert("192.0.2.7/32".parse().unwrap(), client("host"));
        let name = |source: &str| find([&file, &stored], source.parse().unwrap()).unwrap();
        assert_eq!(name("192.0.2.1").name, "file");
        assert_eq!(name("192.0.2.7").name, "host");
    }

    #[test]
    fn certificates_lead_to_one_client() {
        let radsec = |name: &str, certificate: &str, network: Option<&str>| {
            let network = network.map(|n| n.parse().unwrap());
            RadSecClient::new(name.into(), certificate, network, false, true)
        };
        let (mut file, mut stored) = (ClientTable::default(), ClientTable::default());
        assert!(file.insert_radsec(radsec("one", "AP1.example", None).unwrap()));
        assert!(!file.insert_radsec(radsec("again", "ap1.example", None).unwrap()));
        file.insert_radsec(radsec("near", "near.example", Some("192.0.2.0/24")).unwrap());
        stored.insert_radsec(radsec("stored", "ap1.example", None).unwrap());
        stored.insert_radsec(radsec("any", "*.ap.example", None).unwrap());
        stored.insert_radsec(radsec("special", "7.ap.example", None).unwrap());
        let find = |names: &[&str], source: &str| {
            let names: Vec<_> = names.iter().map(|&n| n.to_owned()).collect();
            find_by_certificate([&file, &stored], &names, source.parse().unwrap())
                .map(|client| client.name.clone())
        };
        let here = "192.0.2.1";
        for (names, source, expected) in [
            (&["ap1.example"][..], here, Ok("one")),
            (&["x", "ap1.example"], here, Ok("one")),
            (&["6.ap.example"], here, Ok("any")),
            (&["7.ap.example"], here, Ok("special")),
            (&["6.ap.example", "5.ap.example"], here, Ok("any")),
            (&["near.example"], here, Ok("near")),
            (&["near.example"], "::ffff:192.0.2.1", Ok("near")),
            (&["near.example"], "198.51.100.1", Err(Unmatched::Address)),
            (
                &["ap1.example", "near.example"],
                here,
                Err(Unmatched::Ambiguous),
            ),
            (
                &["6.ap.example", "7.ap.example"],
                here,
                Err(Unmatched::Ambiguous),
            ),
            (&["a.b.ap.example"], here, Err(Unmatched::Unknown)),
            (&["ap.example"], here, Err(Unmatched::Unknown)),
            (&[], here, Err(Unmatched::Unknown)),
        ] {
            let expected = expected.map(str::to_owned);
            assert_eq!(find(names, source), expected, "{names:?} {source}");
        }
        for bad in ["", "*", "*.", "a.*.example", "a..b", "a b", "ap1.example."] {
            assert!(radsec("bad", bad, None).is_err(), "{bad:?}");
        }
    }
}
