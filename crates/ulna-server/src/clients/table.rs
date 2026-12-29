//! Finding the client for a source address.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    sync::Arc,
};

use ipnet::IpNet;

use super::Client;

/// The effort of a search depends on how many lengths of prefixes there are,
/// not on how many clients.
#[derive(Debug, Default)]
pub struct ClientTable {
    /// `None` for a network whose client is not usable.
    by_network: HashMap<IpNet, Option<Arc<Client>>>,
    /// Longest first.
    prefix_lengths: BTreeSet<Reverse<u8>>,
}

impl ClientTable {
    /// Returns false, changing nothing, if the network already has a client.
    pub fn insert(&mut self, client: Client) -> bool {
        let network = client.network;
        if self.by_network.contains_key(&network) {
            return false;
        }
        self.prefix_lengths.insert(Reverse(network.prefix_len()));
        self.by_network.insert(network, Some(Arc::new(client)));
        true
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
        self.by_network.values().flatten()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn table(networks: &[&str]) -> ClientTable {
        let mut table = ClientTable::default();
        for network in networks {
            assert!(table.insert(client(network)), "{network}");
        }
        table
    }

    fn client(network: &str) -> Client {
        Client {
            name: network.into(),
            network: network.parse().unwrap(),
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
        assert!(!table.insert(client("0.0.0.0/0")));
        let none = ClientTable::default();
        assert!(find([&none, &table], "203.0.113.9".parse().unwrap()).is_some());
        assert!(find([&none, &table], "2001:db8::1".parse().unwrap()).is_none());
    }

    #[test]
    fn the_longer_prefix_wins_then_the_first_table() {
        let named = |name: &str, network: &str| Client {
            name: name.into(),
            ..client(network)
        };
        let (mut file, mut stored) = (ClientTable::default(), ClientTable::default());
        file.insert(named("file", "192.0.2.0/24"));
        stored.insert(named("stored", "192.0.2.0/24"));
        stored.insert(named("host", "192.0.2.7/32"));
        let name = |source: &str| find([&file, &stored], source.parse().unwrap()).unwrap();
        assert_eq!(name("192.0.2.1").name, "file");
        assert_eq!(name("192.0.2.7").name, "host");
    }
}
