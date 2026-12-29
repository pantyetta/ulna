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
    by_network: HashMap<IpNet, Arc<Client>>,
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
        self.by_network.insert(network, Arc::new(client));
        true
    }

    pub fn len(&self) -> usize {
        self.by_network.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_network.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Client>> {
        self.by_network.values()
    }

    /// The most specific client for a source address.
    pub fn find(&self, source: IpAddr) -> Option<&Arc<Client>> {
        // Dual-stack sockets report IPv4 peers as ::ffff:a.b.c.d.
        let source = source.to_canonical();
        self.prefix_lengths.iter().find_map(|Reverse(length)| {
            // An error if the length is only for IPv6.
            let network = IpNet::new(source, *length).ok()?.trunc();
            self.by_network.get(&network)
        })
    }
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
            let found = table.find(source.parse().unwrap());
            assert_eq!(found.map(|c| c.name.as_str()), expected, "{source}");
        }
    }

    #[test]
    fn a_network_has_one_client() {
        let mut table = table(&["0.0.0.0/0"]);
        assert!(!table.insert(client("0.0.0.0/0")));
        assert!(table.find("203.0.113.9".parse().unwrap()).is_some());
        assert!(table.find("2001:db8::1".parse().unwrap()).is_none());
    }
}
