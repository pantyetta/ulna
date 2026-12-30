//! The `[radsec]` section.

use std::{collections::HashSet, path::Path};

use super::{
    super::{
        RadSec,
        file::{RawRadSec, RawRadSecClient},
    },
    read_pem_file,
};
use crate::{
    clients::{ClientTable, RadSecClient, parse_network},
    expiry::Expiry,
    listener::radsec::tls::{Files, Tls},
};

impl RawRadSec {
    /// Adds its clients to `table`.
    pub(super) fn validate(
        self,
        base: &Path,
        table: &mut ClientTable,
    ) -> Result<RadSec, Vec<String>> {
        let mut problems = Vec::new();
        if self.listen.is_empty() {
            problems.push("listen is empty".into());
        }
        let mut addresses = HashSet::new();
        for address in self.listen.iter().filter(|a| !addresses.insert(*a)) {
            problems.push(format!("listen has {address} twice"));
        }
        let mut names = HashSet::new();
        for client in &self.clients {
            let name = &client.name;
            match client.validate() {
                Ok(valid) => {
                    let certificate_name = valid.certificate_name.clone();
                    if !table.insert_radsec(valid) {
                        problems.push(format!(
                            "client {name:?}: {certificate_name:?} is already used by another client"
                        ));
                    }
                }
                Err(e) => problems.push(format!("client {name:?}: {e}")),
            }
            if !names.insert(name) {
                problems.push(format!("client {name:?} is defined twice"));
            }
        }
        match self.read(base) {
            Ok(radsec) if problems.is_empty() => return Ok(radsec),
            Ok(_) => {}
            Err(e) => problems.push(e),
        }
        Err(problems)
    }

    fn read(&self, base: &Path) -> Result<RadSec, String> {
        let certificate = read_pem_file(base, "certificate_file", &self.certificate_file)?;
        let private_key = read_pem_file(base, "private_key_file", &self.private_key_file)?;
        let client_ca = read_pem_file(base, "client_ca_file", &self.client_ca_file)?;
        let crls = (self.crl_files.iter())
            .map(|file| read_pem_file(base, "crl_files", file))
            .collect::<Result<Vec<_>, _>>()?;
        let crls: Vec<_> = crls.iter().map(|c| c.as_slice()).collect();
        let tls = Tls::new(&Files {
            certificate: &certificate,
            private_key: &private_key,
            client_ca: &client_ca,
            crls: &crls,
        })?;
        Ok(RadSec {
            listen: self.listen.clone(),
            max_connections: self.max_connections,
            tls,
            private_key: private_key.to_vec().into(),
            expiry: Expiry::new(&certificate, crls.iter().copied()),
            clients_in_database: self.clients_in_database,
            accepts_revoked: self.crl_files.is_empty(),
        })
    }
}

impl RawRadSecClient {
    fn validate(&self) -> Result<RadSecClient, String> {
        let network = (self.address.as_deref()).map(parse_network).transpose()?;
        RadSecClient::new(
            self.name.clone(),
            &self.certificate_name,
            network,
            self.mac_authentication,
            self.status_server,
        )
    }
}
