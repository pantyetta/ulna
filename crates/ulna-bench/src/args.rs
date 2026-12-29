//! Reading the arguments. The last four can be left out.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use crate::Result;

pub struct Options {
    pub servers: Vec<Server>,
    pub secret: String,
    /// Has `ca.pem`, `client.pem` and `client.key`.
    pub certificates: PathBuf,
    /// How many users there are of each kind; see `scenario`.
    pub users: u32,
    /// The `cpu.stat` of the control group of the database.
    pub database_cpu: PathBuf,
    /// Logins at the same time.
    pub concurrency: usize,
    /// Of each round.
    pub duration: Duration,
    pub rounds: u32,
    /// Instead of UDP.
    pub radsec: bool,
}

/// One for each method, as a server begins with the first that it offers, and
/// asking for another takes a round trip.
pub struct Server {
    /// The method, as in the configuration.
    pub method: String,
    pub udp: SocketAddr,
    pub radsec: SocketAddr,
    /// To read how much CPU time it uses.
    pub pid: u32,
}

impl Options {
    pub fn server(&self, method: &str) -> Result<&Server> {
        let found = self.servers.iter().find(|s| s.method == method);
        Ok(found.ok_or(format!("there is no --server for {method}"))?)
    }
}

pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Options> {
    let mut servers = Vec::new();
    let (mut secret, mut certificates, mut users) = (None, None, None);
    let mut database_cpu = None;
    let (mut concurrency, mut seconds, mut rounds) = (64, 3.0, 3);
    let mut radsec = false;
    while let Some(name) = args.next() {
        let value = args.next().ok_or(format!("{name} needs a value"))?;
        match name.as_str() {
            "--server" => servers.push(parse_server(&value)?),
            "--secret" => secret = Some(value),
            "--certificates" => certificates = Some(value.into()),
            "--users" => users = Some(value.parse()?),
            "--database-cpu" => database_cpu = Some(value.into()),
            "--concurrency" => concurrency = value.parse()?,
            "--seconds" => seconds = value.parse()?,
            "--transport" => {
                radsec = match value.as_str() {
                    "udp" => false,
                    "radsec" => true,
                    _ => return Err("--transport needs udp or radsec".into()),
                }
            }
            "--rounds" => rounds = value.parse()?,
            _ => return Err(format!("unknown argument {name}").into()),
        }
    }
    Ok(Options {
        servers,
        secret: secret.ok_or("--secret is missing")?,
        certificates: certificates.ok_or("--certificates is missing")?,
        users: users.filter(|n| *n > 0).ok_or("--users is missing")?,
        database_cpu: database_cpu.ok_or("--database-cpu is missing")?,
        concurrency,
        duration: Duration::try_from_secs_f64(seconds)?,
        rounds,
        radsec,
    })
}

/// METHOD,UDP ADDRESS,RADSEC ADDRESS,PID
fn parse_server(value: &str) -> Result<Server> {
    let mut parts = value.split(',');
    let (Some(method), Some(udp), Some(radsec), Some(pid), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err("--server needs METHOD,UDP ADDRESS,RADSEC ADDRESS,PID".into());
    };
    Ok(Server {
        method: method.into(),
        udp: udp.parse()?,
        radsec: radsec.parse()?,
        pid: pid.parse()?,
    })
}
