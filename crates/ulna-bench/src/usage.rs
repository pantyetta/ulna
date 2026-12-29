//! CPU time and memory, as Linux counts them.

use std::{fs, time::Duration};

use crate::{
    Result,
    args::{Options, Server},
};

/// USER_HZ, which is 100 on every common architecture.
const TICK: Duration = Duration::from_millis(10);

/// CPU time used so far.
#[derive(Clone, Copy, Default)]
pub struct Usage {
    pub server: Duration,
    pub database: Duration,
    /// This program.
    pub own: Duration,
}

impl Usage {
    pub fn now(options: &Options, server: &Server) -> Result<Self> {
        Ok(Self {
            server: of_process(&server.pid.to_string())?,
            database: of_group(&fs::read_to_string(&options.database_cpu)?)?,
            own: of_process("self")?,
        })
    }

    pub fn add_since(&mut self, before: Self, after: Self) {
        self.server += after.server.saturating_sub(before.server);
        self.database += after.database.saturating_sub(before.database);
        self.own += after.own.saturating_sub(before.own);
    }
}

fn of_process(pid: &str) -> Result<Duration> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The name before it may hold spaces. Then utime and stime are 12th and 13th.
    let (_, fields) = stat.rsplit_once(") ").ok_or("cannot read stat")?;
    let ticks = fields.split(' ').skip(11).take(2).map(str::parse::<u32>);
    Ok(TICK * ticks.sum::<std::result::Result<u32, _>>()?)
}

fn of_group(stat: &str) -> Result<Duration> {
    let line = stat.lines().find_map(|l| l.strip_prefix("usage_usec "));
    Ok(Duration::from_micros(
        line.ok_or("no usage_usec in cpu.stat")?.parse()?,
    ))
}

/// The most memory that the server has held, in MB.
pub fn peak_memory(server: &Server) -> Result<u64> {
    let status = fs::read_to_string(format!("/proc/{}/status", server.pid))?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib: u64 = line
        .and_then(|l| l.trim().strip_suffix(" kB"))
        .ok_or("no VmHWM in status")?
        .parse()?;
    Ok(kib * 1024 / 1_000_000)
}
