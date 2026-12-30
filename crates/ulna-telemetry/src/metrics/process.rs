//! What this process uses, as Linux tells it.

use std::{fs, thread, time::Instant};

use opentelemetry::{KeyValue, metrics::Meter};

use crate::names::metric;

/// `/proc` counts in hundredths of a second, whatever the kernel does inside.
const TICKS: f64 = 100.0;

/// Measured whenever metrics are sent.
pub(crate) fn observe(meter: &Meter) {
    let started = Instant::now();
    meter
        .f64_observable_counter(metric::PROCESS_CPU_TIME)
        .with_description("CPU seconds used")
        .with_unit("s")
        .with_callback(|observer| {
            let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
            if let Some((user, system)) = cpu_time(&stat) {
                observer.observe(user, &[KeyValue::new("cpu.mode", "user")]);
                observer.observe(system, &[KeyValue::new("cpu.mode", "system")]);
            }
        })
        .build();
    meter
        .i64_observable_up_down_counter(metric::PROCESS_MEMORY)
        .with_description("Physical memory in use")
        .with_unit("By")
        .with_callback(|observer| {
            let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
            if let Some(bytes) = memory(&status) {
                observer.observe(bytes, &[]);
            }
        })
        .build();
    meter
        .f64_observable_gauge(metric::PROCESS_UPTIME)
        .with_description("Time since the start")
        .with_unit("s")
        .with_callback(move |observer| observer.observe(started.elapsed().as_secs_f64(), &[]))
        .build();
    meter
        .i64_observable_up_down_counter(metric::CPU_COUNT)
        .with_description("CPUs that this process may use")
        .with_callback(|observer| {
            if let Some(count) = (thread::available_parallelism().ok())
                .and_then(|count| i64::try_from(count.get()).ok())
            {
                observer.observe(count, &[]);
            }
        })
        .build();
}

/// Fields 14 and 15 of `/proc/self/stat`: in user mode, and in the kernel.
fn cpu_time(stat: &str) -> Option<(f64, f64)> {
    // Field 2 is the name, which may have spaces and parentheses.
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace().skip(11);
    let mut seconds = || Some(fields.next()?.parse::<f64>().ok()? / TICKS);
    Some((seconds()?, seconds()?))
}

fn memory(status: &str) -> Option<i64> {
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    let kibibytes: i64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(kibibytes * 1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_linux_writes() {
        let stat = "7 (a) b) S 1 7 7 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 1 0 5 6 7";
        assert_eq!(cpu_time(stat), Some((2.5, 0.5)));
        assert_eq!(cpu_time(""), None);
        assert_eq!(memory("VmPeak:\t 9 kB\nVmRSS:\t  20 kB\n"), Some(20480));
        assert_eq!(memory(""), None);
        assert!(cpu_time(&fs::read_to_string("/proc/self/stat").unwrap()).is_some());
        assert!(memory(&fs::read_to_string("/proc/self/status").unwrap()).is_some());
    }
}
