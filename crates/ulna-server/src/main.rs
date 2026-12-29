use std::{
    error::Error,
    io::IsTerminal,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use tokio::signal::unix::{SignalKind, signal};
use ulna_server::{
    config::Config,
    reload::{Reloader, log_warnings},
};
use ulna_telemetry::metrics::Metrics;
use zeroize::Zeroizing;

const DEFAULT_CONFIG: &str = "/etc/ulna/ulna.toml";
const REQUEST_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const TELEMETRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const USAGE: &str = "\
Usage: ulna [--config FILE] [--check]
       ulna hash-password

  --config FILE  configuration file (default: /etc/ulna/ulna.toml)
  --check        validate the configuration and exit
  --version      print the version and exit
  --help         print this help and exit

  hash-password  read a password and print its hash for the configuration";

enum Command {
    Run(PathBuf),
    Check(PathBuf),
    Print(String),
    HashPassword,
}

fn main() -> ExitCode {
    let result = match parse_args() {
        Ok(Command::Run(path)) => run(path),
        Ok(Command::Check(path)) => check(&path),
        Ok(Command::HashPassword) => hash_password(),
        Ok(Command::Print(text)) => {
            println!("{text}");
            Ok(())
        }
        Err(message) => Err(format!("{message}\n\n{USAGE}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ulna: {e}");
            ExitCode::FAILURE
        }
    }
}

fn parse_args() -> Result<Command, String> {
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    let mut check = false;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => path = args.next().ok_or("--config needs a file")?.into(),
            Some("--check") => check = true,
            Some("--version") => {
                return Ok(Command::Print(
                    concat!("ulna ", env!("CARGO_PKG_VERSION")).into(),
                ));
            }
            Some("hash-password") => return Ok(Command::HashPassword),
            Some("--help") => return Ok(Command::Print(USAGE.into())),
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    Ok(if check {
        Command::Check(path)
    } else {
        Command::Run(path)
    })
}

fn check(path: &Path) -> Result<(), Box<dyn Error>> {
    for warning in Config::load(path)?.warnings() {
        eprintln!("warning: {warning}");
    }
    println!("{}: OK", path.display());
    Ok(())
}

fn hash_password() -> Result<(), Box<dyn Error>> {
    // Hides what is typed at a terminal; otherwise reads one line.
    let password = Zeroizing::new(if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Password: ")?
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line
    });
    let password = password.trim_end_matches(['\r', '\n']);
    println!("{}", ulna_auth::hash_password(password.as_bytes())?);
    Ok(())
}

fn run(path: PathBuf) -> Result<(), Box<dyn Error>> {
    let config = Config::load(&path)?;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if let Some(threads) = config.server.worker_threads {
        runtime.worker_threads(threads.get());
    }
    runtime.enable_all().build()?.block_on(serve(path, config))
}

async fn serve(path: PathBuf, config: Config) -> Result<(), Box<dyn Error>> {
    // First, because an unhandled SIGHUP kills the process.
    let mut hangup = signal(SignalKind::hangup())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let telemetry = ulna_telemetry::init(&ulna_telemetry::Config {
        service_name: "ulna".into(),
        service_version: env!("CARGO_PKG_VERSION").into(),
        otlp_endpoint: config.telemetry.otlp_endpoint.clone(),
        log_filter: config.telemetry.log_filter.clone(),
    })?;
    log_warnings(&config);
    let clients = config.clients().len();
    let mut reloader = Reloader::start(path, config, Metrics::new())?;
    tracing::info!(clients, "started");

    loop {
        tokio::select! {
            _ = hangup.recv() => reloader.reload(&telemetry).await,
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
        }
    }
    tracing::info!("stopping");
    reloader.shutdown(REQUEST_SHUTDOWN_TIMEOUT).await;

    let errors =
        tokio::task::spawn_blocking(|| telemetry.shutdown(TELEMETRY_SHUTDOWN_TIMEOUT)).await?;
    for error in errors {
        eprintln!("telemetry shutdown: {error}");
    }
    Ok(())
}
