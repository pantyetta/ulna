//! Starting, answering and stopping.

use std::{
    process::Command,
    time::{Duration, Instant},
};

use crate::api::Api;

#[test]
#[ignore = "needs a database"]
fn stops_when_told_and_speaks_only_tls() {
    let mut api = Api::start();
    let plain = Command::new("curl")
        .args(["-sS", "-m", "5"])
        .arg(format!("http://localhost:{}/live", api.port))
        .status();
    assert!(!plain.unwrap().success());
    // A client that says nothing keeps neither others nor the stop waiting.
    let _silent = std::net::TcpStream::connect(format!("127.0.0.1:{}", api.port)).unwrap();
    assert_eq!(api.get("/v1/clients").0, 200);
    for path in ["/live", "/ready"] {
        assert_eq!(api.curl("GET", path, "", &["-o", "/dev/null"]).0, 200);
    }
    let pid = api.program.child.id().to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());
    api.program.wait_for("stopping");
    let start = Instant::now();
    assert!(api.program.child.wait().unwrap().success());
    assert!(start.elapsed() < Duration::from_secs(5));
}
