//! `/v1/sessions`, with connections that the real RADIUS server recorded.

use std::{fs, process::Command};

use serde_json::{Value, json};

use crate::{
    api::{Api, database},
    program::{Program, piped, setting},
};

fn names(list: &Value) -> Vec<&str> {
    let items = list["items"].as_array().unwrap();
    let names = items.iter().map(|s| s["user_name"].as_str().unwrap());
    names.collect()
}

#[test]
#[ignore = "needs a database"]
fn connections_can_be_searched() {
    let mut api = Api::start();
    let config = api.dir.path().join("ulna.toml");
    let database = database("ulna:read-only");
    fs::write(
        &config,
        format!(
            "[server]\nlisten = [\"127.0.0.1:0\"]\n{database}\
             [accounting]\nlisten = [\"127.0.0.2:0\"]\nkeep_days = 30\n\
             [[clients]]\nname = \"door\"\naddress = \"127.0.0.1\"\n\
             secret = \"0123456789abcdef\"\n"
        ),
    )
    .unwrap();
    let mut ulna = Program::start(&setting("ULNA_TEST_SERVER"), &config);
    ulna.address();
    let accounting = ulna.address();
    let report = |kind: &str, id: u8, user: &str| {
        let mut command = Command::new("radclient");
        command.args(["-x", "-t", "3", &accounting, "acct", "0123456789abcdef"]);
        let attributes = format!(
            "Acct-Status-Type = {kind}\nAcct-Session-Id = {id}\nUser-Name = \"{user}\"\n\
             NAS-Identifier = api\nCalling-Station-Id = 02-00-5E-00-54-0{id}\n\
             Acct-Input-Octets = 5\n"
        );
        let output = piped(&mut command, &attributes);
        assert!(output.contains("Received Accounting-Response"), "{output}");
    };
    report("Start", 1, "山田");
    report("Start", 2, "bob");
    report("Start", 3, "山田");
    report("Stop", 1, "山田");

    let (status, all) = api.get("/v1/sessions?client=door&limit=2");
    assert_eq!((status, names(&all)), (200, vec!["山田", "bob"]));
    let next = all["next"].as_str().unwrap();
    let (_, rest) = api.get(&format!("/v1/sessions?client=door&limit=2&after={next}"));
    assert_eq!((names(&rest), &rest["next"]), (vec!["山田"], &Value::Null));
    for (query, count) in [
        ("user=%E5%B1%B1%E7%94%B0&client=door", 2),
        ("user=%E5%B1%B1%E7%94%B0&client=door&active=true", 1),
        ("client=door&active=false", 1),
        ("mac=0200.5e00.5402", 1),
        ("client=nowhere", 0),
    ] {
        let (_, found) = api.get(&format!("/v1/sessions?{query}"));
        assert_eq!(names(&found).len(), count, "{query}: {found}");
    }

    let ended = &rest["items"][0];
    let path = format!("/v1/sessions/{}", ended["id"]);
    assert_eq!(api.get(&path), (200, ended.clone()));
    assert_eq!(ended["input_octets"], json!(5));
    assert_eq!(ended["calling_station"], json!("02:00:5e:00:54:01"));
    let time = ended["stopped_at"].as_str().unwrap();
    assert!(time.len() == 20 && time.ends_with('Z'), "{time}");
    assert_eq!(api.get("/v1/sessions/0").0, 404);
    assert_eq!(api.delete(&path), 405);

    let erase = |query: &str| api.curl("DELETE", &format!("/v1/sessions?{query}"), "", &[]);
    let user = "user=%E5%B1%B1%E7%94%B0";
    assert_eq!(erase(user), (200, json!({"deleted": 2})));
    assert_eq!(erase(user), (200, json!({"deleted": 0})));
    let (_, left) = api.get("/v1/sessions?client=door");
    assert_eq!(names(&left), ["bob"], "nobody else is touched");
    assert_eq!(erase("mac=02-00-5E-00-54-02").1, json!({"deleted": 1}));

    // Who looked, and who deleted.
    for expected in [
        "action=\"read\" kind=\"sessions\" name=\"client=door\"",
        "name=\"user=山田 client=door\"",
        &format!("name=\"id={}\"", ended["id"]),
        "action=\"delete\" kind=\"sessions\" name=\"user=山田\"",
    ] {
        api.program.wait_for(expected);
    }
}
