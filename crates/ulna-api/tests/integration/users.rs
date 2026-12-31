//! `/v1/users`

use serde_json::{Value, json};

use crate::api::Api;

#[test]
#[ignore = "needs a database"]
fn lists_come_in_parts() {
    let api = Api::start();
    for (name, vlan) in [
        ("list-a", json!(1)),
        ("list-b", json!(4094)),
        ("list-c", Value::Null),
    ] {
        let path = format!("/v1/users/{name}");
        let user = json!({"password": "x", "storage": "cleartext", "vlan": vlan});
        let expected = json!({"name": name, "storage": "cleartext", "vlan": vlan});
        assert_eq!(api.call("PUT", &path, &user), (201, expected.clone()));
        assert_eq!(api.get(&path), (200, expected));
    }
    let (_, list) = api.get("/v1/users?after=list-&limit=2");
    assert_eq!(list["items"][1]["name"], "list-b");
    assert_eq!(list["next"], "list-b");
    let (_, list) = api.get("/v1/users?after=list-b&limit=1");
    assert_eq!(list["items"][0]["name"], "list-c");
}

#[test]
#[ignore = "needs a database"]
fn a_part_of_the_name_is_enough_to_find_someone() {
    let api = Api::start();
    for name in [
        "Sought%20One",
        "un-sought",
        "sought%25_",
        "S%C3%89AN-sought",
    ] {
        let user = json!({"password": "x", "storage": "cleartext"});
        assert_eq!(api.create(&format!("/v1/users/{name}"), &user).0, 201);
    }
    let found = |query: &str| {
        let (status, list) = api.get(&format!("/v1/users?search={query}"));
        assert_eq!(status, 200);
        let names = list["items"].as_array().unwrap().iter();
        let mut names: Vec<_> = names
            .map(|u| u["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        (names, list["next"].clone())
    };
    let all = ["Sought One", "SÉAN-sought", "sought%_", "un-sought"];
    assert_eq!(found("SOUGHT").0, all);
    assert_eq!(found("sought%20o").0, ["Sought One"]);
    assert_eq!(found("s%C3%A9an").0, ["SÉAN-sought"]);
    // Nothing stands for anything else.
    assert_eq!(found("t%25_").0, ["sought%_"]);
    assert_eq!(found("s_ught").0, [""; 0]);
    // In parts, too.
    let (first, next) = found("sought&limit=3");
    assert_eq!(first.len(), 3);
    let next = next
        .as_str()
        .unwrap()
        .replace('%', "%25")
        .replace(' ', "%20");
    let (rest, end) = found(&format!("sought&limit=3&after={next}"));
    assert_eq!((rest.len(), end), (1, Value::Null));
    assert!(!first.contains(&rest[0]));
}

#[test]
#[ignore = "needs a database"]
fn a_change_leaves_the_rest_alone() {
    let api = Api::start();
    let path = "/v1/users/changing";
    let change = |body: Value| api.call("PATCH", path, &body);
    assert_eq!(change(json!({"password": "x"})).0, 404);
    let user = json!({"password": "x", "storage": "cleartext", "vlan": 1});
    assert_eq!(api.create(path, &user).0, 201);
    assert_eq!(change(json!({})).1["vlan"], 1);
    assert_eq!(change(json!({"vlan": null})).1["vlan"], Value::Null);
    assert_eq!(change(json!({"secret": "x"})).0, 400);

    let user = json!({"password": "y"});
    let (status, error) = api.create(path, &user);
    assert_eq!((status, &error["code"]), (412, &json!("already_exists")));
    assert_eq!(api.get(path).1["storage"], "cleartext");
    let (status, replaced) = api.call("PUT", path, &user);
    assert_eq!((status, &replaced["storage"]), (200, &json!("argon2")));

    assert_eq!([api.delete(path), api.delete(path)], [204, 404]);
    assert_eq!(api.get(path).0, 404);
}
