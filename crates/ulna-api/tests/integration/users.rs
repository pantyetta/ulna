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
