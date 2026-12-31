//! `/v1/clients`

use serde_json::json;

use crate::api::Api;

#[test]
#[ignore = "needs a database"]
fn clients_can_be_made_changed_and_deleted() {
    let api = Api::start();
    let path = "/v1/clients/first";
    let client = json!({"address": "2001:db8::/64", "secret": "x"});
    let expected = json!({
        "name": "first", "address": "2001:db8::/64", "require_message_authenticator": true,
        "mac_authentication": false, "status_server": true
    });
    assert_eq!(api.call("PATCH", path, &json!({"secret": "x"})).0, 404);
    assert_eq!(api.call("PUT", path, &client), (201, expected.clone()));
    let (status, error) = api.call("PUT", "/v1/clients/second", &client);
    assert_eq!((status, &error["code"]), (409, &json!("conflict")));
    let (_, changed) = api.call("PATCH", path, &json!({"address": "192.0.2.1"}));
    assert_eq!(changed["address"], "192.0.2.1/32");
    let change = json!({"address": "2001:db8::/64", "secret": "y"});
    assert_eq!(api.call("PATCH", path, &change), (200, expected.clone()));
    assert_eq!(api.create(path, &client).0, 412);
    assert_eq!(api.call("PUT", path, &client), (200, expected));
    for (part, count) in [("FIRST", 1), ("2001:db8", 1), ("192.0.2", 0)] {
        let (_, found) = api.get(&format!("/v1/clients?search={part}"));
        assert_eq!(found["items"].as_array().unwrap().len(), count, "{part}");
    }
    assert_eq!([api.delete(path), api.delete(path)], [204, 404]);
    assert_eq!(api.get(path).0, 404);
}

#[test]
#[ignore = "needs a database"]
fn radsec_clients_can_be_made_changed_and_deleted() {
    let api = Api::start();
    let path = "/v1/radsec-clients/first";
    let client = json!({"certificate_name": "AP-1.example", "address": "192.0.2.0/24"});
    let expected = json!({
        "name": "first", "certificate_name": "ap-1.example", "address": "192.0.2.0/24",
        "mac_authentication": false, "status_server": true
    });
    assert_eq!(api.call("PATCH", path, &json!({})).0, 404);
    assert_eq!(api.call("PUT", path, &client), (201, expected.clone()));
    assert_eq!(api.get(path), (200, expected.clone()));
    let (status, error) = api.call("PUT", "/v1/radsec-clients/second", &client);
    assert_eq!((status, &error["code"]), (409, &json!("conflict")));
    for bad in ["", "*", "a.*.example", "a b", "a..example"] {
        let change = json!({"certificate_name": bad});
        let (status, error) = api.call("PATCH", path, &change);
        assert_eq!((status, &error["code"]), (422, &json!("invalid_value")));
        assert_eq!(api.call("PUT", path, &change).0, 422);
    }
    let (_, changed) = api.call("PATCH", path, &json!({"address": null}));
    assert_eq!(changed["address"], json!(null));
    let (_, changed) = api.call("PATCH", path, &json!({"mac_authentication": true}));
    assert_eq!(changed["mac_authentication"], json!(true));
    assert_eq!(changed["certificate_name"], json!("ap-1.example"));
    let (_, list) = api.get("/v1/radsec-clients");
    assert_eq!(list["items"][0]["name"], json!("first"));
    assert_eq!(api.create(path, &client).0, 412);
    assert_eq!(api.call("PUT", path, &client), (200, expected));
    for (part, count) in [("fir", 1), ("AP-1.", 1), ("192.0.2", 1), ("ap-2", 0)] {
        let (_, found) = api.get(&format!("/v1/radsec-clients?search={part}"));
        assert_eq!(found["items"].as_array().unwrap().len(), count, "{part}");
    }
    assert_eq!([api.delete(path), api.delete(path)], [204, 404]);
}
