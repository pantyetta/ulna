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
    assert_eq!([api.delete(path), api.delete(path)], [204, 404]);
    assert_eq!(api.get(path).0, 404);
}
