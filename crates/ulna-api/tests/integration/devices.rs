//! `/v1/devices`

use serde_json::json;

use crate::api::Api;

#[test]
#[ignore = "needs a database"]
fn devices_can_be_made_replaced_and_deleted() {
    let api = Api::start();
    let path = "/v1/devices/02-00-5e-00-53-99";
    assert_eq!(api.create(path, &json!({})).0, 201);
    assert_eq!(api.create(path, &json!({})).0, 412);
    assert_eq!(api.call("PUT", path, &json!({"vlan": 5})).0, 200);
    let (_, list) = api.get("/v1/devices?after=02:00:5e:00:53:98&limit=1");
    let device = json!({"mac": "02:00:5e:00:53:99", "vlan": 5});
    assert_eq!(list, json!({"items": [device], "next": null}));
    for part in ["5E-00-53-99", "005e.0053", "02:00:5e:00:53:99", "5399"] {
        let (_, found) = api.get(&format!("/v1/devices?search={part}"));
        assert_eq!(found["items"][0]["mac"], "02:00:5e:00:53:99", "{part}");
    }
    let (_, found) = api.get("/v1/devices?search=printer");
    assert_eq!(found["items"], json!([]));
    assert_eq!([api.delete(path), api.delete(path)], [204, 404]);
    assert_eq!(api.get(path).0, 404);
}
