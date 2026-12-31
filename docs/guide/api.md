# 管理用のAPI

`ulna-api` は、DBのユーザー、端末、NASをHTTPで変えるための、ulnaとは別のプログラム。画面はない。ブラウザで管理するには、別のサービス [ulna-admin](admin.md) を使う。スクリプトから呼んでもよい。

> **これを使える人は、誰でもネットワークに入れるようにできる。** 管理用のネットワークだけに置く。

## 用意する

先に [DB](database.md) を用意する。`ulna_api` の権限も要る。

```bash
ulna-api new-token
```

トークンは呼ぶ側に渡し、`sha256` を設定に書く。トークンは二度と表示されない。呼ぶプログラムごとに作ると、誰が変えたか記録で分かる。

`/etc/ulna-api/ulna-api.toml`:

```toml
[server]
listen = "127.0.0.1:8080"

[database]
url_file = "secrets/database-url"         # ulna_apiのURL
clients_key_file = "secrets/clients-key"  # ulnaと同じ鍵。必須

[[tokens]]
name = "admin-ui"
sha256 = "..."
```

別のホストから呼ぶなら、`certificate_file` と `private_key_file` でTLSにする。証明書なしでは、自分のホスト以外で待ち受けない。設定を変えたら再起動する。

動かし方は [ulnaと同じ](install.md)。違うのは次だけ。

| | |
|---|---|
| コンテナ | `podman build -f packaging/container/Containerfile --target api -t ulna-api .` |
| systemd | `cargo build --release -p ulna-api`。`ulna-api.service` と `ulna-api.sysusers` を使う |
| 設定 | `/etc/ulna-api/` |

## 使う

```bash
TOKEN=ulna_...
api() { curl -sS -H "Authorization: Bearer $TOKEN" "$@"; }
API=http://127.0.0.1:8080/v1
```

### ユーザー

```bash
# 作る。すでにいれば全体を置き換える
api -X PUT $API/users/alice -d '{"password": "wonderland", "vlan": 10}'
# PEAPも使う人
api -X PUT $API/users/bob -d '{"password": "builder", "storage": "nt_hash"}'
# 書いた項目だけ変える。nullでVLANを外す
api -X PATCH $API/users/alice -d '{"vlan": null}'
api -X DELETE $API/users/alice
```

パスワードはそのまま送ると、`storage` の形で保存される: `argon2`(既定)、`nt_hash`、`cleartext`。[違い](users.md#パスワードの形を選ぶ)。

上書きせずに作るには、`-H 'If-None-Match: *'` を付ける。すでにいれば412になる。

### 端末とNAS

```bash
api -X PUT $API/devices/00:11:22:aa:bb:cc -d '{"vlan": 30}'
api -X PUT $API/clients/switch-1 -d '{"address": "192.0.2.10", "secret": "...", "mac_authentication": true}'
api -X PUT $API/radsec-clients/ap-1 -d '{"certificate_name": "ap-1.example.com"}'
```

### 一覧

```bash
api "$API/users?limit=100"
```

```json
{"items": [{"name": "bob", "storage": "nt_hash", "vlan": null}], "next": null}
```

`next` に値があれば続きがある。`?limit=100&after=` の後ろにその値を付けて、もう一度呼ぶ。`?search=ali` で、名前などにその文字を含むものだけになる。パスワードと共有シークレットは、どの操作でも返さない。

[接続の履歴](accounting.md#見る) は `/v1/sessions` で見られる。すべての操作の形は `GET /v1/openapi.json`(トークン不要)にある。

## エラー

`{"code": "...", "message": "..."}` の形で返る。プログラムでは `code` を見る。

| 状態 | `code` | すること |
|---|---|---|
| 400 | `invalid_request` | JSONかパスを直す |
| 401 | `unauthorized` | トークンを確かめる |
| 404 | `not_found` | 名前を確かめる |
| 409 | `conflict` | 同じアドレスか証明書の名前のNASがある |
| 412 | `already_exists` | すでにある |
| 422 | `invalid_value` | 値を直す。VLANの範囲など |
| 503 | `database_unavailable` | DBか、その権限を直す。変更が済んだかは、読んで確かめる |

## 誰が何を変えたか

変更と、履歴の閲覧は、`ulna_api::audit` としてログに残る。

```
ulna_api::audit: changed token="admin-ui" peer=127.0.0.1:40330 action="create" kind="user" name="bob"
```

`log_filter` を `warn` にすると、この記録も消える。
