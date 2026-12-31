# 管理画面

`ulna-admin` を使うと、ユーザー、端末、NASの登録と、接続の履歴の確認が、ブラウザでできる。誰が何をしたかも残る。止まっても、認証は続く。

[1台にまとめて入れる](one-machine.md) なら、下の1から4は済んでいる。

> **ログインできる人は、誰でもネットワークに入れるようにできる。** 管理用のネットワークだけに置く。

先に、ulnaのDBと `ulna-api` を動かしておく([管理用のAPI](api.md))。

## 1. トークンを作る

```bash
ulna-api new-token
```

`sha256` を `ulna-api` の設定に書いて再起動し、トークンは次の設定で使う。

## 2. DBを作る

ulnaのDBとは分ける。同じPostgreSQLの中でよい。

```sql
CREATE ROLE ulna_admin LOGIN PASSWORD '...';
CREATE DATABASE ulna_admin OWNER ulna_admin;
```

## 3. 設定する

`/etc/ulna-admin/ulna-admin.toml`。ファイル名は、このファイルのある場所から数える。

```toml
[server]
listen = "0.0.0.0:3000"
public_url = "https://admin.example.com:3000"  # ブラウザに入れるアドレス
certificate_file = "admin.pem"
private_key_file = "admin.key"
web_directory = "/usr/share/ulna-admin/web"

[database]
url_file = "secrets/database-url"        # postgres://ulna_admin:...@db.example.com/ulna_admin?sslmode=verify-full

[ulna_api]
url = "https://ulna-api.example.com:8080"
token_file = "secrets/ulna-api-token"
# ca_file = "ca.pem"                     # 自分のCAの証明書を使っているとき
```

- `public_url` が実際と違うと、ログインも変更もできない。
- TLSをリバースプロキシで終えるなら、証明書の代わりに `allow_plaintext = true` と `client_address_header = "X-Forwarded-For"`。プロキシを通らずに届かないようにする。
- ほかの項目は [設定の例](../../config/ulna-admin.example.toml)。

## 4. 動かす

**コンテナ**

```bash
podman build -f packaging/container/Containerfile --target admin -t ulna-admin .
run="podman run --rm -it -v /etc/ulna-admin:/etc/ulna-admin:ro ulna-admin"
$run --check
$run database migrate            # テーブルを作る
$run administrator add alice     # 最初の管理者。パスワードは12文字以上
podman run -d --name ulna-admin --read-only --cap-drop all -p 3000:3000 \
  -v /etc/ulna-admin:/etc/ulna-admin:ro ulna-admin
```

コンテナの中のユーザー(65532)が、設定を読めるようにする。

**systemd**

```bash
cargo build --release -p ulna-admin
mise run build-web
sudo install -m 755 target/release/ulna-admin /usr/local/bin/
sudo mkdir -p /usr/share/ulna-admin && sudo cp -r web/build /usr/share/ulna-admin/web
sudo install -m 644 packaging/systemd/ulna-admin.sysusers /usr/lib/sysusers.d/ulna-admin.conf
sudo install -m 644 packaging/systemd/ulna-admin.service /etc/systemd/system/
sudo systemd-sysusers
sudo chown -R root:ulna-admin /etc/ulna-admin && sudo chmod -R u=rwX,g=rX,o= /etc/ulna-admin
sudo -u ulna-admin ulna-admin database migrate
sudo -u ulna-admin ulna-admin administrator add alice
sudo systemctl enable --now ulna-admin
```

複数動かしてもよい。ログインはDBにあるので、どれに届いても続く。

## 管理者

```bash
ulna-admin administrator list
ulna-admin administrator add bob
ulna-admin administrator set-password bob   # 開いているログインも切れる
ulna-admin administrator remove bob
```

自分のパスワードは、画面の左下の「パスワード変更」でも変えられる。ほかの場所で開いているログインは切れる。忘れたときは、上の `set-password` を使う。

1人に1つ作る。使わずに1時間、または12時間でログインが切れる。5回続けて間違えると、その場所からは15分ログインできない。

## 操作履歴

変更と、接続の履歴を見たことが残る。残すのは項目の名前だけで、パスワードなどの値は残さない。画面からは消せない。

**自動では消えない。** ユーザー名や管理者のIPアドレスを含むので、残す期間を決めて消す。

```sql
DELETE FROM actions WHERE at < now() - interval '1 year';
```

結果が「不明」の行は、途中でulna-adminが止まったもの。変更が済んだかは、対象を開いて確かめる。

## 監視

| | |
|---|---|
| `/live` | 動いていれば200 |
| `/ready` | 自分のDBと `ulna-api` が使えれば200。だめなら503で、どちらかが分かる |

`[telemetry]` の `otlp_endpoint` で、トレース、メトリクス、ログをOpenTelemetryで送る。`ulna-api` まで1本のトレースになる。受ける側の例は [ようすを見る](observability.md)。

## 更新する

DBのバックアップを取り、新しい版で `database migrate` をしてから入れ替える。`ulna-api` も更新するなら、そちらを先にする。戻すときは、新しい版のまま `database migrate --to 番号 --allow-data-loss` をしてから、古い版にする。

## 困ったとき

| 画面 | 原因 |
|---|---|
| このアドレスからは変更できません | `public_url` が、ブラウザに入れたアドレスと違う |
| ログインしても、すぐログイン画面に戻る | `public_url` は `https` なのに、`http` で開いている |
| ulna-apiに接続できません | `ulna-api` が止まっているか、証明書を信用できない。ulna-adminのログに理由が出る。`CaUsedAsEndEntity` なら、自己署名の証明書がCA用になっている(`openssl req -x509` に `-addext basicConstraints=critical,CA:FALSE` を足して作り直す) |
| エラーが発生しました(ulna_api_failed) | トークンが `ulna-api` の設定と合っていない |
