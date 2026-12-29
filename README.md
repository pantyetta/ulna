# ulna

Rust製のRADIUSサーバー。開発中。PAP、CHAP、MS-CHAP-V2、EAP-TLS、EAP-TTLS、PEAP(TLSは1.2と1.3)、EAP-MD5と、スイッチからのMAC認証ができる。

ユーザーとNASは設定ファイルかPostgreSQLに置け、VLANを割り当てられる。接続の履歴(Accounting)をPostgreSQLに残せる。RADIUSの通信はTLSで暗号化できる(RadSec)。

- 個人情報の扱い(GDPR): [設計書0017](docs/design/0017-personal-data.md)
- 設計: [docs/design/](docs/design/)
- 管理用のAPI `ulna-api`(ユーザー、端末、NASの変更): [設計書0015](docs/design/0015-api.md)
- RFCへの準拠状況: [docs/compliance/](docs/compliance/)
- RFC本文: [docs/rfc/](docs/rfc/)

## 名前の由来

ulna(アルナ)はラテン語で、前腕にある2本の骨の一方「尺骨」を指す。もう一方の「橈骨」はラテン語で **radius**。RADIUSと対になって働くサーバー、という意味で名付けた。

## 開発

必要なのは、aptの使えるLinux(Ubuntu 26.04で確認)と [mise](https://mise.jdx.dev/) だけ。Rustのバージョンは `rust-toolchain.toml`、その他のツールと定型コマンドは `mise.toml` で管理する。

```bash
mise trust
mise bootstrap packages apply   # rustup、radclientなど。hostにaptで入る(sudoが必要)
mise install
mise run check   # ふだんの確認
mise run test-database    # DBを使うテスト。podmanが必要
mise run test-radsecproxy # RadSecを別の実装と試す。同上
mise run test-packaging   # コンテナとsystemdのテスト。同上
mise run run     # サーバーの起動
```

## 設定

設定例は [config/ulna.example.toml](config/ulna.example.toml)。

ユーザーをPostgreSQLに置く場合は、先にテーブルを作る。バージョンアップとダウンの手順は [設計書0011](docs/design/0011-migrations.md)。

```bash
ulna database migrate --url-file admin-url   # テーブルを変更できるユーザーのURL
psql ... -c 'GRANT SELECT ON ulna_users, ulna_devices TO ulna'   # サーバー用のユーザーは読むだけ
```

接続の履歴を残すなら `[accounting]` を設定し、この表にだけ書き込みと削除を許す([設計書0016](docs/design/0016-accounting.md))。履歴は個人情報なので、保存期間 `keep_days` を必ず決める。過ぎたものは自動で消える。

```bash
psql ... -c 'GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_sessions TO ulna'
```

```bash
ulna --config ulna.toml --check   # 設定の確認だけ
ulna --config ulna.toml           # 起動
kill -HUP <PID>                   # 無停止で再読み込み。間違いがあれば今の設定のまま動く
```

### RadSec

管理用のVLANの外にあるNASや、IPアドレスの変わるNASには、TLSを使うRadSecを勧める。NASは証明書の名前で見分ける。設定と、UDPから移す手順は [設計書0018](docs/design/0018-radsec.md)。証明書とCRLを新しくしたら、再読み込みする。

### 管理用のAPI

`ulna-api` は、DBのユーザー、端末、NASを変えるための別のプログラム。設定例は [config/ulna-api.example.toml](config/ulna-api.example.toml)、必要なDBの権限は [設計書0015](docs/design/0015-api.md)。誰でも通せる権限を持つので、管理用のネットワークだけに置く。

```bash
ulna-api new-token   # トークンと、設定に書くハッシュを作る
ulna-api --config ulna-api.toml
curl -H "Authorization: Bearer $TOKEN" -X PUT http://127.0.0.1:8080/v1/users/alice -d '{"password": "...", "vlan": 10}'
curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8080/v1/sessions?user=alice"   # 接続の履歴
curl http://127.0.0.1:8080/v1/openapi.json   # APIの仕様
```

## 動かす

コンテナとsystemdの両方に対応する。設定は `/etc/ulna/` に置く。

```bash
# コンテナ。機器を送信元IPで見分けるため、hostのネットワークを使う
podman build -f packaging/container/Containerfile -t ulna .
podman run -d --name ulna --network host -v /etc/ulna:/etc/ulna:ro ulna
podman kill -s HUP ulna   # 設定の再読み込み

# systemd。先に cargo build --release -p ulna-server
sudo install -m 0755 target/release/ulna /usr/local/bin/ulna
sudo install -m 0644 packaging/systemd/ulna.sysusers /etc/sysusers.d/ulna.conf
sudo install -m 0644 packaging/systemd/ulna.service /etc/systemd/system/ulna.service
sudo systemd-sysusers
sudo install -d -o root -g ulna -m 0750 /etc/ulna   # ulna.toml もグループulnaから読めるようにする
sudo systemctl daemon-reload
sudo systemctl enable --now ulna
sudo systemctl reload ulna
```

`ulna-api` も同じように動かす。イメージは `--target api` でビルドし、systemdでは `ulna-api.service` と `ulna-api.sysusers` を使う。設定は `/etc/ulna-api/` に置く。OSのユーザーはulnaと分かれている。

コンテナは非rootの別ユーザー(UID 65532)で動くので、マウントするファイルはそのユーザーが読める必要がある。

## 試す

```bash
mise run run
printf 'User-Name = alice\nUser-Password = example-only\nMessage-Authenticator = 0x00\n' |
  radclient -x 127.0.0.1 auth example-only-do-not-use
```

ユーザーのパスワードは `ulna hash-password` でハッシュにできる。PEAPには `--nt` を付けたNTハッシュが要るが、盗まれるとそのままログインに使われるので、平文と同じように守る。

## ライセンス

[Apache-2.0](LICENSE)。`docs/rfc/` は対象外。
