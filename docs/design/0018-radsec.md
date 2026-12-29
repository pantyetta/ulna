# 設計書 0018: RadSec

- 日付: 2026-12-29
- 前提: [0002](0002-packet-pipeline.md)、[0014](0014-clients-in-the-database.md)、[0016](0016-accounting.md)、[0017](0017-personal-data.md)
- 対象: RFC 6614(RADIUS/TLS)。後継の草案 draft-ietf-radext-radiusdtls-bis-18(承認済み、RFC番号は未定)で変わる点も先に取り入れる

## 1. 決めたこと

RADIUSを、証明書で互いを確かめたTLSの中で送る。ユーザー名、MACアドレス、IPアドレスも隠れる(0017 §4)。

- NASは**クライアント証明書の名前**で見分ける。IPアドレスは要らないので、アドレスの変わるAPや、NATの内側の複数のNASも使える。
- UDPも残す。対応していないNASが多いため。両方を同時に使え、`server.listen = []` ならRadSecだけになる。
- 認証とAccountingの処理は、UDPと同じものを使う。違うのは受け取り方と返し方だけ。

## 2. 使い方

```toml
[radsec]
listen = ["0.0.0.0:2083"]              # TCP
certificate_file = "radsec.pem"        # NASに見せる証明書と、その中間証明書
private_key_file = "radsec.key"
client_ca_file = "nas-ca.pem"          # NASの証明書を発行したCA
crl_files = ["nas-ca.crl"]             # 任意。期限が切れると全員を断る
# max_connections = 4096

[[radsec.clients]]
name = "ap-1"
certificate_name = "ap-1.example.com"  # NASの証明書のsubjectAltName(DNS)
# address = "192.0.2.0/24"             # 任意。接続元も限るとき
# mac_authentication = true
```

- `certificate_name = "*.ap.example.com"` と書くと、1段だけ違う名前をすべて受け入れる。ちょうど同じ名前の設定があれば、そちらを優先する。
- 認証もAccountingも、この1つのポートで受ける。Accountingは `[accounting]` があれば有効で、UDPで受けないなら `[accounting] listen` は要らない。
- 共有シークレットは規格で `radsec` に決まっていて、設定しない。守るのはTLS。`require_message_authenticator` もない。
- すべて再読み込みで変えられる。

### NASをDBに置く

`[radsec] clients_in_database = true` で、ファイルのほかに `ulna_radsec_clients` も読む。5秒ほどで全サーバーに反映され、消したNASの接続も切れる。`ulna-api` の `/v1/radsec-clients` で変えられる([0015](0015-api.md))。

```sql
GRANT SELECT ON ulna_radsec_clients, ulna_clients_version TO ulna;
```

- UDPの `ulna_clients` とは別の表にする。見分け方が違い、共有シークレットもないため。だから `clients_key_file` も要らない。
- 同じ名前をUDPの側と両方に登録できる。移している間も、履歴では同じNASになる。
- ファイルとDBの両方が証明書の名前に合えば、ファイルを使う。

### UDPから移すとき

`[[clients]]`(DBなら `ulna_clients`)を残したまま `[[radsec.clients]]` を足し、NASを切り替え、**`[[clients]]` から消す**。残すと、RadSecを妨害されたNASがUDPに戻る余地がある。

## 3. 証明書の確かめ方

1. `client_ca_file` のCAが発行し、期限内で、CRLになく、クライアント用であること(TLSの中で行う)。
2. subjectAltNameのDNS名が、`[[radsec.clients]]` のどれか1つに合うこと。証明書の側のワイルドカードとCommon Nameは見ない。2つ以上のNASに合うなら断る。
3. `address` があれば、接続元がその中にあること。

接続は長く続くので、つないだときだけでは足りない。**設定やNASの一覧が変わった後の最初のパケットと、30秒ごとに**、上のすべてを確かめ直す。証明書の期限切れ、失効、NASの削除で、つながっていても切れる。

### 履歴の名前

EAPの中の名前は、暗号化してNASに預ける([0016](0016-accounting.md) §5)。その鍵を `private_key_file` から作るので、Accountingを受けるサーバーが認証したサーバーと違うなら、**同じ秘密鍵を使う**。証明書を更新しても秘密鍵を替えなければ続けて読める。読めないときは、履歴にある名前を残し、なければNASの送る名前を書く。

## 4. 接続の扱い

| 起きたこと | 動作 |
|---|---|
| 形の壊れたパケット、Message-AuthenticatorかRequest Authenticatorの間違い | **接続を切る**。続きの区切りが分からなくなり、相手がおかしいことも確かなため |
| 混雑、DBの障害 | UDPと同じく応答しない。接続は続ける |
| Accountingが無効なのに届いた、CoAやDisconnectが届いた | `Protocol-Error`(RFC 7930)で断る。Accounting-Responseを返すと、記録したと誤解されるため |
| 応答を10秒受け取らない | 切る |
| `max_connections` に達した | 新しい接続を断る。今ある接続は切らない |
| 終了 | 読むのをやめ、処理中の応答を返してから閉じる |

- 握手は同時に256まで、1つ5秒まで。
- 相手が黙って消えたことは、TCP keepaliveで約2分で分かる。黙っているだけの接続は切らない。
- 接続が切れたら、その接続の再送用の応答は使わない。EAPの会話は、別の接続で続けられる。

## 5. TLS

1.2と1.3。0-RTTは使わない。再開(resumption)は使えるが、証明書は毎回確かめる。ALPNは `radius/1.0`。送らない相手も受け入れる。

## 6. 計測

- `radius.radsec.connections`: 今の接続数
- `radius.radsec.handshakes`(result): `accepted`、`failed`、`refused`(名前やアドレスが合わない)、`full`
- spanに `network.transport`(`udp` か `tcp`)

断った理由はログに出す。証明書の名前は機器の名前なので、いつも出す。

## 7. していないこと

- **RADIUS/DTLS。** 使っているTLSの実装(rustls)が対応していない。後継の草案はサーバーに両方を求めるので、草案には完全には準拠しない。
- **TLS-PSK。** 同じ理由。RFC 6614では任意、草案では必須。
- 1台のNASが開く接続の数の制限。上限は全体で数える。
- 断るときのTLSの警告 `access_denied`。TLSの接続を閉じるだけ。理由はサーバーのログに出る。
- 証明書のフィンガープリントでの許可、サーバーの自動発見(RFC 7585)、RADIUS/1.1(RFC 9765)、他のサーバーへの中継。
- 証明書の発行と配布。管理用サービスなど、別の仕組みで行う。

## 8. 分担

```
ulna-server  listener.rs                    UDPとTCPの待ち受け
             listener/radsec.rs             接続を受け、数を抑える
             listener/radsec/connection.rs  1つの接続の始まりから終わりまで
             listener/radsec/framing.rs     パケットの区切り
             listener/radsec/tls.rs         証明書、CRL、名前
             clients/table.rs               アドレスか証明書の名前からNASを探す
             clients/stored.rs              DBのNAS。UDPと同じ番号で変更を知る
             pipeline/origin.rs             どこから来て、どう返すか
```

## 9. テスト

本物のulnaに、TLSの上で直接パケットを送る。途中で切れた、またはつながったパケット、壊れたパケット、認められない証明書、再読み込みでの失効。既存の実装との確認には [radsecproxy](https://radsecproxy.github.io/) を使い、`radclient` と `eapol_test` を中継させる(`mise run test-radsecproxy`)。
