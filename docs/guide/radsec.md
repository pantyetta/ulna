# RadSec

NASとulnaの通信を、TLSで丸ごと暗号化する。ふつうのRADIUSで見えてしまうユーザー名やMACアドレスも隠れる。

次のどれかなら使う。

- NASとの間に、管理用のネットワーク以外を通る
- NASのアドレスが変わる、またはNATの内側にある

NASの側がRadSec(RADIUS over TLS、RFC 6614)に対応している必要がある。UDPとは同時に使えるので、1台ずつ移せる。

## 1. 証明書を用意する

NASとulnaが互いに証明書を見せる。

| 置く場所 | 必要なもの |
|---|---|
| ulna | サーバーの証明書と秘密鍵、NASの証明書を発行したCA |
| NAS | クライアントの証明書と秘密鍵、ulnaの証明書を発行したCA |

作り方は [Wi-Fiの証明書](wifi.md#1-証明書を用意する) と同じ。NASの証明書は、`extendedKeyUsage=clientAuth` とし、`subjectAltName` のDNS名にNASの名前を入れる。CAは、NAS専用のものを使う。

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 365 \
  -subj "/CN=ap-1" -addext "subjectAltName=DNS:ap-1.example.com" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=clientAuth" \
  -CA nas-ca.pem -CAkey nas-ca.key -keyout ap-1.key -out ap-1.pem
```

## 2. ulnaを設定する

```toml
[radsec]
listen = ["0.0.0.0:2083"]
certificate_file = "radsec.pem"
private_key_file = "radsec.key"
client_ca_file = "nas-ca.pem"
# crl_files = ["nas-ca.crl"]     # 失効の一覧。期限が切れると全員を断る

[[radsec.clients]]
name = "ap-1"
certificate_name = "ap-1.example.com"     # 証明書のDNS名。*.ap.example.com でまとめられる
```

NASをDBに置くなら、`[radsec]` に `clients_in_database = true` を足し、[API](api.md) の `/v1/radsec-clients` で登録する。

## 3. NASを設定する

ulnaのアドレス、TCPのポート `2083`、上の証明書を指定する。共有シークレットを求められたら `radsec` と入れる(規格で決まっている)。認証も履歴も、この1つのポートで済む。

つながると、ulnaのログに `RadSec client connected` と出る。断ったときは、理由が `RadSec client refused` か `RadSec handshake failed` に出る。

## 4. UDPの設定を消す

移し終えたNASを `[[clients]]`(DBなら `ulna_clients`)から消す。残すと、暗号化しない通信に戻る余地がある。

## 2台以上で使う

接続の履歴も使うなら、すべてのサーバーで**同じ `radsec.key`** を使う。違うと、認証したサーバーと別のサーバーに履歴が届いたとき、`anonymous` の中の名前を読めない。

負荷分散の装置を挟むなら、TCPのまま通し、TLSは装置ではなくulnaで受ける。

- 1つの接続はずっと同じサーバーに届くので、EAPの途中で別のサーバーに移らない。
- NASを証明書で見分けるので、UDPと違い、装置が送信元のアドレスを書き換えてもよい。ただし `[[radsec.clients]]` の `address` は使えない。
- 接続は長く続くので、分かれるのは認証ごとではなく**NASごと**。サーバーを足したり再起動したりした後は、つなぎ直されるまで偏る。

## 証明書を更新する

差し替えて [再読み込みする](install.md#設定を変える)。NASを止めたいときは、`[[radsec.clients]]` から消すか、CRLに載せて再読み込みする。つながっている接続も30秒以内に切れる。

DTLS(UDPの上のTLS)と、証明書の代わりに鍵を使うTLS-PSKには対応していない。
