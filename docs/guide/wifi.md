# Wi-Fiと有線の802.1X

## 方式を選ぶ

| 方式 | 認証に使うもの | 向いている場合 |
|---|---|---|
| `ttls` EAP-TTLS | ユーザー名とパスワード | **まずこれ。** パスワードを安全な形で保存できる |
| `peap` PEAP | 同じ | EAP-TTLSを使えない端末がある。`nt_hash` か平文が要る |
| `tls` EAP-TLS | 端末ごとの証明書 | 証明書を配る仕組みがある。最も強い |
| `md5` EAP-MD5 | 平文のパスワード | 勧めない。有線だけで使え、何も守られない |

OSが標準で使える方式:

| 方式 | Windows | Mac、iPhone | Android | Linux |
|---|---|---|---|---|
| EAP-TTLS/PAP | ○ | ○ | ○ | ○ |
| EAP-TTLS/MS-CHAP-V2 | ○ | ○ | ○ | ○ |
| PEAP(MS-CHAP-V2) | ○ | ○ | ○ | ○ |
| EAP-TLS | ○ | ○ | ○ | ○ |
| EAP-MD5 | × | 記載なし | 記載なし | 有線だけ |

Linuxはwpa_supplicantの場合。ほかは各社の資料による: [Windows](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access)、[Apple](https://support.apple.com/guide/deployment/eap-settings-dep5d180f86a/web)、[Android](https://developer.android.com/reference/android/net/wifi/WifiEnterpriseConfig.Eap)。TEAP、EAP-PWD、EAP-SIMには、ulnaが対応していない。

## 1. 証明書を用意する

端末が「本物のサーバーだ」と確かめるための証明書が要る。組織にCAがあれば、サーバー用の証明書を発行してもらう。なければ作る。

```bash
# CA。ca.keyは大切に保管し、サーバーには置かない
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 3650 \
  -subj "/CN=Example RADIUS CA" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca.key -out ca.pem

# サーバーの証明書。名前は自分のものに替える
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -days 365 \
  -subj "/CN=radius.example.com" -addext "subjectAltName=DNS:radius.example.com" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" \
  -CA ca.pem -CAkey ca.key -keyout server.key -out server.pem
```

鍵はECDSA P-384。[WPA3の192ビットモード](#wpa3の192ビットモード)でも使える。それ以外では、P-256でもRSA 2048ビット以上でも動く([速さの違い](performance.md#証明書とtlsの版))。

名前は、DNSに登録していなくてもよい。端末の設定に同じ名前を書く。

`server.pem` と `server.key` を `/etc/ulna/` に置き、ulnaが読めるようにする。中間証明書があれば、`server.pem` の後ろにつなげる。

## 2. ulnaを設定する

```toml
[eap]
methods = ["ttls", "peap"]        # この順に提案する
certificate_file = "server.pem"   # 設定ファイルからの相対パス
private_key_file = "server.key"
```

ユーザーは [ふつうに登録する](users.md)。

EAP-TLSも使うなら `methods` に `"tls"` を足し、端末の証明書を発行したCAを書く。

```toml
[eap.tls]
client_ca_file = "client-ca.pem"
crl_files = ["client-ca.crl"]     # 失効の一覧。期限が切れると全員を断る
```

**このCAの証明書を持つ端末は、全員が入れる。** ほかの用途と兼ねない、専用のCAを使う。

## 3. APかスイッチを設定する

[NASを登録し](nas.md)、Wi-FiならSSIDを「WPA2エンタープライズ」か「WPA3エンタープライズ」にして、RADIUSサーバーにulnaを指定する。

### WPA3の192ビットモード

WPA3エンタープライズには、ふつうのものと、より厳しい「192ビットモード」がある。APの設定で選ぶ。証明書の鍵に決まりがあるのは、192ビットモードのほう。

| | WPA3エンタープライズ | 192ビットモード |
|---|---|---|
| 使える方式 | どれでも | **EAP-TLSだけ** |
| 証明書の鍵 | P-256やRSA 2048ビットでもよい | **P-384か、RSA 3072ビット以上** |

192ビットモードにするときは、CA、サーバー、端末の証明書をすべてこの鍵で作り、`methods` に `"tls"` を入れる。ulnaにほかの設定は要らない。

- パスワードで認証する端末(EAP-TTLS、PEAP)は、192ビットモードのSSIDにはつなげない。
- 条件に合わない証明書は端末が断る。ulnaは鍵の種類を調べない。
- `eapol_test` で、192ビットモードのTLSの条件で通ることを確かめた。実際のAPと端末では試していない。

出典: [Microsoft](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access)(EAP-TLSだけ)、[Zebra](https://docs.zebra.com/us/en/mobile-computers/software/Zebra_WPA3_Integrator_Guide_for_Cisco_WLAN_Infrastructure/r-Client-Certificate-Requirements-for-WPA3-Profiles-.html)(鍵の決まり)。

## 4. 端末を設定する

| 項目 | EAP-TTLS | PEAP |
|---|---|---|
| EAP方式 | TTLS | PEAP |
| フェーズ2(内部認証) | PAP | MSCHAPv2 |
| CA証明書 | `ca.pem` を入れて選ぶ | 同じ |
| ドメイン(サーバー名) | `radius.example.com` | 同じ |
| ID、パスワード | ユーザー名とパスワード | 同じ |
| 匿名ID(外部ID) | `anonymous` | 同じ |

> **CA証明書とサーバー名は必ず指定する。**「検証しない」にすると、偽のアクセスポイントにパスワードを渡してしまう。

台数が多ければ、MDMやグループポリシーで配る。

確認は `eapol_test` で行っており、実際のWindows、iPhone、Androidではまだ試していない。少ない台数で確かめてから広げる。

## 5. 端末の前に、PCで試す

`eapol_test`(Ubuntuの `eapoltest` パッケージ)で、APなしに試せる。`wifi.conf` を作る。

```
network={
  key_mgmt=WPA-EAP
  eap=TTLS
  phase2="auth=PAP"
  ca_cert="ca.pem"
  domain_match="radius.example.com"
  identity="alice"
  anonymous_identity="anonymous"
  password="wonderland"
}
```

```bash
eapol_test -c wifi.conf -a 127.0.0.1 -s change-me-0123456789
```

最後に `SUCCESS` と出ればよい。PEAPなら `eap=PEAP`、`phase2="auth=MSCHAPV2"` にする。

## 証明書を更新する

ファイルを差し替えて [再読み込みする](install.md#設定を変える)。期限が切れると端末がつながらなくなるので、期限を見張る。

```bash
openssl x509 -in server.pem -noout -enddate
```

同じCAで発行し、名前も同じなら、端末の設定は変えなくてよい。
