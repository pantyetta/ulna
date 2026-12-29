# 設計書 0007: EAP-TTLS

- 日付: 2026-12-29
- 前提: [0003](0003-pap-chap.md)、[0006](0006-eap.md)
- 対象: RFC 5281(EAP-TTLSv0)、RFC 9427(TLS 1.3での扱い)

サーバー証明書だけでTLSのトンネルを作り、その中でID/パスワードを確かめる。

## 1. トンネル内の方式

| 方式 | 必要なパスワードの形 | 理由 |
|---|---|---|
| PAP | ハッシュか平文 | 最も使われ、ハッシュで保存できる。**推奨** |
| CHAP | 平文 | 既存の照合をそのまま使える |
| EAP-MD5 | 平文 | RFC 5281 §11.4がMUSTとしている |

MS-CHAP-V2はNTハッシュが要るので、PEAPと一緒に別の設計書で扱う。

## 2. 分担

照合はユーザーの取得元に問い合わせるため、I/Oになる。`ulna-eap` は照合せず、`Step::Authenticate(Login)` でサーバーに頼み、結果を `Session::authenticated` で受け取る。

`Login`(名前と、パスワードかチャレンジ応答)は `ulna-auth` に置く。RADIUS属性のPAP/CHAPも同じ `Login` に直し、照合の処理を1つにする。

```
ulna-auth  password/request.rs  属性 → Login
           password/{pap,chap}.rs  Loginの照合
ulna-eap   method.rs            方式に共通の約束
           method/eap_ttls.rs   ハンドシェイクからトンネルまで
           method/eap_ttls/avp.rs    AVPの形式
           method/eap_ttls/phase2.rs  トンネル内の方式の選択
```

## 3. 流れ

1. Startを送り、EAP-TLSと同じくハンドシェイクする。端末の証明書は求めない
2. 端末のAVPを読む。TLS 1.3ではFinishedと同じメッセージに入ってくる(RFC 9427 §3)
3. EAP-MD5なら、トンネル内でチャレンジを1往復する
4. 照合し、EAP-SuccessかEAP-Failureを返す

トンネル内で何も認証しない端末は拒否する(RFC 9427 §2.4.1)。

### AVP
- 解釈できるのは `User-Name`、`User-Password`、`CHAP-Password`、`CHAP-Challenge`、`EAP-Message`。
- それ以外は、Mビットがあれば拒否、なければ無視する(RFC 5281 §10.1)。
- 同じAVPが2つある、方式が2つ混ざっている、長さが合わないものは拒否する。
- サーバーが送るのは `EAP-Message` だけで、Mビットは付けない。端末が先に使った種類なので、必ず理解できる。

### CHAPのチャレンジ
端末が選ぶと、盗み見た応答を再利用できてしまう。TLSの鍵から17オクテットを作り(ラベル `ttls challenge`)、チャレンジとIdentifierが一致しなければ拒否する。

### 鍵
| TLS | ラベル | コンテキスト |
|---|---|---|
| 1.2 | `ttls keying material` | なし |
| 1.3 | `EXPORTER_EAP_TLS_Key_Material` | `0x15` |

## 4. 方式の交渉

`methods` の先頭から提案する。端末がNakで別の方式を求めたら、まだ提案していないものを出す。端末が方式を始めた後のNakは無効とする(RFC 3748 §2.1)。

## 5. 設定

サーバー証明書は方式によらないので、`[eap]` に置く(0006 §5を変更)。

```toml
[eap]
methods = ["ttls", "tls"]           # 提案する順
certificate_file = "server.pem"
private_key_file = "server.key"
ocsp_response_file = "server.ocsp"  # 省略可
fragment_size = 1024

[eap.tls]                           # tls を使うときだけ
client_ca_file = "client-ca.pem"
crl_files = ["client-ca.crl"]
```

`[eap]` がなければEAPを拒否する。ユーザーはPAP/CHAPと共通。

## 6. 記録

- `method` は `eap-ttls/pap`、`eap-ttls/chap`、`eap-ttls/eap-md5`。トンネル内の方式が決まる前は `eap-ttls`。
- ユーザー名はトンネル内のものを、失敗したときも記録する。外側は `anonymous` のことが多く、調査に使えないため。出すのは `include_user_name = true` のときだけ。

## 7. 制限

- PAPとCHAPには、TLSで守られた成功の通知がない。RFC 9427 §2.4は認証後にセッションチケットを送ることを勧めているが、`rustls` は送る時期を選べず、認証前に送ると危険なので送らない。
- 端末がサーバー証明書を確かめないと、偽のアクセスポイントにパスワードを渡してしまう。端末側の設定で、必ずCAとサーバー名を指定する。

## 8. テスト

- `ulna-eap`: TLS 1.2/1.3で、3方式、断片化、鍵の一致、偽のチャレンジ、不正なAVP、認証なし、Nakによる切り替え。
- 結合: `eapol_test` で3方式。成功と、パスワード違い、ハッシュのユーザー。
