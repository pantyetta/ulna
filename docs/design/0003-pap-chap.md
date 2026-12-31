# 設計書 0003: PAPとCHAP

- 日付: 2026-12-29
- 前提: [0001](0001-foundation.md) §7、[0002](0002-packet-pipeline.md)

## 1. 方式の選び方

| 要求に含まれるもの | 動作 |
|---|---|
| `EAP-Message` だけ | EAP([0006](0006-eap.md)) |
| `User-Password` だけ | PAP |
| `CHAP-Password` だけ | CHAP |
| `MS-CHAP2-Response` だけ | MS-CHAP-V2([0010](0010-ms-chap-v2.md)) |
| 2つ以上 | 拒否。`User-Password` と `CHAP-Password` の同時使用はRFC 2865 §4.1が禁止している |
| どれもない | 拒否 |

`User-Name` がなければ拒否する。名前は大文字と小文字を区別し、オクテット列として比べる。

## 2. 照合

保存しておくのは、パスワードそのもの1種類だけ。設定ファイルでは平文、DBでは暗号化した形([0014](0014-clients-in-the-database.md) §4)で持つ。CHAPとMS-CHAP-V2は、元のパスワードがないと照合できない。ハッシュの形も選べるようにしていたが、「この人だけPEAPが使えない」ということが起きるのでやめた。

- **PAP**: パスワードを復号し、保存された値と比べる。空のパスワードは常に拒否する。
- **CHAP**: `CHAP-Challenge`、なければRequest Authenticatorをチャレンジとして計算する。

比較は一定時間で行う。

ユーザーがいないときは、照合せずにすぐ拒否する。照合はマイクロ秒で終わり、DBや通信の時間の揺れより小さいので、返事の速さからユーザーの有無を知るのは難しい。

## 3. ユーザーの設定(暫定)

本来の取得元は設計書0005で決める。それまでは設定ファイルに書く。

```toml
[[users]]
name = "alice"
password = "..."
```

`CredentialStore` traitの実装の1つとし、認証の処理からは設定ファイルだと見えないようにする。

## 4. 結果の記録

結果ごとに `method`、`result`、`reason` をログ、span、メトリクス `radius.auth.duration` に残す。`reason` は決まった値だけを使う。メトリクスには `reason` を付けない。

ユーザー名は `include_user_name = true` のときだけ、ログとspanに出す。機器に返す応答には、拒否の理由を書かない。
