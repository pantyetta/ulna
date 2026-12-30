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

- **PAP**: パスワードを復号し、保存された値と比べる。Argon2のハッシュか平文に対応する。空のパスワードは常に拒否する。
- **CHAP**: `CHAP-Challenge`、なければRequest Authenticatorをチャレンジとして計算する。平文が必要で、ハッシュしかなければ拒否する(RFC 2865 §2.2のMUST)。

比較は一定時間で行う。

### ハッシュ計算の負荷
Argon2は1回で約19MiBのメモリと数十ミリ秒のCPUを使う。通信処理を止めないよう専用スレッドで行い、同時実行数はCPU数までとする。

このメモリは `password/workspace.rs` で管理する。計算が続く間は使い回し、動いている計算がなくなったらOSに返す。OSから取り直すと1回の計算が約3割長くなり、標準の管理(glibc)に任せるとスレッドごとに抱えたままになるため。

### ユーザーの存在を隠す
ユーザーがいないときも、ダミーのハッシュで同じ計算を行う。ハッシュのユーザーが1人もいなければ行わない。平文のユーザーが混ざっている場合、その拒否だけは速く返る。避けるには全員をハッシュにする。

## 3. ユーザーの設定(暫定)

本来の取得元は設計書0005で決める。それまでは設定ファイルに書く。

```toml
[[users]]
name = "alice"
password_hash = "$argon2id$v=19$..."   # ulna hash-password で作る

[[users]]
name = "legacy-router"
password = "..."                       # CHAPに必要な場合だけ
```

`CredentialStore` traitの実装の1つとし、認証の処理からは設定ファイルだと見えないようにする。

## 4. 結果の記録

結果ごとに `method`、`result`、`reason` をログ、span、メトリクス `radius.auth.duration` に残す。`reason` は決まった値だけを使う。メトリクスには `reason` を付けない。

ユーザー名は `include_user_name = true` のときだけ、ログとspanに出す。機器に返す応答には、拒否の理由を書かない。
