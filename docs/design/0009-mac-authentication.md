# 設計書 0009: MAC認証とEAP-MD5

- 日付: 2026-12-29
- 前提: [0003](0003-pap-chap.md)、[0006](0006-eap.md)
- 対象: RFC 3748 §5.4(MD5-Challenge)、RFC 3580 §3.21(Calling-Station-Id)。MAC認証そのものに標準はない

## 1. MAC認証とは

802.1Xに対応しないプリンターなどのために、スイッチがMACアドレスをIDとパスワードにして問い合わせる。送り方は機器により、PAP、CHAP、EAP-MD5のどれか。

**MACアドレスは秘密ではなく、偽装もできる。** 分かるのは「登録した番号を名乗っている」ことだけ。

## 2. ユーザーと分ける

MACアドレスを普通のユーザーとして登録すると、それを知る人がIDとパスワードとして入力し、PEAPなどでも入れてしまう。そこで登録場所も照合も分ける。

```toml
[[clients]]
name = "switch-1"
address = "192.0.2.10"
secret = "..."
mac_authentication = true   # 既定はfalse

[[devices]]
mac = "00:11:22:aa:bb:cc"
```

次をすべて満たすときだけ受け入れる。

1. `mac_authentication = true` の機器からの要求である
2. `User-Name` がMACアドレスの形をしていて、`[[devices]]` にある
3. `Calling-Station-Id` が同じMACアドレスである。スイッチが見た端末の番号なので、手で入力されたMACアドレスを防げる。なければ拒否する
4. パスワードが、送られてきた `User-Name` と同じ文字列である

1の機器でMACアドレスの形の名前が来たら、必ずMAC認証として扱い、`[[users]]` は見ない。`[[devices]]` は、トンネルの中の認証からは見えない。

表記は、`00:11:22:aa:bb:cc`、`00-11-22-AA-BB-CC`、`0011.22aa.bbcc`、`001122aabbcc` を同じものとみなす。区切りは `:`、`-`、`.` で、位置は問わない。

## 3. EAP-MD5

トンネルのないMD5-Challenge。

- MAC認証では、`[eap]` の設定がなくても使える。提案するのはEAP-MD5だけ。
- 普通のユーザーには、`methods` に `"md5"` を書いたときだけ使う。平文のパスワードが要る。
- サーバーを確かめられず、盗み見た応答からパスワードを総当たりできる。起動時に警告する。
- 鍵を作らないので、`MS-MPPE-*-Key` は送らない。暗号化に鍵が要るWi-Fiでは使えず、有線専用となる。

## 4. 分担

```
ulna-auth  mac.rs                  MACアドレスの読み取り
           device.rs               登録された端末と、その照合
ulna-eap   md5_challenge.rs        チャレンジの作成と応答の読み取り。トンネルの内外で使う
           method/eap_md5.rs       トンネルの外での進め方
```

MAC認証かどうかはRADIUSの属性と設定で決まるので、`ulna-server` が判断する。`ulna-eap` はMAC認証を知らない。

## 5. 記録

`method` は `mac/pap`、`mac/chap`、`mac/eap-md5`。普通のユーザーのEAP-MD5は `eap-md5`。理由に `unknown_device` と `mac_mismatch`(Calling-Station-Idがないか、違う)を加える。

MACアドレスは個人情報になり得るので、ユーザー名と同じく `include_user_name = true` のときだけ出す。

## 6. 行わないこと

- 全端末に共通の固定パスワードを送るスイッチへの対応
- VLANの割り当て。MAC認証の端末をつなぐ先は、当面スイッチ側で絞る

## 7. テスト

- 表記の違い、条件を1つずつ外した拒否、トンネルの中や許可していない機器からは使えないこと。
- 結合: `radclient` でPAPとCHAP、`eapol_test` でEAP-MD5。
