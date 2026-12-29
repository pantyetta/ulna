# ユーザーと端末を登録する

小さく使うなら設定ファイル、人数が多ければ [DB](database.md) に置く。両方にいれば設定ファイルを優先する。DBが落ちても使いたい管理者を、ファイルに置くとよい。

## パスワードの形を選ぶ

保存する形によって、使える認証が変わる。

| 書く項目 | 作り方 | 使える認証 | 盗まれたら |
|---|---|---|---|
| `password_hash` **推奨** | `ulna hash-password` | PAP、EAP-TTLSのPAP | すぐには使えない |
| `nt_hash` | `ulna hash-password --nt` | 上に加え、PEAP、MS-CHAP-V2 | **そのままログインに使われる** |
| `password`(平文) | そのまま書く | すべて。CHAPとEAP-MD5にはこれが要る | そのまま使われる |

迷ったら `password_hash` にし、Wi-Fiは [EAP-TTLS/PAP](wifi.md) で使う。PEAPしか使えない端末がある人だけ `nt_hash` にする。

```toml
[[users]]
name = "alice"
password_hash = "$argon2id$..."
vlan = 10
```

ユーザー名は、大文字と小文字を区別する。

## VLANを割り当てる

`vlan` に1から4094の番号を書くと、認証したときにNASへ伝える。書かなければ、NASの既定のVLANになる。

- NASの側でも、RADIUSからのVLANの割り当てを有効にし、そのVLANを作っておく。
- EAP-TTLSとPEAPでは、トンネルの中で認証したユーザーのVLANになる。
- **EAP-TLSには割り当てられない。** 証明書だけで認証し、ユーザーを見ないため。

## MAC認証の端末

パスワードを入れられないプリンターなどを、MACアドレスで通す。

```toml
[[clients]]
name = "switch-1"
address = "192.0.2.10"
secret = "..."
mac_authentication = true     # このスイッチからのMAC認証を受ける

[[devices]]
mac = "00:11:22:aa:bb:cc"     # 00-11-22-AA-BB-CC などでもよい
vlan = 30
```

**MACアドレスは秘密ではなく、簡単にまねできる。** 端末用のVLANに分け、必要な相手とだけ通信させる。

## 止める

`[[users]]` から消して再読み込みする。DBなら行を消すだけでよい。**すでにつながっている端末は切れない。** すぐに切るには、NASの側で切断する。
