# 設計書 0010: トンネルなしのMS-CHAP-V2

- 日付: 2026-12-29
- 前提: [0003](0003-pap-chap.md)、[0008](0008-peap.md)
- 対象: RFC 2548 §2.1.2、§2.1.5、§2.3、§2.4、RFC 2759、RFC 3079

## 1. 使いどころ

VPN機器(PPTP、L2TP、SSTPなど)が、端末から受け取ったMS-CHAP-V2の応答をそのまま送ってくる場合に使う。照合と鍵の計算は0008で作ったものを使い、ここではRADIUSの属性との変換だけを加える。

有効にする設定は設けない。PAPやCHAPと同じく、送るかどうかは機器の設定で決まる。

## 2. 要求

| 属性 | 内容 |
|---|---|
| `MS-CHAP-Challenge` (311/11) | 機器が作ったチャレンジ。16オクテットでなければ拒否 |
| `MS-CHAP2-Response` (311/25) | Ident、Flags、Peer-Challenge、Reserved、Responseの計50オクテット |

- 平文かNTハッシュが要る。Argon2のユーザーは拒否する(`incompatible_password`)。
- `User-Password`、`CHAP-Password`、`EAP-Message` と一緒に来たら拒否する。
- `MS-CHAP-Response` (311/1)は古いMS-CHAP-V1で、対応しない。原因が分かるよう、`method=mschap`、`unsupported_method` と記録する。
- 1つのVendor-Specificに複数の属性が入っていても読む(RFC 2865 §5.26)。

## 3. 応答

| 結果 | 属性 |
|---|---|
| Accept | `MS-CHAP2-Success`: サーバーがパスワードを知っている証明 |
| | `MS-MPPE-Send-Key`、`MS-MPPE-Recv-Key`: 128ビットの鍵 |
| | `MS-MPPE-Encryption-Policy` = 1(許可)、`MS-MPPE-Encryption-Types` = 4(128ビットだけ) |
| Reject | `MS-CHAP-Error`: `E=691 R=0 C=<乱数> V=3 M=Authentication failed` |

40ビットの鍵は弱いので許可しない。暗号化を必須にするかは機器が決める。

拒否の内容は、ユーザーがいなくてもパスワード違いでも同じにする。

## 4. 弱点

**応答は暗号化されずにRADIUSのパケットに載る。** 機器とulnaの間を盗み見た人は、応答からNTハッシュを確実に割り出せる(DESの56ビットの総当たり)。間の通信は、専用の管理ネットワークやIPsecで守る。機器が対応していれば、PEAPやEAP-TLSを使うほうがよい。

## 5. 分担

```
ulna-proto  vendor.rs               Vendor-Specificの読み書き
            mppe.rs                 鍵の暗号化。EAPの鍵(32オクテット)と共用
ulna-auth   password/request.rs     どの方式かの判定
            password/ms_chap.rs     RFC 2548の属性の読み書き
            password/mschapv2.rs    照合と鍵の計算(既存)
```

## 6. 行わないこと

- パスワードの変更(`MS-CHAP2-CPW`)
- MS-CHAP-V1
- MAC認証での利用
