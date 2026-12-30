# ulnaの手引き

ulnaを**使う人**のための説明。なぜそう作ったかは [設計書](../design/) にある。

## はじめて使う

1. [まず動かす](getting-started.md): 手元のPCで認証が通るまで。10分ほど
2. [1台にまとめて入れる](one-machine.md): LXCやVMに、管理画面とDBごと。**一番楽**
   - [本番に置く](install.md): 自分で組み合わせるなら。コンテナかsystemdで動かす
3. [NASを登録する](nas.md): スイッチ、AP、VPN機器とつなぐ
4. [ユーザーと端末を登録する](users.md): パスワードの形、VLAN、MAC認証
5. [Wi-Fiと有線の802.1X](wifi.md): 証明書を用意し、端末を設定する

## 必要になったら

| したいこと | ページ |
|---|---|
| ユーザーやNASをDBで管理する | [データベース](database.md) |
| ブラウザでユーザーやNASを登録する | [管理画面](admin.md) |
| スクリプトから登録する | [管理用のAPI](api.md) |
| 誰がいつつないだかを残す | [接続の履歴](accounting.md) |
| NASとの通信を暗号化する | [RadSec](radsec.md) |
| 動いているかを見張る | [監視](monitoring.md)、[ダッシュボードの例](observability.md) |
| 何人まで使えるかを知る | [性能の目安](performance.md)、[ベンチマーク](benchmark.md) |
| **つながらない** | [困ったとき](troubleshooting.md) |

すべての設定項目は、説明付きの設定例にある: [ulna.example.toml](../../config/ulna.example.toml)、[ulna-api.example.toml](../../config/ulna-api.example.toml)、[ulna-admin.example.toml](../../config/ulna-admin.example.toml)

## 言葉

| 言葉 | 意味 |
|---|---|
| **NAS** | ulnaに問い合わせる機器。スイッチ、Wi-Fiのアクセスポイント(AP)、VPN機器。ファイル置き場のNASではない |
| **client** | 設定やAPIでのNASの呼び名。RADIUSの規格の言葉で、PCやスマートフォンのことではない |
| **共有シークレット** | NASとulnaだけが知る合言葉。NASごとに変える |
| **802.1X** | つなぐ前に認証を求める、Wi-Fiと有線LANの仕組み。Wi-Fiでは「WPA2/WPA3エンタープライズ」と呼ばれる |
| **EAP** | 802.1Xで使う認証のやり取り。EAP-TTLS、PEAP、EAP-TLSなどの方式がある |
| **Accounting** | つながった、切れた、という知らせをNASから受けること |
