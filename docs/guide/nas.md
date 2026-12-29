# NASを登録する

NASは、ulnaに問い合わせるスイッチ、AP、VPN機器のこと。登録していない機器には返事をしない。

## ulnaの側

```toml
[[clients]]
name = "switch-1"             # ログに出る名前。自由に決める
address = "192.0.2.10"        # 192.0.2.0/24 のような範囲でもよい
secret = "..."                # この機器との合言葉
```

共有シークレットは機器ごとに変え、長い乱数にする。16文字より短いと警告が出る。

```bash
openssl rand -hex 24
```

合う設定が2つ以上あれば、範囲の最も狭いものを使う。APを何台も置くなら範囲で1つにまとめられるが、シークレットは共通になる。

## NASの側

画面の言葉はメーカーで違うが、入れるものは同じ。

| 項目 | 値 |
|---|---|
| RADIUSサーバー(認証) | ulnaのアドレス、ポート `1812` |
| 共有シークレット(Shared Secret、Key) | `secret` と同じ文字列 |
| Accountingサーバー | [履歴](accounting.md) を残すなら、ulnaのアドレス、ポート `1813` |
| Message-Authenticator | 選べるなら有効 |
| 送信元のアドレス(Source Interface) | `address` に書いたもの |

返事を待つ時間は3〜5秒がよい。短すぎると、処理中に別のサーバーへ移ってしまう。

### Message-Authenticatorを送らない古い機器

ulnaは、返事の偽造(Blast-RADIUS)を防ぐため、`Message-Authenticator` のない要求を捨てる。まず機器の更新と設定を確かめる。どうしても送れない機器だけ、`require_message_authenticator = false` を足す。EAPでは、この設定によらず必ず要る。

## MAC認証を使うスイッチ

プリンターなど、802.1Xに対応しない端末をMACアドレスで通すなら、スイッチの側に `mac_authentication = true` を足し、[端末を登録する](users.md#mac認証の端末)。

## つながったか確かめる

NASの画面に接続テストがあれば使う。なければ端末を1台つなぎ、ulnaのログを見る。

- `authentication client="switch-1"` が出れば、通信はできている。
- 何も出なければ、[返事が来ないとき](troubleshooting.md#返事が来ない) を見る。

## ほかの方法

- 台数が多い、変更が多い: [DBに置く](database.md#nasをdbに置く)。再読み込みなしで反映される。
- アドレスが変わる、管理用のネットワークの外にある: [RadSec](radsec.md)。証明書で見分ける。
