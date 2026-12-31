# 1台にまとめて入れる

RADIUSサーバー ulna と管理画面 ulna-admin を、1台のDebian 13(LXC、VM、実機)にまとめて入れる `.deb` パッケージ。

```
NAS ──1812,1813/udp──→ ulna ─────┐
ブラウザ ──8443/tcp──→ ulna-admin → ulna-api → PostgreSQL     全部この1台の中
```

DB、証明書、サービス間のトークンは、入れるときに自動で作られる。監視は含まない。

## 入れる

1. Debian 13のLXCを作る。メモリは1GB以上、非特権でよい。**Proxmoxでは「Nesting」を有効にし**(`--features nesting=1`)、IPアドレスは固定にする。
2. パッケージをLXCに置いて、中で実行する。

   ```bash
   apt update && apt install ./ulna_0.1.0_amd64.deb
   ulna-setup status                              # 管理画面のアドレスが出る
   cat /var/lib/ulna-setup/initial-password       # 初期パスワード。ユーザー名はadmin
   ```

3. ブラウザで管理画面を開いてログインし、左下の「パスワード変更」でパスワードを変える。変えたら `initial-password` は消してよい。
4. NASとユーザーを登録する。数秒で使える。

初期パスワードは、入れるたびに乱数で作る。ほかの管理者は `ulna-setup administrator 名前` で足す。

証明書は自動で作った自前のCAのものなので、ブラウザは初回に警告を出す。`ulna-setup ca` で出る証明書をPCに登録すると消える。

### 名前で開く

```bash
ulna-setup name radius.example.com    # 証明書も、この名前で作り直す
```

**端末に設定を配る前に決める。** Wi-Fiの端末も、この名前でサーバーを見分ける(IPアドレスのままなら、LXCのホスト名)。IPアドレスが変わったときも、このコマンドで直す。

### Wi-Fi

EAP-TTLSとPEAPは、はじめから使える。端末には `ulna-setup ca` のCA証明書と、上のサーバー名を設定する。

## 変える

| | 設定 | 反映 |
|---|---|---|
| RADIUS | `/etc/ulna/ulna.toml` | `systemctl reload ulna` |
| 管理用のAPI | `/etc/ulna-api/ulna-api.toml` | `systemctl restart ulna-api` |
| 管理画面 | `/etc/ulna-admin/ulna-admin.toml` | `systemctl restart ulna-admin` |

- 書ける項目は `/usr/share/doc/ulna/*.example.toml`。更新しても、設定は書き換えない。
- **接続の履歴は180日で消える。** 個人情報なので、必要な長さに変える(`keep_days`)。
- **自分の証明書を使う:** `/etc/ulna/eap.pem` と `eap.key`、`/etc/ulna-admin/admin.pem` と `admin.key` を置き換える。自前のCAのものは切れる30日前までに自動で更新し、置き換えたものには触らない。
- **監視につなぐ:** 3つの設定の `otlp_endpoint` に、OpenTelemetryの受け口を書き、`systemctl restart ulna ulna-api ulna-admin`。ダッシュボードの例は[`config/observability/`](../../config/observability/) にある。
- **一斉接続に備える:** `net.core.rmem_max` をLXCの**ホスト側**で4194304にする。

ログは `journalctl -u ulna -u ulna-api -u ulna-admin -u ulna-setup`。

## 更新する

```bash
apt install ./ulna_新しい版_amd64.deb
```

テーブルも自動で新しくなる。その前に、DBを `/var/backups/ulna/` に書き出す(新しい3つまで残す)。更新の間、数秒だけ認証が止まる。

## バックアップ

**LXCを丸ごと取る**(Proxmoxの「Backup」)。DBだけでは足りない。`/etc/ulna/secrets/database-key` がないとNASの共有シークレットとユーザーのパスワードを読めず、`/var/lib/ulna-setup/ca.key` がないと端末に入れたCAを作り直すことになる。どれも秘密なので、保存先も守る。

## 消す

`apt remove ulna`。`purge` でも、DB、設定、CA、書き出したDBは残る。入れ直せば元のまま動く。

## 1台で足りなくなったら

LXCが止まると認証も止まる。止められないなら、ulnaだけのサーバーを増やし、DBも冗長にする([本番に置く](install.md))。このパッケージは1台用。

## 開発

```bash
mise run deb         # target/ulna_*.deb。版は packaging/deb/VERSION に書く。配るたびに上げる
mise run test-deb    # コンテナの中で、導入、認証、再起動、更新、削除まで試す
```

`packaging/deb/root/` がパッケージの中身で、`usr/sbin/ulna-setup` が準備をする。こうした理由は [設計書0021](../design/0021-one-machine.md)。
