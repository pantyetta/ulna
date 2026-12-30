# 本番に置く

**全部を1台(LXCやVM)に入れるなら、[`.deb` パッケージ](one-machine.md) が一番楽。** ここでは、ulnaだけを自分で置く方法を説明する。

コンテナでもsystemdでも、同じように動く。どちらでも設定は `/etc/ulna/` に置く。

## コンテナ

```bash
podman run -d --name ulna --network host -v /etc/ulna:/etc/ulna:ro ghcr.io/pantyetta/ulna:0.1.0
```

`ulna-api` と `ulna-admin` も同じ場所にある。ソースから作るなら `podman build -f packaging/container/Containerfile -t ulna .`。

- **`--network host` を付ける。** UDPのNASは送信元のアドレスで見分けるので、途中で書き換わると誰だか分からなくなる。
- コンテナはUID 65532で動く。設定、証明書、秘密鍵をこのユーザーが読めるようにする。
- Dockerでも同じ引数で動く。

## systemd

```bash
cargo build --release -p ulna-server
sudo install -m 0755 target/release/ulna /usr/local/bin/ulna
sudo install -m 0644 packaging/systemd/ulna.sysusers /etc/sysusers.d/ulna.conf
sudo install -m 0644 packaging/systemd/ulna.service /etc/systemd/system/ulna.service
sudo systemd-sysusers                                    # ユーザーulnaを作る
sudo install -d -o root -g ulna -m 0750 /etc/ulna
sudo install -o root -g ulna -m 0640 ulna.toml /etc/ulna/ulna.toml
sudo systemctl daemon-reload
sudo systemctl enable --now ulna
```

ログは `journalctl -u ulna` で見る。

## 開けるポート

使うものだけでよい。相手をNASや監視の機器に絞る。

| ポート | 用途 |
|---|---|
| 1812/udp | 認証 |
| 1813/udp | [接続の履歴](accounting.md) |
| 2083/tcp | [RadSec](radsec.md) |
| `[health] listen` に書いたもの/tcp | [監視](monitoring.md)。外に出さない |

## 一斉接続に備える

停電の後などに要求が一気に届くと、ulnaが読む前にLinuxが捨てることがある。ulnaは4MBの受信バッファを求めるが、Linuxの上限が小さければ、そこまでしか使えない。NASが多いなら確かめる。

```bash
sysctl net.core.rmem_max      # 4194304より小さければ広げる
echo 'net.core.rmem_max = 4194304' | sudo tee /etc/sysctl.d/90-ulna.conf
sudo sysctl --system          # その後、ulnaを再起動する
```

コンテナでも、ホストの側で設定する。

## 設定を変える

| | 確認 | 再読み込み |
|---|---|---|
| systemd | 自動 | `sudo systemctl reload ulna` |
| コンテナ | `podman run --rm -v /etc/ulna:/etc/ulna:ro ghcr.io/pantyetta/ulna:0.1.0 --check` | `podman kill -s HUP ulna` |

- 再読み込みで認証は止まらない。間違いがあれば、前の設定のまま動く。
- 証明書とCRLも再読み込みで替わる。**新しくしたら必ず再読み込みする。**
- 次の3つだけは再起動が要る: `telemetry.otlp_endpoint`、`server.worker_threads`、`health.listen`。変えて再読み込みすると、ログで知らせる。

## 更新する

- DBを使っていなければ、入れ替えて再起動するだけ。
- DBを使っているなら、[先にテーブルを新しくする](database.md#更新する)。

## 2台以上で動かす

RADIUSでは、NASに2台のサーバーを登録しておくのが普通の備え方。返事がなければNASがもう1台に聞く。

- サーバー同士の連携はない。同じ設定ファイルを配るか、同じ[DB](database.md)を見せる。
- **EAPの途中のやり取りは、始めたサーバーにしか分からない。** 負荷分散の装置を挟むなら、送信元のアドレスごとに振り分け先を固定し、送信元のアドレスを書き換えない。
- 接続の履歴とRadSecを使うなら、[秘密鍵をそろえる](radsec.md#2台以上で使う)。

## 守る

- 設定ファイルには共有シークレットが入る。他のユーザーから読めないようにする。`secret_file`、`url_file` で別のファイルに分けてもよい。
- RADIUS(UDP)は、パスワード以外のほとんどを暗号化せずに送る。管理用のVLANの中で使うか、[RadSec](radsec.md) にする。
