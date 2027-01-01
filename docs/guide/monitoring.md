# 監視

## 生きているか

```toml
[health]
listen = "127.0.0.1:8081"
```

| 確かめ方 | 失敗したら |
|---|---|
| `GET /live` | 再起動する |
| `GET /ready` | DBが使えないか、停止の途中。再起動では直らない。直るまで別のサーバーに振り分ける |

`/ready` は認証だけを表し、接続の履歴の不調では失敗しない。認証なしで見られるので、外に出さない。

NASやRADIUSの監視ツールからは `Status-Server` で確かめられる。準備ができていなければ返事をしない。

```bash
printf 'Message-Authenticator = 0x00\n' | radclient 192.0.2.1 status 共有シークレット
```

## ログ

標準エラー出力に出る。認証1回につき1行。

```
authentication client="switch-1" method="eap-ttls/pap" result="accept" reason="ok" vlan=10
```

`reason` の意味は [困ったとき](troubleshooting.md#拒否される) にある。

```toml
[telemetry]
log_filter = "info"           # 調べるときは "info,ulna_server=debug"
include_user_name = false     # trueでユーザー名を出す。個人情報なので、必要な間だけ
```

どちらも再読み込みで変わる。

## メトリクスとトレース

OpenTelemetryのCollectorに、OTLP(gRPC)で送る。変えたら再起動が要る。

```toml
[telemetry]
otlp_endpoint = "https://otel.example.com:4317"
```

自前のCAなら、環境変数 `SSL_CERT_FILE` で指定する。トレースでは、1回の認証が端末との往復ごと1本にまとまり、どこで時間がかかったかが分かる。大元の `radius.request` の下に往復が順に並び、`eap-ttls: tls handshake`、`eap-ttls/pap: login` のように、方式と、していることが名前になる。

| 名前の後半 | していること |
|---|---|
| `identity` | 端末が名乗り、サーバーが方式を提案した |
| `method change` | 端末が別の方式を求めた |
| `tls handshake`、`tls fragment` | 証明書のやりとり。長いものは分けて送る |
| `inner identity`、`login`、`inner confirmation` | 暗号化した中での名乗り、パスワードの確認、端末側の確認 |

結果は名前には出ない。大元か最後のspanの属性 `radius.auth.result` と、ログで見る。

### 認証が多いとき

トレースは送る前に2048個まで溜め、あふれた分は捨てる。認証は止まらないが、中身の欠けたトレースが混ざる。1秒に数百回を超えるなら、一部の認証だけを丸ごと残す。OpenTelemetryの標準の環境変数で決める。

```bash
OTEL_TRACES_SAMPLER=parentbased_traceidratio
OTEL_TRACES_SAMPLER_ARG=0.02   # 2%
```

`parentbased_` を付けると、1回の認証の往復がすべて残るか、すべて残らないかになる。メトリクスとログには効かず、すべての認証を数える。

### 何台も動かすとき

メトリクスには、どのulnaのものかを表す `service.instance.id` が付く。起動のたびに変わる。決まった名前がよければ `OTEL_RESOURCE_ATTRIBUTES=service.instance.id=radius-1` のように指定する。

### 見張るとよいもの

| メトリクス | 知らせる条件の例 | 考えられること |
|---|---|---|
| `radius.server.ready` | 0が1分続く | DBの障害 |
| `radius.auth.duration` の件数、`result = "reject"` | ふだんより急に増えた | 総当たり、証明書やパスワードの一斉の期限切れ |
| 同、`result = "abandoned"` | 増えた | 端末がサーバーの証明書を信用していない |
| `radius.auth.duration` の95パーセンタイル | 1秒を超える | DBが遅い、CPU不足 |
| `radius.server.discards`(`reason` 別) | 増え続ける | [理由の一覧](troubleshooting.md#返事が来ない) |
| `radius.accounting.ready` | 0が続く | 履歴を書けない |
| `radius.config.reloads`、`result = "failure"` | 1回でも | 設定の間違い。古い設定で動いている |
| `radius.clients.checked`(1970年からの秒) | 3分より前 | DBのNASの一覧を読めない。古い一覧で動いている |
| `radius.certificate.expiry`(1970年からの秒) | 残りが14日を切る | EAPかRadSecの証明書、CRLの期限切れ。過ぎると誰もログインできない |
| `db.client.connection.count`、`state = "used"` | `db.client.connection.max` に近いまま | DBが遅い、`max_connections` が少ない |

認証の数は2つに分けて数える。「どのNASで」増えたかは `radius.auth.results`(NAS、結果)、「なぜ」増えたかは `radius.auth.reasons`(方式、結果、理由)で見る。あるNASの理由は、ログで数える。

```
service.name:ulna authentication client:"switch-1" result:reject | stats by (reason) count()
```

`radius.accounting.sessions` は、NASごとの接続中の数。どのサーバーも同じ値を出すので、足さずに最大値で見る。`Stop` を送らずに消えたNASの分は残り続ける。

ほかに、`radius.server.requests`、`radius.server.request.duration`、`radius.server.duplicates`(再送)、`radius.server.inflight`(処理中)、`radius.eap.sessions`、`radius.radsec.connections`、`radius.radsec.handshakes`、`radius.accounting.records`、`radius.clients.count`(DBから読んだNASの数)、`db.client.operation.duration`、`process.cpu.time`、`process.memory.usage`、`process.uptime` がある。`ulna-api` は `http.server.request.duration` と、`db.client.operation.duration`、`process.*` を送る。

収集先では、名前の `.` が `_` に変わることがある。**`ulna-api` の証明書の期限はメトリクスにない**ので、別に見張る。
