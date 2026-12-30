# ようすを見る

ulna、ulna-api、ulna-adminは、メトリクス、ログ、トレースをOpenTelemetry(OTLP)で送る。受ける側は何でもよい。ここでは [Vector](https://vector.dev/) と [VictoriaMetrics](https://docs.victoriametrics.com/) の仲間で受けて、[Grafana](https://grafana.com/oss/grafana/) で見る。GrafanaだけがAGPL-3.0で、ほかはApache-2.0かMPL-2.0。手を加えずに社内で使うだけなら、AGPLがulnaに影響することはない。

```
ulna       ┐            ┌→ VictoriaMetrics(メトリクス) ┐
ulna-api   ├→ Vector ──┼→ VictoriaLogs(ログ)          ├→ Grafana → ブラウザ
ulna-admin ┘            └→ VictoriaTraces(トレース)    ┘
```

`scripts/demo.sh start` で、全部つながったものが手元で動く。`scripts/demo.sh links` が次の画面のアドレスを出す。

ダッシュボードは、見る場面ごとに5枚ある。上のボタンで、見ている期間のまま行き来できる。

| ダッシュボード | 答える疑問 | 主な中身 |
|---|---|---|
| 1. Overview | 今、全部正常か | 認証と履歴の状態、証明書の残り、許可と拒否、全サービスの警告とエラー |
| 2. Authentication | なぜログインできないのか | 理由、NAS、方式ごとの成功率。時間の内訳。認証1回ごとのログとトレース。NASと方式で絞れる |
| 3. NAS and accounting | どの機器がおかしいか。誰がつながっているか | NASごとの最後の要求、再送、捨てた要求、接続中の数。RadSec |
| 4. Servers | 遅い原因はCPU、DB、順番待ちのどれか | サーバーの一覧、CPU、メモリ、パスワード計算の待ち、DBの時間と接続数、証明書とCRLの期限 |
| 5. Management | 管理画面は正常か。誰が何をしたか | 管理者の操作とログイン、失敗した要求、遅い経路 |

Overviewの数字を押すと、くわしいダッシュボードに移る。各パネルの「i」に、読み方と、悪いときに疑うところが書いてある。

「ログインできない」と言われたら、Authenticationの「Log shows」を refused にして理由を見る。行の「Trace ID」を押すと、どこに時間がかかったかが出る。トレースの「Related logs」でログに戻れる。

認証のトレースは、大元が `radius.request`。開くと、`eap-ttls: tls handshake` や `eap-ttls/pap: login` のように、したことが順に並ぶ。許可か拒否かは「Log」で見る。

トレースの1本1本の棒(span)のうち、時間がかかりやすいもの:

| 名前 | 長いとき |
|---|---|
| `SELECT ulna_users` などSQLの名前 | DBが遅い |
| `password.wait` | パスワードの計算の順番待ち。待ったときだけ出る。CPUか台数を増やす |
| `password.verify` | パスワード(argon2)の計算。わざと重くしてあるので、数十msはふつう |
| `tls.handshake` | EAPの証明書の計算。CPUが足りない |

ダッシュボードはファイル(`config/observability/grafana/provisioning/dashboards/`)にある。画面で直したものは「Export」でJSONを取り出し、ファイルに書く。

くわしく調べるときは、VictoriaLogsなど、それぞれの画面を使う。

よく使うログの探し方(`service.name:ulna` に足す):

| | |
|---|---|
| 拒否だけ | `result:reject` |
| 理由ごとの数 | `result:reject \| stats by (client, reason) count()` |
| あるNASだけ | `client:"switch-1"` |

## 本番で使う

[設定の例](../../config/observability/) は、1台のPCの中だけで動かすためのもの。別のホストに置くなら、次を足す。

- **通信をTLSにする。** Vectorの `grpc` に `tls` を設定し、ulnaの側は `otlp_endpoint = "https://..."` にする。
- **見られる人を絞る。** VictoriaMetricsの仲間は、そのままではパスワードなしで誰でも読める。外に出さず、vmauthなどを前に置く。
- **残す期間を決める。** `-retentionPeriod`。ulna-adminのログには、管理者の名前とIPアドレス、操作した相手のユーザー名が入る。ulnaのログにユーザー名が入るのは、`include_user_name = true` のときだけ。
- **Grafanaのログインを使う。** デモは、このPCからしか届かないので、ログインなしで全員を管理者にしている(`GF_AUTH_ANONYMOUS_*`)。本番ではこの設定を外す。付けたままだと、届く人は誰でも3つのDBを読める。
- **Grafanaのプラグインを入れておく。** VictoriaLogs用の `victoriametrics-logs-datasource` を、デモでは起動のたびにインターネットから取る。外に出られないところでは、プラグインを入れたイメージを作っておく。
- メトリクスを送る間隔は、デモでは10秒、何も指定しなければ60秒。60秒のままなら、データソース「Metrics」の `timeInterval` も `60s` にする。
- ダッシュボードはVictoriaMetricsだけの関数(`increase_pure` など)を使う。サーバーの起動後に初めて起きた失敗も数えるため。代わりに、メトリクスが数分以上届かなかった後は、再開したところに実際より大きな山が出ることがある。
- VictoriaMetricsには `-opentelemetry.usePrometheusNaming` を付ける。ダッシュボードはこの名前(`radius_auth_duration_seconds` など)を使う。
- 止まっても、認証には影響しない。その間のテレメトリは失われる。

何を見張るとよいかは、ulnaの `docs/guide/monitoring.md` にある。
