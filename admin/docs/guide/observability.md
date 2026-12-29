# ようすを見る

ulna、ulna-api、ulna-adminは、メトリクス、ログ、トレースをOpenTelemetry(OTLP)で送る。受ける側は何でもよい。ここでは [Vector](https://vector.dev/) と [VictoriaMetrics](https://docs.victoriametrics.com/) の仲間で受けて、[Perses](https://perses.dev/) で見る。どれもApache-2.0かMPL-2.0。

```
ulna       ┐            ┌→ VictoriaMetrics(メトリクス) ┐
ulna-api   ├→ Vector ──┼→ VictoriaLogs(ログ)          ├→ Perses → ブラウザ
ulna-admin ┘            └→ VictoriaTraces(トレース)    ┘
```

`scripts/demo.sh start` で、全部つながったものが手元で動く。`scripts/demo.sh links` が次の画面のアドレスを出す。

ふだんはダッシュボード「ulna」だけ見ればよい。

| 段 | 見るもの |
|---|---|
| Now | 認証と履歴が使えるか。許可と拒否の数 |
| Authentication、Breakdown | 結果、時間、方式、NAS、捨てた要求 |
| Logs | 認証1回につき1行。管理者の操作。行を開くとすべての項目が出る |
| Traces | 名前を押すと、どこに時間がかかったかが見える。画面の操作からulna-apiまで1本 |

認証のトレースは、大元が `radius.request`。開くと、`eap-ttls: tls handshake` や `eap-ttls/pap: login` のように、したことが順に並ぶ。許可か拒否かは「Authentication log」で見る。

トレースの1本1本の棒(span)のうち、時間がかかりやすいもの:

| 名前 | 長いとき |
|---|---|
| `SELECT ulna_users` などSQLの名前 | DBが遅い |
| `password.wait` | パスワードの計算の順番待ち。待ったときだけ出る。CPUか台数を増やす |
| `password.verify` | パスワード(argon2)の計算。わざと重くしてあるので、数十msはふつう |
| `tls.handshake` | EAPの証明書の計算。CPUが足りない |

ログの `trace_id` を、ダッシュボード「One trace」の「Trace ID」に入れると、その認証のトレースが出る。

ダッシュボードはファイル(`config/observability/perses/provisioning/`)にある。画面でも直せるが、起動のたびと1時間ごとにファイルの内容に戻る。残すには、画面の `{}` から取り出してファイルに書く。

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
- **Persesにログインを付ける。** 設定の `security.enable_auth` と `encryption_key`。付けないと、届く人は誰でも3つのDBを読める。
- VictoriaMetricsには `-opentelemetry.usePrometheusNaming` を付ける。ダッシュボードはこの名前(`radius_auth_duration_seconds` など)を使う。
- 止まっても、認証には影響しない。その間のテレメトリは失われる。

何を見張るとよいかは、ulnaの `docs/guide/monitoring.md` にある。
