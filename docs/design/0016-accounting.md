# 設計書 0016: Accounting

- 日付: 2026-12-29
- 前提: [0002](0002-packet-pipeline.md)、[0005](0005-user-store.md)、[0014](0014-clients-in-the-database.md)、[0015](0015-api.md)
- 対象: RFC 2866、RFC 2869 §2.1、§5.1、§5.2、RFC 5080 §2.3、RFC 5997 §3

## 1. 決めたこと

NASが送る「つながった」「途中経過」「切れた」を受け取り、**1接続を1行**としてPostgreSQLに書く。

- **保存できたときだけ応答する**(RFC 2866のMUST)。DBが落ちていれば黙り、NASが再送するか別のサーバーに送る。サーバー内にためないので、サーバーが落ちても「応答したのに記録がない」ことは起きない。
- **認証を巻き込まない。** ポート、同時処理数、DBの接続を認証と分ける。記録が詰まっても認証は続く。
- `[accounting]` がなければ待ち受けず、表にも触れない。

## 2. 使い方

```toml
[accounting]
listen = ["0.0.0.0:1813"]
keep_days = 180           # 必須。終わってから消すまでの日数
# interim_interval = 600   # 途中経過を送る間隔(秒)をNASに頼む。60以上。Access-Acceptに入れる
# max_inflight = 1024
# max_connections = 5
```

`[database]` が要る。NASは認証と同じ `[[clients]]`、`ulna_clients` で見分ける。ulnaのDBユーザーには、この表にだけ書き込みと削除を許す。

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_sessions TO ulna;
```

## 3. 表 `ulna_sessions`

| 列 | 内容 |
|---|---|
| `id` | 通し番号 |
| `client`、`nas` | どのNASか。設定上の名前と、NASが名乗った `NAS-Identifier` かアドレス |
| `session_id`、`multi_session_id` | NASが付けた番号 |
| `user_name` | 誰か(§5) |
| `calling_station`、`called_station` | 端末のMACアドレスと、接続先。MACは `00:11:22:aa:bb:cc` の形にそろえる |
| `nas_port`、`framed_ip` | ポートと、端末のIPアドレス |
| `started_at`、`updated_at`、`stopped_at` | 始まり、最後の知らせ、終わり。使用中なら `stopped_at` はNULL |
| `duration_seconds` | NASが数えた接続時間 |
| `input_octets`、`output_octets`、`input_packets`、`output_packets` | NASから見た向き。inputは端末からの送信 |
| `terminate_cause` | 終わった理由。`user_request` など |

量は32ビットの `Octets` と `Gigawords` を合わせた値。

## 4. 同じ接続かどうか

再送では `Acct-Delay-Time` が変わり、パケットは別物になる。順番も入れ替わる。NASが再起動すると `Acct-Session-Id` が使い回されることもある。そこで、同じ `client`、`nas`、`session_id` の行のうち、**始まった時刻が5分以内で一致するもの**を同じ接続とみなす。

- 出来事の時刻 = DBの現在時刻 − `Acct-Delay-Time`。`Event-Timestamp` は、時計の狂ったNASがあるので使わない。
- 始まった時刻 = 出来事の時刻 − `Acct-Session-Time`。
- 開始の知らせが失われても、途中経過や終了から行を作る。
- 終了から30秒以内に届いた開始は、応答が失われて再送されたものとみなす。
- 量と時間は大きいほうを残す。遅れて届いた途中経過で減らない。
- 同じNASの同じ番号は、DBのロックで1つずつ処理する。複数のサーバーに分かれて届いてもよい。

NASの起動と停止(`Accounting-On`、`Off`)が届いたら、そのNASの使用中の接続を、最後の知らせの時刻で終わったことにする(`terminate_cause` は `lost`)。その後に途中経過が届いたら、使用中に戻す。

NASが黙って消えると、接続は使用中のまま残る。`updated_at` で見分ける。

## 5. 誰の接続か

PEAPとEAP-TTLSでは、NASが知っているのは外側の名前だけで、多くは `anonymous`。このままでは履歴から人が分からない。

認証を許可するとき、中の名前を暗号化して `Class` 属性に入れる。NASはこれをそのままAccountingに付けて返す(RFC 2865 §5.25)。ulnaは復号して `user_name` に書く。

- 鍵は、そのNASの共有シークレットから作る(HMAC-SHA256)。どのサーバーでも復号でき、設定は増えない。方式はAES-256-GCM。
- RadSecでは共有シークレットが公開の値なので、代わりにサーバーの秘密鍵から作る。別の秘密鍵を持つサーバーや、鍵を替えた後では復号できない([0018](0018-radsec.md) §3)。
- 途中で盗み見ても中の名前は分からない。NAS自身は復号できるが、もともと信頼している相手である。
- `Class` を返さないNASでは、NASが送る名前を書く。鍵が変わって復号できなければ、先に書いた名前を残し、なければNASが送る名前を書く。

## 6. 古い記録を消す

履歴は個人情報で、増え続ける。終わってから(使用中のままなら最後の知らせから)`keep_days` を過ぎた行を、ulnaが起動時と1時間ごとに、少しずつ消す。

- **既定値はない。** 書かなければ起動しない。目的によって正しい日数が違い、決めないまま残り続けるのを防ぐため(0017)。
- 複数のサーバーが同時に消しても、ぶつからない。失敗したらエラーを出し、5分後にやり直す。
- `[accounting]` を外すと自動の削除も止まる。残った履歴は `ulna database prune-sessions --days 180 --url-file admin-url` で消す。

## 7. 異常時

Message-Authenticatorは確かめない。RFC 2866にはなく、なくても受け取る以上、偽造する側は付けなければ済むため。

| 起きたこと | 動作 |
|---|---|
| DBに書けない | 応答しない。`accounting_failed` を数える |
| Request Authenticatorが違う | 捨てる(RFC 5080 §2.3.3) |
| `Acct-Status-Type` か `Acct-Session-Id` がない | 捨てる。`invalid_accounting` |
| 知らない種類(トンネル用の9〜14など) | 捨てる。記録しないのに応答してはならないため。`unsupported_accounting_status` |
| `NAS-IP-Address` も `NAS-Identifier` もない | NASの違反だが、記録は残す |

Accountingのポートの `Status-Server` には、この表に書ける状態のときだけ応答する。`/ready` は認証だけを表し、Accountingの不調では失敗にしない。

## 8. APIから見る

`GET /v1/sessions`(新しい順。`user`、`mac`、`client`、`active` で絞れる)と `GET /v1/sessions/{id}`。内容の変更はできない。

`DELETE /v1/sessions?user=alice`(または `?mac=...`)で、その人や端末の履歴をまとめて消せる。使用中の接続は、次の知らせが来ると行が作り直されるので、先に接続を切る。

APIのDBユーザーには `SELECT, DELETE` を足す。足さなければ、これらだけが503になる。

## 9. 分担

```
ulna-proto     accounting.rs            Request Authenticatorの検証
ulna-auth      accounting.rs            属性から記録への変換
ulna-database  accounting.rs            同じ接続かどうかの判断。DBの種類によらない
               postgresql/accounting.rs そのSQL
ulna-server    pipeline/authentication.rs、pipeline/accounting.rs
                                        共通の入口から分かれた、それぞれの処理
               retention.rs             古い記録の削除
               class.rs                 中の名前の暗号化と復号
```

## 10. 計測

`radius.accounting.records`(client、status)と `radius.accounting.ready`(書ける状態なら1)を加える。1パケットを1つの `radius.request` spanとし、DBの時間を子に出す。ユーザー名と `Acct-Session-Id`(MACアドレスを含む機種がある)は `include_user_name = true` のときだけ付ける。

## 11. テスト

`radclient` と本物のPostgreSQLで、開始から終了まで、再送、順番の入れ替わり、番号の使い回し、NASの再起動、DBが落ちたときに応答しないこと、書き込み権限がこの表だけでよいこと。`eapol_test` が受け取った `Class` を返し、中の名前が記録されること。
