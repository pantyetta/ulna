# 困ったとき

まずログを見る。`journalctl -u ulna`、または `podman logs ulna`。

| ログ | 見る場所 |
|---|---|
| 認証の行に `result="reject"` | [拒否される](#拒否される) |
| 何も出ない | [返事が来ない](#返事が来ない) |
| `authentication abandoned` | [途中で止まる](#途中で止まる) |
| `accept` なのに使えない | [認証は通るのに使えない](#認証は通るのに使えない) |

調べる間だけ、ログを詳しくするとよい。再読み込みで効く。

```toml
[telemetry]
log_filter = "info,ulna_server=debug"   # 捨てたパケットを省かずに出す
include_user_name = true                # ユーザー名も出す。終わったら戻す
```

## 返事が来ない

ulnaは、信用できない相手や、判断できないときには**黙る**。捨てた理由は、ログの警告とメトリクス `radius.server.discards` に出る。

```
WARN discarded a packet from an unknown client peer=192.0.2.10 reason="unknown_client" omitted=0
WARN discarded a packet client="switch-1" reason="invalid_message_authenticator" omitted=12
```

同じ警告は5分に1回だけ。`omitted` は、前の警告から省いた数。全部見るには `debug` にする。

| `reason` | 原因と直し方 |
|---|---|
| (理由も出ない) | 届いていない。ファイアウォール、ポート、`server.listen` を確かめる。`sudo tcpdump -ni any udp port 1812` で見る。混んだときだけなら、`nstat -az UdpRcvbufErrors` が増えていないかを見て、[受信バッファ](install.md#一斉接続に備える) を広げる |
| `unknown_client` | 送信元が `[[clients]]` にない。`peer=` のアドレスを登録する。NATやコンテナのネットワークで書き換わっていないかも見る |
| `invalid_message_authenticator` | **共有シークレットが違う** |
| `missing_message_authenticator` | 古いNAS。[対処](nas.md#message-authenticatorを送らない古い機器) |
| `user_store_failed`、`not_ready` | DBにつながらない。すぐ上のエラーか `database not ready` を見る |
| `overloaded` | 処理が追いつかない。DBの遅さを疑う。上限は `server.max_inflight` |
| `invalid_request_authenticator` | 履歴の側で、共有シークレットが違う |
| `accounting_failed` | 履歴を書けない。`ulna_sessions` の権限とDBを見る |
| `invalid_accounting`、`unsupported_accounting_status` | NASの送る内容が足りないか、対応していない種類 |
| `malformed_packet`、`malformed_attributes`、`unsupported_code` | 壊れているか、RADIUSでないもの |
| `too_many_status_queries` | 監視の間隔が短すぎる。1つの送信元から毎秒10回まで |
| `superseded` | 同じ番号で新しい要求が来たので、古いほうをやめた。ふつうは問題ない |
| `reply_too_long`、`send_failed`、`internal_error` | ログのエラーを見る |

## 拒否される

| `reason` | 原因と直し方 |
|---|---|
| `unknown_user` | 登録がない。大文字と小文字、`user@example.com` のような後ろの部分も見る |
| `wrong_password` | パスワード違い。`require_message_authenticator = false` のNASで、PAPの全員がこうなるなら、共有シークレットの違い |
| `invalid_entry` | DBの行がおかしい。`key_file` が `ulna-api` と違う、VLANの範囲 |
| `unknown_device` | MAC認証の端末が登録されていない |
| `mac_mismatch` | スイッチが `Calling-Station-Id` を送っていないか、別のMACアドレスだった |
| `unsupported_method` | その方式を有効にしていない。`[eap]` があるか、`methods` を見る。`method="mschap"` は古いMS-CHAP-V1で、対応しない |
| `method_refused` | 端末が使いたい方式が `methods` にない |
| `tls_failed` | TLSで失敗。`detail` を見る。多くは、端末がサーバーの証明書を断ったもの。CA、サーバー名、期限を確かめる |
| `certificate_rejected` | 端末の証明書を断った。CA、期限、失効、CRL自体の期限を確かめる |
| `binding_failed` | PEAPのトンネルと中の認証が合わない。攻撃か、`require_crypto_binding = true` に古い端末が対応していない |
| `unknown_session` | EAPの途中で別のサーバーに移った、時間切れ、ulnaの再起動。負荷分散の[振り分け](install.md#2台以上で動かす) を見る |
| `no_user_name`、`no_credentials`、`ambiguous_credentials`、`malformed_credentials`、`invalid_eap_packet` | NASか端末の送る内容がおかしい |

## 途中で止まる

`authentication abandoned` は、端末が60秒間答えなかったもの。よくある順に:

1. **端末がサーバーの証明書を信用していない。** 何も言わずにやめる端末が多い。CA証明書とサーバー名の設定を見る。
2. 端末の画面で、パスワードや証明書の確認を待っている。
3. 大きなパケットが途中で落ちている。`eap.fragment_size` を `1024` より小さくしてみる。

## 認証は通るのに使えない

- VLANがNASにないか、NASがRADIUSからのVLANを無視している。
- `vlan` を付けていないので、既定のVLANに入った。
- Wi-FiでEAP-MD5を使っている。暗号化の鍵を作れないので、有線でしか使えない。

## 起動しない、設定が反映されない

```bash
ulna --check --config /etc/ulna/ulna.toml
```

行番号と理由が出る。`unknown field` は、書き間違いか、置く場所の違い。

- 再読み込み後に `reload failed, keeping the current configuration` と出たら、古い設定で動いている。直してもう一度読み込む。
- `cannot read ...: Permission denied` は、ファイルの権限。systemdならグループ `ulna`、コンテナならUID 65532から読めるようにする。
- DBのNASを変えたのに効かない: 5秒待つ。ログに `invalid client in the database` があれば、その行の鍵か名前が違う。
- DBのユーザーを変えたのに効かない: 設定ファイルに同じ名前がないかを見る。

## 切り分ける

NASか、ulnaかを分けるには、ulnaのホストから `radclient` で試す([まず動かす](getting-started.md#4-認証する))。Wi-FiのEAPなら [`eapol_test`](wifi.md#5-端末の前にpcで試す)。これが通れば、NASか端末の設定を見る。
