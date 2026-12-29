# 接続の履歴

誰が、いつからいつまで、どのAPやスイッチにつなぎ、どれだけ通信したかを残す(RADIUSのAccounting)。

> **履歴は個人情報で、人の行動の記録になる。** 要らなければ使わない。使うなら、保存する日数を決め、本人に知らせる。[個人情報の扱い](../design/0017-personal-data.md)

## 始める

先に [DB](database.md) を用意し、`ulna_sessions` の権限を付ける。

```toml
[accounting]
listen = ["0.0.0.0:1813"]
keep_days = 90            # 必須。切断からこの日数で自動で消える。目的から決める
interim_interval = 600    # 任意。10分ごとの途中経過をNASに頼む
```

NASの側では、Accountingサーバーにulnaのアドレスとポート `1813` を指定する。共有シークレットは認証と同じ。ログに `accounting ready` と出ればよい。

## 見る

[API](api.md) を使う。新しい順に返る。

```bash
api "$API/sessions?user=alice"
api "$API/sessions?mac=00:11:22:aa:bb:cc"
api "$API/sessions?client=switch-1&active=true"   # 今つながっているもの
```

SQLでもよい。

```sql
SELECT user_name, calling_station, client, started_at, stopped_at, input_octets, output_octets
FROM ulna_sessions WHERE stopped_at IS NULL ORDER BY started_at DESC;
```

| 項目 | 意味 |
|---|---|
| `client` | どのNASか |
| `calling_station` | 端末のMACアドレス |
| `called_station` | 接続先。APではSSIDを含むことが多い |
| `input_octets` | 端末が**送った**量。NASから見た向きなので注意 |
| `stopped_at` | 空なら使用中 |
| `terminate_cause` | 終わった理由。`lost` はNASが再起動したもの |

## 知っておくこと

- **使用中のまま残る接続がある。** NASが突然落ちると、終わりの知らせが来ない。`updated_at` が古いものは、切れているとみなす。`interim_interval` を設定すると見分けやすい。
- **名前が `anonymous` になることがある。** 端末が外に見せる名前で、ulnaは中の本当の名前に直す。ただし、`Class` 属性を返さないNASでは直せない。
- DBに書けない間は、NASに返事をしない。NASが送り直せば、後で記録される。認証には影響しない。

## 消す

```bash
api -X DELETE "$API/sessions?user=alice"                        # 1人分
ulna database prune-sessions --days 90 --url-file admin-url     # 古いものをまとめて
```

ふだんは自動で消えるので、`prune-sessions` は `[accounting]` をやめた後に使う。本人から消すよう求められたときの手順は [設計書0017](../design/0017-personal-data.md#ある人の情報を消す手順) にある。
