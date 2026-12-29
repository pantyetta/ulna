# 設計書 0005: ユーザーと端末の取得元

- 日付: 2026-12-29
- 前提: [0001](0001-foundation.md) §7、[0003](0003-pap-chap.md)、[0009](0009-mac-authentication.md)

## 1. 方針

- **認証のたびにDBを読む。** 写しは持たない。追加、削除、パスワードの変更は、次の認証からすべてのサーバーに効く。速さより単純さを取る。
- **特定の製品に依存しない。** 誰をどこで管理するかは使う側が決める。ulnaが決めるのは、読むときの形(§2)だけ。
- **読むだけ。** ulnaはDBに書かない。渡す権限は `SELECT` だけでよい。

## 2. DBとの約束

ulnaは、次の名前の関係(テーブルかビュー)だけを読む。

| 名前 | 列 | 内容 |
|---|---|---|
| `ulna_users` | `name` | 送られてくるユーザー名。大文字と小文字を区別する |
| | `password_hash`、`nt_hash`、`password` | どれか1つだけに値を入れ、残りはNULL |
| | `vlan` | VLAN番号。NULLなら割り当てない([0013](0013-vlan.md)) |
| `ulna_devices` | `mac` | `00:11:22:aa:bb:cc` の形の小文字の文字列 |
| | `vlan` | 同上 |

新しく作る場合は `ulna database migrate` を使う([0011](0011-migrations.md))。列は自由に足してよい。

**既存のユーザー表があるなら、同じ名前のビューを作る。** 設定にSQLを書かせないので、表の形の違いはDB側に閉じる。

```sql
CREATE VIEW ulna_users AS
SELECT login AS name, argon2 AS password_hash, NULL::text AS nt_hash, NULL::text AS password,
       NULL::integer AS vlan
FROM employees WHERE retired_at IS NULL;
```

## 3. 設定

```toml
[database]
url_file = "secrets/database-url"   # またはurl
max_connections = 10
timeout_ms = 2000
```

URLの例: `postgres://ulna:password@db.example.com/radius?sslmode=verify-full`

設定ファイルの `[[users]]` と `[[devices]]` も使える。両方にあれば設定ファイルが優先。DBが落ちても使いたい管理用のユーザーを置ける。

パスワードのハッシュが通るので、別のホストのDBに `sslmode=verify-full` なしでつなぐ設定には警告する。

## 4. 異常時

| 起きたこと | 動作 |
|---|---|
| DBにつながらない、`timeout_ms` を過ぎた、表や権限がない | **応答しない**。NASが別のRADIUSサーバーに切り替えられる(0002)。`user_store_failed` を数える |
| 起動時にDBが落ちている | 起動はする。エラーを記録し、つながり次第、認証できる |
| 行の中身がおかしい(値が2つ、壊れたハッシュ、同じ名前が2行) | そのユーザーだけ**拒否**する。`invalid_entry` |
| 名前がUTF-8でない、NULを含む | DBに聞かず `unknown_user` |

行の異常で無応答にすると、1人分の間違いでNASがサーバー全体を故障とみなす。

ユーザーがいないときも、0003と同じくダミーのハッシュを計算し、時間の差を隠す。

設定を再読み込みすると、新しい接続を作る。処理中の認証は古い接続で終える。

DBを待った時間は、トレースの `SELECT ulna_users` などのspanに出る。定期的な確認は出さない。

## 5. 分担

```
ulna-auth      store.rs           CredentialStore、DeviceStore(インターフェース)
               store/memory.rs    設定ファイルのユーザーと端末
ulna-database  lib.rs             DBの種類によらない入口、行の検査
               postgresql.rs      PostgreSQLとの通信
ulna-server    directory.rs       設定ファイルとDBを1つに見せる
```

最初はPostgreSQLに対応する。MySQL/MariaDBなどは、同じ約束のまま `ulna-database` のモジュールとして足せる。LDAPやHTTP APIは、同じインターフェースの別crateとする。

## 6. 複数台で動かす場合

すべてのサーバーが同じDBを見るので、ユーザー情報の同期は要らない。EAPの途中経過は始めたサーバーのメモリにあるため、負荷分散は送信元IPで振り分け先を固定し、送信元IPを書き換えない。

## 7. 後で決めること

- `[[clients]]` をDBに置くこと → [0014](0014-clients-in-the-database.md)
- VLAN以外の、ユーザーごとに返す属性
- RadSec

## 8. テスト

本物のPostgreSQLをコンテナで動かす(`mise run test-database`)。認証方式ごとの照合、変更がすぐ効くこと、停止と復旧、おかしな行、TLSとSELECTだけの権限で動くこと。
