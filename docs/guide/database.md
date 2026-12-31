# データベース

ユーザー、端末、NASをPostgreSQLに置くと、変更が再読み込みなしで、すべてのサーバーに効く。対応しているDBはPostgreSQLだけ。

| | 反映されるまで |
|---|---|
| ユーザー、端末 | 次の認証から |
| NAS | 5秒ほど |

## 1. 役割を分ける

権限の違う3つのDBユーザーを使う。`ulna` が乗っ取られても、ユーザーを書き換えられないようにするため。

| DBユーザー | 使う人 | できること |
|---|---|---|
| `ulna_admin` | 管理者。テーブルを変えるときだけ | テーブルの作成と変更 |
| `ulna` | サーバー | ユーザーなどを読む。履歴だけは書く |
| `ulna_api` | [管理用のAPI](api.md)。使わなければ要らない | ユーザーなどを変える |

```sql
CREATE ROLE ulna_admin LOGIN PASSWORD '...';
CREATE ROLE ulna LOGIN PASSWORD '...';
CREATE ROLE ulna_api LOGIN PASSWORD '...';
CREATE DATABASE radius OWNER ulna_admin;
```

## 2. テーブルを作る

`ulna_admin` のURLを、自分だけが読めるファイル `admin-url` に書く。

```
postgres://ulna_admin:パスワード@db.example.com/radius?sslmode=verify-full
```

```bash
ulna database migrate --url-file admin-url
```

続けて、`ulna_admin` で `radius` につなぎ、権限を付ける。`ulna-api` と履歴を使わないなら、その行は省く。

```sql
-- ulna
GRANT SELECT ON ulna_users, ulna_devices, ulna_clients, ulna_radsec_clients, ulna_clients_version TO ulna;
GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_sessions TO ulna;   -- 履歴を残すなら
-- ulna-api
GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_users, ulna_devices, ulna_clients, ulna_radsec_clients TO ulna_api;
GRANT SELECT, UPDATE ON ulna_clients_version TO ulna_api;
GRANT SELECT, DELETE ON ulna_sessions TO ulna_api;
```

## 3. ulnaをつなぐ

`ulna` のURLを `/etc/ulna/secrets/database-url` に書き、設定に足す。

```toml
[database]
url_file = "secrets/database-url"
key_file = "secrets/database-key"
```

`database-key` は、ユーザーのパスワードとNASの共有シークレットを暗号化する鍵。DBの外に置き、`ulna-api` にも同じものを渡す。**なくすと、すべて入れ直すことになる。**

```bash
openssl rand -base64 32 > /etc/ulna/secrets/database-key   # ulnaだけが読めるようにする
```

再読み込みして、ログに `database ready` と出ればよい。

DBが別のホストにあるなら、URLに `?sslmode=verify-full` を付ける。付けないと、ユーザーの情報を盗み見られるおそれがある。

## 4. ユーザーを入れる

[管理画面](admin.md)か [管理用のAPI](api.md) で登録する。パスワードを暗号化して入れるので、SQLでは登録できない。端末はSQLでも入れられる。

```sql
INSERT INTO ulna_devices (mac, vlan) VALUES ('00:11:22:aa:bb:cc', 30);   -- この形の小文字だけ
```

## NASをDBに置く

共有シークレットは、上の `database-key` で暗号化してDBに入れる。

登録は [API](api.md) が楽。SQLで入れるなら、先に暗号化する。

```bash
ulna encrypt-secret --name switch-1 --key-file /etc/ulna/secrets/database-key
```

```sql
INSERT INTO ulna_clients (name, address, secret) VALUES ('switch-1', '192.0.2.10', 'v1:...');
```

名前も暗号に含まれるので、名前を変えるときは暗号化し直す。設定ファイルから移すときは、DBで読めたことをログ(`read the clients in the database`)で確かめてから、`[[clients]]` を消す。

## DBが落ちたら

- DBのユーザーには**返事をしない**。NASが別のサーバーに聞けるように、拒否とは区別している。
- 設定ファイルのユーザーと、EAP-TLSは使い続けられる。
- NASの一覧は、最後に読んだもので動き続ける。
- 直れば自動で戻る。再起動は要らない。

## 更新する

**先にバックアップを取る。**

1. 新しいulnaで `ulna database migrate --url-file admin-url`
2. 新しい版の説明に権限の追加があれば、付ける
3. サーバーを1台ずつ入れ替える

今の版は `ulna database status --url-file admin-url` で分かる。

### 版7(パスワードの暗号化)

- **DBのユーザーはすべて消える。** 前の形(ハッシュなど)からは変換できないので、登録し直す。端末、NAS、履歴は残る。
- `ulna hash-password` はなくなった。設定ファイルの `password_hash` と `nt_hash` は、`password` に書き直す。
- 設定の `clients_key_file` は `key_file` に変わった。ulnaの設定でも必須で、`ulna-api` と同じ鍵にする。鍵のファイルは今のものを使い続ける。作り直すと、NASの共有シークレットが読めなくなる。
- ulnaは、いつもDBのNASも読む。ulnaのDBユーザーに `ulna_clients` と `ulna_clients_version` の `SELECT` がなければ付ける。
- 前のulnaとは一緒に動かせない。ulna、`ulna-api`、管理画面を止めてから、テーブルと一緒に更新する。
- 版6に戻すときも、ユーザーはすべて消える。

### 戻す

戻すときは逆で、サーバーを先に古くし、その後**新しいほうの**ulnaで `ulna database migrate --to 古い版 --allow-data-loss --url-file admin-url`。新しい版で増えた列や表のデータは消える。
