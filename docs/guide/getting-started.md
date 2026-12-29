# まず動かす

手元のLinuxで、ユーザー1人の認証が通るまでを試す。

## 1. 用意する

```bash
sudo apt install freeradius-utils   # 試験用の道具radclientが入る
cargo build --release -p ulna-server
cp target/release/ulna .
```

`cargo` がなければ [README](../../README.md) の「開発」を見る。

## 2. 設定を書く

パスワードのハッシュを作る。入力した文字は画面に出ない。

```bash
./ulna hash-password
```

`ulna.toml` を作り、出てきた `$argon2id$...` を貼る。

```toml
[server]
listen = ["127.0.0.1:1812"]

[telemetry]
include_user_name = true        # ログにユーザー名を出す。試すときだけ

[[clients]]                     # 問い合わせてくる機器。ここでは自分のPC
name = "my-pc"
address = "127.0.0.1"
secret = "change-me-0123456789"

[[users]]
name = "alice"
password_hash = "$argon2id$..."  # 貼る
vlan = 10                        # 要らなければ消す
```

## 3. 起動する

```bash
./ulna --check --config ulna.toml   # 「ulna.toml: OK」と出ればよい
./ulna --config ulna.toml
```

## 4. 認証する

別の端末で、`radclient` にNASの役をさせる。`wonderland` は自分で決めたパスワードに替える。

```bash
printf 'User-Name = alice\nUser-Password = wonderland\nMessage-Authenticator = 0x00\n' |
  radclient -x 127.0.0.1 auth change-me-0123456789
```

`Received Access-Accept` と出れば成功。VLANも返っている。

```
Received Access-Accept Id 1 from 127.0.0.1:1812 to 127.0.0.1:51985 length 55
	Tunnel-Type:0 = VLAN
	Tunnel-Medium-Type:0 = IEEE-802
	Tunnel-Private-Group-Id:0 = "10"
```

パスワードを変えて試すと `Access-Reject` になり、ulnaのログに理由が出る。

```
authentication client="my-pc" method="pap" result="reject" reason="wrong_password" user="alice"
```

**返事が来ないとき**は、共有シークレットか送信元のアドレスが違う。ulnaは知らない相手に返事をしない。[困ったとき](troubleshooting.md) を見る。

## 5. 設定を変える

`ulna.toml` にユーザーを足し、再読み込みする。認証は止まらない。

```bash
kill -HUP $(pidof ulna)
```

書き間違えても、ログに場所が出て、前の設定のまま動き続ける。

次は [本番に置く](install.md)。
