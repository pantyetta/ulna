# 設計書 0001: 土台

- 状態: 承認済み(2026-12-29)
- 日付: 2026-12-29

## 1. 方針

後から変えると重いものほど先に決める。

```text
        認証方式の実装     PAP → CHAP → EAP-TLS → EAP-TTLS → PEAP
      認証の枠組み         認証方式・ユーザー取得元の差し込み口
    パケット処理の流れ     受信、検証、重複排除、応答
  アプリの基礎             起動・停止、設定リロード、過負荷対策
可観測性・秘密情報・エラー  全層が依存する
```

### この設計書で決めること
クレート分割、可観測性、秘密情報の扱い、設定とリロード、パケット処理の流れ、認証の差し込み口、RFC準拠の確認方法。

### 決めないこと
- ユーザー情報の取得元(次の設計書)。ここではインターフェースだけ決める
- 管理API(作るならリロードと状態確認から。管理画面は作らない)
- Accounting([0016](0016-accounting.md))、VLAN割り当て、RadSec([0018](0018-radsec.md))、プロキシ

## 2. クレート構成

| クレート | 責務 | 依存してよい内部クレート |
|---|---|---|
| `ulna-proto` | パケットと属性の解析・生成、認証子の計算。I/Oなし・非同期なし | なし |
| `ulna-auth` | 認証の枠組み、PAP/CHAP、ユーザー取得元のtrait | `proto` |
| `ulna-eap` | EAPの状態機械と各方式。I/Oなし | `proto`, `auth` |
| `ulna-telemetry` | OTelの初期化と終了、属性名・メトリクス名の定義 | なし |
| `ulna-server` | UDPとTLS、設定、リロード、重複排除、起動 | すべて |

- 実行ファイル名は `ulna`。
- クレートの中は、行数ではなく責務でファイルとディレクトリを分ける。似ているだけのコードは共通化しない。子を持つモジュールは `foo.rs` と `foo/` に置き、`mod.rs` は使わない。
- メトリクス、span、属性の名前は `radius.*` とする。プロトコルの測定値であり、アプリ名に依存させないため。
- `unsafe` は全クレートで禁止(`#![forbid(unsafe_code)]`)。
- `proto` / `auth` / `eap` は `tracing` のマクロだけを使い、OTelには直接依存しない。OTelの更新の影響を `ulna-telemetry` に閉じ込めるため。

## 3. 可観測性

トレース、メトリクス、ログをOTLPで送る。標準エラー出力へのログも常に使える。

### 原則
1. **認証を止めない。** 送信は非同期・上限付きキュー。送信先が落ちたら捨てる。捨てたことは標準エラー出力に出る。
2. **秘密情報を出さない。** §4の型で防ぐ。
3. **個人情報は標準で出さない。** ユーザー名とMACアドレスは設定で明示したときだけ出す。
4. **メトリクスのラベルは種類が有限なものだけ。** ユーザー名、MAC、セッションIDは入れない。

### トレース
**1回の認証を1トレースとする。** 大元は `radius.request` とし、その下に「方式: したこと」という名前のspanを順に並べる(0002 §8)。

EAPは1回の認証が複数パケットになる。最初のパケットのspanをトレースの親とし、**応答を送ったらすぐ閉じる**。親のspanコンテキストをセッションに保存し、以降のパケットのspanをその子にする。

- 認証全体にわたる長いspanは作らない。途中で消えた認証でも、そこまでの記録が残るため。
- 失敗した認証だけを丸ごと残す、といったサンプリングができる。
- 親spanの長さは認証全体の時間を表さない。全体の時間は最後のspanの属性と `radius.auth.duration` に記録する。
- セッションが時間切れになったら、同じトレースに `radius.session.expired` spanを残す。
- `State` の値はトレースに出さない。

### メトリクス
| 名前 | 種類 | ラベル |
|---|---|---|
| `radius.server.requests` | Counter | client, code |
| `radius.server.request.duration` | Histogram | code, method |
| `radius.auth.duration` | Histogram | method, result |
| `radius.auth.results` | Counter | client, result |
| `radius.auth.reasons` | Counter | method, result, reason |
| `radius.step.duration` | Histogram | step(`tls.handshake`。`ulna-admin` では `password.wait`、`password.verify`) |
| `radius.server.discards` | Counter | client, reason |
| `radius.server.duplicates` | Counter | client, action |
| `radius.server.inflight` | UpDownCounter | - |
| `radius.eap.sessions` | UpDownCounter | - |
| `radius.config.reloads` | Counter | result |
| `radius.certificate.expiry` | Gauge(1970年からの秒) | file(`certificate`、`crl`)、use(`eap`、`radsec`) |
| `radius.server.ready`、`radius.accounting.ready` | Gauge(1か0) | - |
| `radius.accounting.records` | Counter | status |
| `radius.accounting.sessions` | Gauge | client |
| `radius.clients.count` | Gauge | - |
| `radius.clients.checked` | Gauge(1970年からの秒) | - |
| `radius.radsec.connections` | UpDownCounter | - |
| `radius.radsec.handshakes` | Counter | result |
| `db.client.operation.duration` | Histogram | db.operation.name, db.collection.name |
| `db.client.connection.count`、`.max` | Gauge | pool.name、state |
| `process.cpu.time`、`process.memory.usage`、`process.uptime`、`system.cpu.logical.count` | - | - |

`ulna-api` のものは [0015](0015-api.md) §5。`db.*`、`process.*`、`system.*` はOpenTelemetryの標準の名前で、`ulna-api` も送る(接続の数を除く)。

- DB、パスワード、TLSの時間は、**spanから自動で作る**(`metrics/steps.rs`)。測られる側のコードはメトリクスを知らない。サンプリングで残さないトレースも数える。
- **`client` はほかの種類の多いラベルと掛け合わせない。** NASは数万台になり得るので、方式や理由の分だけ系列が増えてしまう。「どのNASが」は `radius.auth.results`、「全体でなぜ」は `radius.auth.reasons` で見る。「あるNASでなぜ」はログで数える。`radius.server.discards` だけは両方付ける。正常なNASにはほとんど出ず、ログは省くことがあるため。
- OpenTelemetryのSDKは、1つのメトリクスに2000系列までしか持たず、あふれた分をラベルのない1本にまとめる。`client` の付くものは10万まで広げる。あふれたらOverviewに出る。
- 今の状態を表すもの(期限、`ready`、接続の数など)は、**設定から消えたら送らない**。ふつうのGaugeは最後の値を送り続け、使っていないCRLの期限切れを知らせてしまう。
- `client` と `reason` は `radius.auth.duration` に付けない。ヒストグラムは1つの値ごとに十数本の系列になる。
- 期限は、証明書の並びとCRLのうち最も早いもの。信頼するCAの期限は、TLSの実装が確かめないので出さない。日付1つを読むだけなので、X.509のライブラリは足さない。
- 接続中の数は、1分ごとにDBで数える。全サーバーが同じ値を出すので、足さずに `max` で見る。

`client` は設定ファイル上の機器名。未登録の送信元は `unknown` にまとめ、IPアドレスはラベルにしない。

RADIUSは不正なパケットを黙って捨てる場面が多い。**捨てた理由を必ず `reason` に残す**ことを、運用上もっとも重要な要件とする。

## 4. 秘密情報

共有シークレット、パスワード、MSK等は `secrecy` の型で包む。`Debug` では伏せ字になり、破棄時にメモリを消去する。認証子やパスワードの比較は `subtle` で一定時間で行う。

## 5. 設定と無停止リロード

形式はTOML。共有シークレットは直書きのほか、ファイル参照もできる。

```toml
[server]
listen = ["0.0.0.0:1812", "[::]:1812"]
max_inflight = 4096

[telemetry]
otlp_endpoint = "http://localhost:4317"
include_user_name = false

[[clients]]
name = "office-ap"
address = "192.0.2.0/24"
secret_file = "/etc/ulna/secrets/office-ap"
require_message_authenticator = true   # 既定値
```

### 手順
1. `SIGHUP` を受ける(将来は管理APIからも)。
2. 新しい設定を読み、**全体を検証する**。証明書や参照先ファイルも含む。
3. 失敗したら今の設定のまま動き続け、エラーをログとメトリクスに出す。
4. 成功したら丸ごと差し替える。部分的な適用はしない。

### 処理中のものの扱い
- 各パケットは、受信時に取得した設定を最後まで使う。
- 進行中のEAPセッションは、開始時の認証設定(証明書など)で完了させる。
- 削除された機器、シークレットが変わった機器の進行中セッションは破棄する。
- 重複排除の記録は引き継ぐ。検証の後に参照するので、シークレットが変わっても害はない(0002 §3)。

### リロードの対象
| 項目 | リロード |
|---|---|
| 機器、シークレット、認証方式、証明書、ログレベル、上限値 | できる |
| 待ち受けアドレス | できる。新しいソケットを開けてから古いものを閉じる |
| OTLPの送信先、ワーカースレッド数 | 再起動が必要。変更を検出したら警告する |

## 6. パケット処理の流れ

```text
受信 → 機器の特定 → 解析 → Message-Authenticator検証 → 重複確認
     → 過負荷判定 → 認証 → 応答の生成 → 応答を記録 → 送信
```

| 段階 | 動作 | 根拠 |
|---|---|---|
| 機器の特定 | 未登録の送信元は黙って破棄 | RFC 2865 §2 |
| 解析 | 長さは20〜4096。Lengthより短ければ破棄、余りは無視 | RFC 2865 §3 |
| 検証 | `Message-Authenticator`があれば必ず検証し、不一致は破棄 | RFC 3579 §3.2 |
| 検証 | EAPで付いていなければ、設定に関係なく破棄 | RFC 3579 §3.1 |
| 重複確認 | 処理済みなら元の応答を再送、処理中なら破棄 | RFC 5080 §2.2.2 |
| 過負荷 | 有効な`State`を持つ要求を優先し、新規を先に断る | RFC 5080 §2.2.3 |

- 重複の判定は送信元IP、送信元ポート、Identifierに、Request Authenticatorを加えて行う。Identifierが再利用された新しい要求を、重複と誤判定しないため。
- 応答には常に `Message-Authenticator` を**先頭の属性として**付ける(BlastRADIUS対策、CVE-2024-3596)。
- EAP未実装の段階でEAPの要求が来たら `Access-Reject` を返す(RFC 3579 §3.1のMUST)。

### 停止
`SIGTERM` で受信を止め、処理中の要求を期限付きで待ち、テレメトリを送り切って終了する。

## 7. 認証の差し込み口

概形。細部は実装時に詰める。

```rust
/// 1パケット分の認証の結果
pub enum Outcome {
    Accept(ReplyAttributes),
    Reject(ReplyAttributes),
    Challenge { reply: ReplyAttributes, session: SessionState },
}

/// ユーザー情報の取得元。中身は次の設計書で決める
pub trait CredentialStore: Send + Sync {
    fn lookup(&self, id: &Identity)
        -> impl Future<Output = Result<Option<Credential>, StoreError>> + Send;
}

pub enum Credential {
    PasswordHash(PhcString),       // PAP, EAP-TTLS/PAP
    NtHash(SecretBox<[u8; 16]>),   // PAP, MSCHAPv2
    Cleartext(SecretString),       // CHAPを含むすべて
}
```

- 最初から `Challenge` を結果に含める。PAP/CHAPでは使わないが、後から足すと全層に響くため。
- 「ユーザーがいない」と「取得元の障害」を型で分ける。障害時は応答せず、機器が予備のサーバーへ切り替えられるようにする。
- ユーザーがいない場合もダミーの照合を行い、応答時間から存在を推測されにくくする。
- 土台の段階では、テスト用に設定ファイル版だけを用意する。

## 8. RFC準拠の確認

`docs/compliance/` にRFCごとの表を置き、MUST/SHOULDを1件ずつ、実装箇所とテスト名に対応させる。従わない項目は理由を書く。

| テスト | 目的 |
|---|---|
| 単体 | RFC記載のパケット例(RFC 2865 §7など) |
| プロパティ(`proptest`) | 生成→解析で元に戻る |
| ファジング(`cargo-fuzz`) | 任意の入力でpanicしない |
| 結合 | `radclient`、後に`eapol_test` |

## 9. 動作環境

アプリは、何の上で動いているかを知らない。起動、停止、再起動は外側(コンテナランタイムやsystemd)の役割とする。

どこで動かすかは使う人が決める。そのため、**コンテナイメージとsystemdユニットの両方を正式に用意する**。どちらも同じ実行ファイルを包むだけで、アプリ側に分岐は作らない。

| | host | コンテナ |
|---|---|---|
| 包むもの | systemdユニット | コンテナイメージ |
| 再読み込み | `systemctl reload`(`SIGHUP`を送る) | ランタイムから`SIGHUP`を送る |
| ログの行き先 | journald | ランタイムのログ |
| 置き場所 | `packaging/systemd/` | `packaging/container/` |

### アプリが守る約束
| 項目 | 約束 |
|---|---|
| 設定 | ファイルから読む。場所は `--config` で変えられる |
| 秘密情報 | `secret_file` でファイルから読める |
| ログ | 標準エラー出力とOTLP。ログファイルは作らない |
| 停止 | `SIGTERM` で安全に終了する |
| 再読み込み | `SIGHUP` |
| 権限 | rootを必要としない |
| 状態 | ディスクに保存しない |

systemdやKubernetesに固有のAPIは、アプリから呼ばない。

### 可観測性の分担
- トレース、メトリクス、ログはアプリがOTLPで送る。送り先はOTel Collectorを想定するが、必須ではない。
- CPU、メモリ、再起動回数などは外側で取る。
- OTLPを使うとき、標準エラー出力も集めるとログが二重になる。どちらか一方だけを集める。

### コンテナでの注意
- 機器を送信元IPで見分けるため、送信元IPが書き換わらない構成にする(`--network host`、Kubernetesの `externalTrafficPolicy: Local` など)。
- 設定はファイル単体ではなくフォルダごとマウントする。単体だと差し替えが反映されないことがある。
- 複数台では、EAPの途中のパケットが同じ1台に届くようにする。

## 10. 主な依存ライブラリ

依存は、作る手間を減らす代わりに、更新、脆弱性、供給元への攻撃の危険を増やす。次の決まりで選ぶ。

- **1か所のためだけに足さない。** 短く安全に書けるなら自分で書く。先に、すでに入っているもので足りないか調べる。
- **暗号とTLSは自分で書かない。** 短くても使う。
- 足す前に、一緒に入るクレートの数を見る。
- 使わない機能(feature)は切る。

| 目的 | クレート |
|---|---|
| 非同期、通信 | `tokio`、`tokio-util`、`socket2`、`nix`(応答の送信元アドレスの指定と端末の操作。`unsafe` を避けるため) |
| TLSと暗号 | `rustls` 0.23系(0.24は開発版のため使わない)、`rustls-webpki`、`tokio-rustls`、`aws-lc-rs`、`argon2`、`subtle`、`getrandom` |
| 規格が求める古い暗号 | `md-5`、`hmac`、`sha1`、`md4`、`des`。後の2つはMS-CHAP-V2のため |
| 秘密の値 | `secrecy`、`zeroize` |
| DB | `sqlx` |
| HTTP(死活監視とAPI) | `axum` |
| 可観測性 | `tracing` と `opentelemetry` 0.33系の一式、`tonic` |
| 設定と形式 | `serde`、`toml`、`serde_json`、`base64`、`ipnet` |
| エラー | `thiserror` |

いずれも寛容なライセンス。`cargo-deny` でGPL系の混入をCIで防ぐ。

## 11. 実装の順番

1. ワークスペース、CI、`ulna-telemetry`
2. 設定の読み込みとリロード、起動と停止
3. `ulna-proto`
4. (設計書0002)受信から応答までの流れ、重複排除、過負荷対策
5. (設計書0003)PAP、CHAP
6. (設計書0004)コンテナイメージとsystemdユニット。両方を同じ結合テストで確認する
7. (設計書0005)ユーザー情報の取得元
8. (設計書0006)EAPの土台とEAP-TLS、以降の各方式

## 12. レビューで決めたこと

1と2は案のとおり承認された。3は承認後に変更した。

1. **属性の長さが壊れたパケット**: RFC 2865 §5は`Access-Reject`を返すべき(SHOULD)とする。しかし解析できないと`Message-Authenticator`も検証できず、偽のパケットに応答することになる。案: 検証必須の機器では黙って破棄し、準拠表に理由を残す。検証任意の機器ではRFCどおり`Access-Reject`を返す。
2. **PAP/CHAPでの`Message-Authenticator`必須化**: RFC 3579では任意。案: 既定で必須とし、古い機器だけ設定で外す。
3. **本体のライセンス**: `Apache-2.0`。当初案の `MIT OR Apache-2.0` から、特許条項のある1本に絞った。
