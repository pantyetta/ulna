# ulna

Rust製のRADIUSサーバー。開発中。PAP、CHAP、MS-CHAP-V2、EAP-TLS、EAP-TTLS、PEAP(TLSは1.2と1.3)、EAP-MD5と、スイッチからのMAC認証ができる。

ユーザーとNASは設定ファイルかPostgreSQLに置け、VLANを割り当てられる。接続の履歴(Accounting)をPostgreSQLに残せる。RADIUSの通信はTLSで暗号化できる(RadSec)。

```
NAS ───────→ ulna ───────→ PostgreSQL
ブラウザ → ulna-admin → ulna-api ──┘
```

それぞれ別のプログラムで、ulnaだけでも動く。

| 場所 | 内容 |
|---|---|
| `crates/` | プログラム(Rust)。RADIUSサーバー `ulna`、DBを変えるためのAPI `ulna-api`、管理サービス `ulna-admin` と、その部品 |
| `web/` | 管理画面のページ(SvelteKit)。`ulna-admin` が配る |
| `config/` | 設定の例。`observability/` は監視の例 |
| `packaging/` | 配る形: `container/`、`systemd/`、1台用のパッケージ `deb/`。`test/` がそれぞれを試す |
| `scripts/` | デモ、大きなテスト、ベンチマーク |
| `docs/` | 使い方、設計、RFC |

- **使い方: [docs/guide/](docs/guide/)**
- 個人情報の扱い(GDPR): [設計書0017](docs/design/0017-personal-data.md)
- 設計: [docs/design/](docs/design/)
- RFCへの準拠状況: [docs/compliance/](docs/compliance/)
- RFC本文: [docs/rfc/](docs/rfc/)

## 動きを見る

```bash
mise run image                           # 先に一度だけ
scripts/demo.sh start                    # 全部をこのPCの中だけで動かす
scripts/demo.sh login alice wonderland   # スイッチの代わりに認証を頼む
scripts/demo.sh login bob builder peap   # Wi-FiのPCの代わり。ttls、tlsなども
scripts/demo.sh links                    # ダッシュボードなどのアドレス
scripts/demo.sh stop                     # データごと消える
```

## 名前の由来

ulna(アルナ)はラテン語で、前腕にある2本の骨の一方「尺骨」を指す。もう一方の「橈骨」はラテン語で **radius**。RADIUSと対になって働くサーバー、という意味で名付けた。

## 開発

必要なのは、aptの使えるLinux(Ubuntu 26.04で確認)と [mise](https://mise.jdx.dev/) だけ。Rustのバージョンは `rust-toolchain.toml`、その他のツールと定型コマンドは `mise.toml` で管理する。

```bash
mise trust
mise bootstrap packages apply   # rustup、radclientなど。hostにaptで入る(sudoが必要)
mise install
mise run check   # ふだんの確認。check-rust、check-web で片方だけ
mise run test-database    # DBを使うテスト。podmanが必要
mise run test-radsecproxy # RadSecを別の実装と試す。同上
mise run test-packaging   # コンテナとsystemdのテスト。同上
mise run test-system      # 管理画面をブラウザで操作する。同上
mise run test-deb         # 1台用のパッケージのテスト。同上
mise run dev-web         # 画面を直しながら見る。ULNA_ADMIN_URL に、public_url を http://localhost:5173 にしたサーバー
mise run benchmark        # 毎秒の認証数を測る。同上
mise run run     # サーバーの起動
```

`test-system` には、先に `cd web && npx playwright install chromium-headless-shell` が要る。

## ライセンス

[Apache-2.0](LICENSE)。`docs/rfc/` は対象外。

組み込んでいるライブラリのライセンスは、イメージとパッケージの `/usr/share/doc/ulna/THIRD-PARTY-LICENSES` にある。作るときに集める(`mise run licenses` なら `target/` に)。管理画面のものは `/licenses.md` で見られる。
