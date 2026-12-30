# ulna-admin

RADIUSサーバー ulna の管理サービス。開発中。ユーザー、端末、NASの登録と、接続の履歴の確認が、ブラウザでできる。誰が何をしたかも残る。

```
ブラウザ → ulna-admin → ulna-api → ulnaのDB ← ulna
              └→ 自分のDB
```

止まっても、認証は続く。

- **使い方: [docs/guide/](docs/guide/README.md)**
- 設計: [docs/design/](docs/design/)

## 動きを見る

```bash
scripts/demo.sh start                    # 全部をこのPCの中だけで動かす
scripts/demo.sh login alice wonderland   # スイッチの代わりに認証を頼む。radclientが要る
scripts/demo.sh login bob builder peap   # Wi-FiのPCの代わり。ttls、tlsなども。eapol_testが要る
scripts/demo.sh links                    # ダッシュボードなどのアドレス
scripts/demo.sh stop                     # データごと消える
```

先に、このリポジトリとulnaのリポジトリで `mise run image`。

## 開発

必要なのは、rustup、podman、[mise](https://mise.jdx.dev/)。Node.jsは画面を作るときにだけ使い、できあがったサービスには入らない。

| 場所 | 内容 |
|---|---|
| `server/` | Rust。`/api/` と、できあがった画面を配る |
| `web/` | SvelteKit。静的なファイルになる |

```bash
mise trust && mise install
mise run check            # ふだんの確認
mise run image            # コンテナイメージ
mise run test-system      # ブラウザで操作する。本物のulna-apiとDBを使う
mise run test-packaging   # コンテナとsystemdのテスト
```

`test-system` には、ulnaのリポジトリで `mise run image` が作るイメージと、`cd web && npx playwright install chromium-headless-shell` が要る。

画面を直しながら見るには、`public_url = "http://localhost:5173"` にしたサーバーを動かし、`mise run dev-web`。

## ライセンス

[Apache-2.0](LICENSE)。組み込んでいるライブラリのライセンスは、サーバーが [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES)、画面が `/licenses.md`(ビルドのときにできる)。
