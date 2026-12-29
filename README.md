# ulna

Rust製のRADIUSサーバー。開発中で、まだ認証はできない。

- 設計: [docs/design/0001-foundation.md](docs/design/0001-foundation.md)
- RFC本文: [docs/rfc/](docs/rfc/)

## 名前の由来

ulna(アルナ)はラテン語で、前腕にある2本の骨の一方「尺骨」を指す。もう一方の「橈骨」はラテン語で **radius**。RADIUSと対になって働くサーバー、という意味で名付けた。

## 開発

必要なのは、aptの使えるLinux(Ubuntu 26.04で確認)と [mise](https://mise.jdx.dev/) だけ。Rustのバージョンは `rust-toolchain.toml`、その他のツールと定型コマンドは `mise.toml` で管理する。

```bash
mise trust
mise bootstrap packages apply   # rustup、radclientなど。hostにaptで入る(sudoが必要)
mise install
mise run check   # CIと同じ確認
mise run run     # サーバーの起動
```

## 設定

設定例は [config/ulna.example.toml](config/ulna.example.toml)。

```bash
ulna --config ulna.toml --check   # 設定の確認だけ
ulna --config ulna.toml           # 起動
kill -HUP <PID>                   # 無停止で再読み込み。間違いがあれば今の設定のまま動く
```

## ライセンス

[Apache-2.0](LICENSE)。`docs/rfc/` は対象外。
