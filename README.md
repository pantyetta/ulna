# ulna

Rust製のRADIUSサーバー。開発中。PAP、CHAP、MS-CHAP-V2、EAP-TLS、EAP-TTLS、PEAP(TLSは1.2と1.3)、EAP-MD5と、スイッチからのMAC認証ができる。

ユーザーとNASは設定ファイルかPostgreSQLに置け、VLANを割り当てられる。接続の履歴(Accounting)をPostgreSQLに残せる。RADIUSの通信はTLSで暗号化できる(RadSec)。

- **使い方: [docs/guide/](docs/guide/)**
- 個人情報の扱い(GDPR): [設計書0017](docs/design/0017-personal-data.md)
- 設計: [docs/design/](docs/design/)
- RFCへの準拠状況: [docs/compliance/](docs/compliance/)
- RFC本文: [docs/rfc/](docs/rfc/)

## 名前の由来

ulna(アルナ)はラテン語で、前腕にある2本の骨の一方「尺骨」を指す。もう一方の「橈骨」はラテン語で **radius**。RADIUSと対になって働くサーバー、という意味で名付けた。

## 開発

必要なのは、aptの使えるLinux(Ubuntu 26.04で確認)と [mise](https://mise.jdx.dev/) だけ。Rustのバージョンは `rust-toolchain.toml`、その他のツールと定型コマンドは `mise.toml` で管理する。

```bash
mise trust
mise bootstrap packages apply   # rustup、radclientなど。hostにaptで入る(sudoが必要)
mise install
mise run check   # ふだんの確認
mise run test-database    # DBを使うテスト。podmanが必要
mise run test-radsecproxy # RadSecを別の実装と試す。同上
mise run test-packaging   # コンテナとsystemdのテスト。同上
mise run benchmark        # 毎秒の認証数を測る。同上
mise run run     # サーバーの起動
```

## ライセンス

[Apache-2.0](LICENSE)。`docs/rfc/` は対象外。

組み込んでいるライブラリのライセンスは [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES)。依存を変えたら `mise run licenses` で作り直す(`mise run check` が確かめる)。
