# EAPとEAP-TLSの準拠表

RFC 3748、5216、9190、2548のうち、サーバーに関係する主な要求。書き方は [rfc2865.md](rfc2865.md) と同じ。

| RFC | 節 | 要求 | 強さ | 状態 | テスト / 備考 |
|---|---|---|---|---|---|
| 3748 | 4.1 | 新しい要求ごとにIdentifierを変える | MUST | ✅ | `succeeds_with_every_version_and_fragment_size` |
| 3748 | 4.1 | Lengthを超えるオクテットは無視 | MUST | ✅ | `Response::parse` |
| 3748 | 4.2 | SuccessとFailureのIdentifierは、直前の応答と同じ | MUST | ✅ | `eapol_test` が確認 |
| 3748 | 5.3.1 | Nakを受けたら、別の方式を出すか終える | - | ✅ | `a_nak_selects_another_method_only_before_one_has_begun` |
| 3748 | 2.1 | 方式が始まった後は、別の方式に替えない | MUST NOT | ✅ | 同上 |
| 3748 | 5.4 | MD5-Challengeへの対応 | MUST | ✅ | `succeeds_without_keys`、`a_switch_may_use_eap_md5`。安全ではないので、ユーザーには設定したときだけ提案する(設計書0009) |
| 5216 | 2.1.5 | 分割と組み立て | MUST | ✅ | `succeeds_with_every_version_and_fragment_size` |
| 5216 | 2.1.5 | 分割した最初の断片にLを付ける | MUST | ✅ | 同上 |
| 5216 | 2.1.5 | 組み立ての上限を設ける | 推奨 | ✅ | 64 KiB。`refuses_oversized_messages` |
| 5216 | 2.1.3 | 失敗時はTLSアラートを送ってからFailure | SHOULD | ✅ | `refuses_untrusted_revoked_missing_and_misused_certificates` |
| 5216 | 2.3 | TLS 1.2の鍵の導出 | - | ✅ | `authenticates_with_tls12_and_tls13`(端末側の鍵と照合) |
| 5216 | 2.4 | TLS 1.0への対応 | MUST | ⚠️ | 対応しない。RFC 8996がTLS 1.0と1.1の使用を禁止したため |
| 9190 | 2.1.3 | セッション再開 | 任意 | - | 行わない(設計書0006 §4) |
| 9190 | 2.3 | TLS 1.3の鍵の導出。128オクテットを取り出す | MUST | ✅ | `authenticates_with_tls12_and_tls13` |
| 9190 | 2.5 | 端末のFinishedを処理した後に `0x00` を送る | MUST | ✅ | `succeeds_with_every_version_and_fragment_size` |
| 9190 | 5.4 | 失効の確認 | MUST | ⚠️ | CRLで行う。CRLの設定は任意で、なければ起動時に警告する |
| 9190 | 5.4 | OCSPステープリングへの対応 | MUST | ✅ | `staples_the_configured_ocsp_response`。応答の取得と更新は運用側で行う |
| 2548 | 2.4 | MPPE鍵の暗号化。Saltの最上位ビットを立て、重複させない | MUST | ✅ | `keys_can_be_recovered`、`eapol_test` |
