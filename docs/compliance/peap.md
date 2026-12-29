# PEAPとMS-CHAP-V2の準拠表

PEAPに正式なRFCはなく、MS-PEAPを基準とする(設計書0008 §1)。書き方は [rfc2865.md](rfc2865.md) と同じ。

| 仕様 | 節 | 要求 | 強さ | 状態 | テスト / 備考 |
|---|---|---|---|---|---|
| RFC 2759 | 8 | 応答の照合、サーバーの証明 | - | ✅ | `rfc_examples`(§9.2の計算例) |
| RFC 3079 | 3 | 鍵の導出 | - | ✅ | `rfc_examples`(§3.5.3の計算例) |
| EAP-MSCHAPv2 | 2.3 | 一致したらSuccess-Requestを送る | MUST | ✅ | `authenticates_with_crypto_binding` |
| EAP-MSCHAPv2 | 2.5 | 再試行できない失敗はFailure-Requestで伝える | SHOULD | ✅ | `refuses_wrong_logins_without_telling_why` |
| MS-PEAP | 3.1.5.3 | 対応しない版にはEAP-Failure | MUST | ✅ | `an_unwanted_inner_method_or_version_is_refused` |
| MS-PEAP | 3.1.5.5 | cryptobindingの計算 | MUST | ✅ | `ms_peap_example`(§4.4の計算例) |
| MS-PEAP | 3.1.5.6 | 中のEAPの見出しを省く。TLV拡張は省かない | MUST | ✅ | `authenticates_with_crypto_binding` |
| MS-PEAP | 3.1.5.7 | cryptobindingを交わしたら、鍵をCSKから作る | MUST | ✅ | 同上(端末側の鍵と照合) |
| MS-PEAP | 3.3.5.4.7 | 端末のResult TLVが成功でなければEAP-Failure | - | ✅ | `the_result_must_be_success_on_both_sides` |
| MS-PEAP | 3.3.5.4.7 | cryptobindingの検証に失敗したらEAP-Failure | - | ✅ | `refuses_a_wrong_crypto_binding` |
| MS-PEAP | 3.3.7.4 | 失敗もResult TLVで伝える | SHOULD | ✅ | `the_result_must_be_success_on_both_sides` |
| MS-PEAP | 2.2.8.2、2.2.8.3 | SoH、Capabilities Negotiation | 任意 | - | 行わない(設計書0008 §8) |
| RFC 9427 | 2.1 | TLS 1.3の鍵の導出 | - | ✅ | `authenticates_with_crypto_binding` |
| RFC 9427 | 2.5 | TKをTLS 1.3の鍵から作る | - | ✅ | 同上 |
| RFC 9427 | 2.5.1 | トンネル内で認証しない端末を拒否 | MUST | ✅ | `success_cannot_be_claimed_early` |
