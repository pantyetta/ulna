# MS-CHAP-V2(トンネルなし)の準拠表

設計書0010の範囲。照合と鍵の計算は [peap.md](peap.md) にある。書き方は [rfc2865.md](rfc2865.md) と同じ。

| RFC | 節 | 要求 | 強さ | 状態 | テスト / 備考 |
|---|---|---|---|---|---|
| 2865 | 5.26 | 1つのVendor-Specificに複数の属性があってもよい | MAY | ✅ | `finds_attributes_however_they_are_grouped` |
| 2548 | 2.3.2 | Flags、Reservedは0 | MUST | ⚠️ | 端末側への要求。0でなくても拒否せず、無視する |
| 2548 | 2.3.3 | 42オクテットの証明を返す | - | ✅ | `a_vpn_server_gets_the_keys_of_the_rfc_example` |
| 2548 | 2.1.5 | MS-CHAP-Errorは拒否のときだけ | - | ✅ | `failures_look_the_same_to_the_user` |
| 2548 | 2.4.2、2.4.3 | Saltの最上位ビットは1で、重複しない | MUST | ✅ | `keys_can_be_recovered` |
| 2548 | 2.4.2、2.4.3 | 鍵の暗号化 | MUST | ✅ | 同上、`a_vpn_server_gets_the_keys_of_the_rfc_example`(radclientが復号) |
| 2548 | 2.4.5 | 128ビットはSビット(4) | - | ✅ | 同上。FreeRADIUSの辞書は2を128ビットと呼ぶが、RFCの図に従う |
| 2759 | 6 | C=は32桁で必ず入れる | MUST | ✅ | `failures_look_the_same_to_the_user` |
| 2759 | 6 | V=は3 | SHOULD | ✅ | 同上 |
| 2759 | 7 | パスワードの変更 | - | - | 行わない(設計書0010 §6) |
