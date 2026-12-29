# VLANの割り当ての準拠表

設計書0013の範囲。書き方は [rfc2865.md](rfc2865.md) と同じ。

| RFC | 節 | 要求 | 強さ | 状態 | テスト / 備考 |
|---|---|---|---|---|---|
| 3580 | 3.31 | Tunnel-Type=13、Tunnel-Medium-Type=6、Tunnel-Private-Group-ID=VLAN番号の文字列 | - | ✅ | `passwords_and_devices_lead_to_a_vlan` |
| 3580 | 3.31 | 番号は1から4094 | - | ✅ | `only_numbers_that_exist` |
| 3580 | 3.31 | VLANだけならタグは0 | SHOULD | ✅ | `attributes_as_rfc_3580_describes` |
| 2868 | 3.1、3.2 | タグを使わなければ0 | MUST | ✅ | 同上 |
| 2868 | 3.1 | 要求に含まれるTunnel-Typeはヒント | MAY | - | 無視する |
