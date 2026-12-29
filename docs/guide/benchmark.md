# ベンチマーク

結果の要約と、台数の考え方は [性能の目安](performance.md) にある。

## 測る

```bash
mise run benchmark-all                           # 1・2・4コアを、UDPとRadSecで。約8分
mise run benchmark                               # 2コアだけ。約1分
ULNA_CORES=4 mise run benchmark                  # ulnaに4コアを使わせる
mise run benchmark -- --concurrency 256          # 同時に256人
mise run benchmark -- --transport radsec         # UDPの代わりにRadSec
mise run benchmark -- --tls 1.2                  # 端末がTLS 1.2を使う
ULNA_OTLP=http://127.0.0.1:4317 mise run benchmark  # テレメトリを送りながら測る
ULNA_KEY=p256 mise run benchmark                 # P-256の証明書。rsaならRSA 2048ビット。指定しなければP-384
```

podmanが必要。ほかに `--seconds`(1回の長さ)と `--rounds`(回数)がある。PostgreSQLをコンテナで起動し、ユーザーを入れ、測り終えたら消す。

## 結果

2026-12-29。TLSは1.3、証明書はECDSA P-384。1つの値は、12秒の測定1回。

### 1・2・4コア

`mise run benchmark-all` の最後に出る表。`>` は、ulnaのCPU時間が余っていたもの。P-384では端末の役の計算が重く、4コアのPEAPとEAP-TTLS/MS-CHAP-V2ではulnaの限界に届いていない。4コアでは、`>` がなくても負荷をかける側がほぼ手一杯だった(EAP-TTLS/PAPを除く)。

RADIUS (UDP), logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 25122 | 45584 | >63223 |
| PEAP/MS-CHAP-V2 | 3776 | 7241 | >7949 |
| EAP-TLS | 2128 | 4126 | 7652 |
| EAP-TTLS/MS-CHAP-V2 | 4345 | 8248 | >8304 |
| EAP-TTLS/PAP | 90 | 152 | 187 |

RADIUS (UDP), most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 78 | 132 | 193 |
| PEAP/MS-CHAP-V2 | 79 | 121 | 136 |
| EAP-TLS | 45 | 69 | 103 |
| EAP-TTLS/MS-CHAP-V2 | 66 | 96 | 104 |
| EAP-TTLS/PAP | 100 | 146 | 231 |

RadSec, logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 21491 | 39142 | 64413 |
| PEAP/MS-CHAP-V2 | 3410 | 6569 | >7836 |
| EAP-TLS | 2033 | 3930 | 7499 |
| EAP-TTLS/MS-CHAP-V2 | 3881 | 7589 | >8112 |
| EAP-TTLS/PAP | 89 | 151 | 189 |

RadSec, most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 81 | 128 | 199 |
| PEAP/MS-CHAP-V2 | 74 | 111 | 127 |
| EAP-TLS | 43 | 63 | 93 |
| EAP-TTLS/MS-CHAP-V2 | 65 | 94 | 96 |
| EAP-TTLS/PAP | 103 | 167 | 252 |

### 証明書とTLSの版

2コア、UDP、`--rounds 1 --seconds 12`。

`--tls 1.2`(ECDSA P-384、TLS 1.2):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45613 (45613 - 45613) | 0.08 | 1.40 | 1.55 | 0.086 | 0.042 | 3.9, 1.9, 0.9 | 132 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 5919 (5919 - 5919) | 1.06 | 10.78 | 13.80 | 0.673 | 0.062 | 4.0, 0.4, 4.6 | 89 | 0 |
| EAP-TLS | not used | 3689 (3689 - 3689) | 1.27 | 17.30 | 23.64 | 1.084 | 0.002 | 4.0, 0.0, 3.0 | 52 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 6565 (6565 - 6565) | 1.02 | 9.72 | 13.00 | 0.608 | 0.061 | 4.0, 0.4, 5.0 | 80 | 0 |
| EAP-TTLS/PAP | Argon2 | 154 (154 - 154) | 14.39 | 415.79 | 425.83 | 25.477 | 0.232 | 3.9, 0.0, 0.1 | 142 | 0 |

`ULNA_KEY=p256`(ECDSA P-256、TLS 1.3):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45673 (45673 - 45673) | 0.09 | 1.40 | 1.55 | 0.086 | 0.042 | 3.9, 1.9, 0.9 | 132 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 8743 (8743 - 8743) | 0.58 | 7.20 | 9.12 | 0.454 | 0.060 | 4.0, 0.5, 3.9 | 137 | 0 |
| EAP-TLS | not used | 8625 (8625 - 8625) | 0.54 | 7.31 | 9.50 | 0.462 | 0.000 | 4.0, 0.0, 3.7 | 95 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 10378 (10378 - 10378) | 0.52 | 6.04 | 8.01 | 0.382 | 0.059 | 4.0, 0.6, 4.4 | 121 | 0 |
| EAP-TTLS/PAP | Argon2 | 155 (155 - 155) | 13.92 | 411.74 | 425.64 | 25.190 | 0.230 | 3.9, 0.0, 0.1 | 145 | 0 |

`ULNA_KEY=rsa`(RSA 2048ビット、TLS 1.3):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45569 (45569 - 45569) | 0.10 | 1.40 | 1.55 | 0.087 | 0.041 | 3.9, 1.9, 0.9 | 131 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 4909 (4909 - 4909) | 0.79 | 12.92 | 15.52 | 0.813 | 0.065 | 4.0, 0.3, 1.8 | 93 | 0 |
| EAP-TLS | not used | 5285 (5285 - 5285) | 0.87 | 11.98 | 15.54 | 0.755 | 0.001 | 4.0, 0.0, 3.5 | 90 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 5337 (5337 - 5337) | 0.73 | 11.88 | 14.06 | 0.748 | 0.065 | 4.0, 0.3, 1.8 | 91 | 0 |
| EAP-TTLS/PAP | Argon2 | 154 (154 - 154) | 14.12 | 415.04 | 428.60 | 25.464 | 0.223 | 3.9, 0.0, 0.1 | 147 | 0 |

`ULNA_KEY=p256` と `--tls 1.2`(ECDSA P-256、TLS 1.2):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45911 (45911 - 45911) | 0.08 | 1.39 | 1.54 | 0.086 | 0.042 | 3.9, 1.9, 0.9 | 131 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 6886 (6886 - 6886) | 0.77 | 9.27 | 11.41 | 0.579 | 0.061 | 4.0, 0.4, 3.1 | 105 | 0 |
| EAP-TLS | not used | 6883 (6883 - 6883) | 0.69 | 9.28 | 12.63 | 0.580 | 0.001 | 4.0, 0.0, 2.9 | 74 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 7790 (7790 - 7790) | 0.68 | 8.19 | 10.01 | 0.512 | 0.060 | 4.0, 0.5, 3.3 | 87 | 0 |
| EAP-TTLS/PAP | Argon2 | 155 (155 - 155) | 14.00 | 411.85 | 424.17 | 25.096 | 0.232 | 3.9, 0.0, 0.1 | 162 | 0 |

`ULNA_KEY=rsa` と `--tls 1.2`(RSA、TLS 1.2):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45624 (45624 - 45624) | 0.08 | 1.40 | 1.54 | 0.086 | 0.042 | 3.9, 1.9, 0.9 | 131 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 4227 (4227 - 4227) | 0.92 | 15.11 | 17.84 | 0.945 | 0.067 | 4.0, 0.3, 1.6 | 85 | 0 |
| EAP-TLS | not used | 4563 (4563 - 4563) | 1.01 | 14.01 | 18.37 | 0.876 | 0.001 | 4.0, 0.0, 2.9 | 62 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 4528 (4528 - 4528) | 0.89 | 14.11 | 16.50 | 0.883 | 0.067 | 4.0, 0.3, 1.6 | 73 | 0 |
| EAP-TTLS/PAP | Argon2 | 154 (154 - 154) | 14.30 | 416.03 | 427.49 | 25.570 | 0.227 | 3.9, 0.0, 0.1 | 164 | 0 |

### 2コア、UDPをくわしく

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45584 (45584 - 45584) | 0.08 | 1.40 | 1.55 | 0.086 | 0.042 | 3.9, 1.9, 0.9 | 132 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 7241 (7241 - 7241) | 0.92 | 8.69 | 11.51 | 0.546 | 0.062 | 4.0, 0.4, 5.8 | 121 | 0 |
| EAP-TLS | not used | 4126 (4126 - 4126) | 1.13 | 15.40 | 19.92 | 0.969 | 0.000 | 4.0, 0.0, 3.3 | 69 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 8248 (8248 - 8248) | 0.85 | 7.59 | 10.95 | 0.477 | 0.061 | 3.9, 0.5, 6.6 | 96 | 0 |
| EAP-TTLS/PAP | Argon2 | 152 (152 - 152) | 14.35 | 419.53 | 435.83 | 25.233 | 0.222 | 3.8, 0.0, 0.1 | 146 | 0 |

## 列の意味

| 列 | 意味 |
|---|---|
| `password` | DBでのパスワードの形。EAP-TLSはDBを読まない |
| `logins/s` | 1秒に終わった認証の数。かっこの中は、各回の最低と最高 |
| `alone p50` | 1人だけのときの、認証1回の時間の中央値 |
| `loaded p50`、`p99` | 混んだときの中央値と、100人中99人が収まる時間 |
| `ulna CPU`、`DB CPU` | 認証1回あたりに使ったCPU時間 |
| `CPUs busy` | 使っていた論理CPUの数 |
| `ulna memory` | ulnaの最大のメモリ |
| `failed` | 失敗した認証。0でなければ、ほかの数字も当てにならない |

`CPUs busy` でulnaが割り当てを使い切っていなければ、測れているのはulnaではなく、負荷をかける側かDBの限界。残りのコアを負荷とDBに使うので、ulnaには全体の3分の1までにする。

### テレメトリを送ると

2026-12-30。2コア、UDP、同時に64人。3秒の測定を3回した平均で、1秒あたりの認証の数。受けるVectorなども同じPCで動かしたので、負荷をかける側とCPUを取り合っている。

| 方式 | 送らない | すべて送る | トレースは2%だけ |
|---|---|---|---|
| EAP-MD5 | 42597 | 20594 | 23606 |
| PEAP/MS-CHAP-V2 | 6830 | 4861 | 5229 |
| EAP-TLS | 4056 | 3269 | 3558 |
| EAP-TTLS/MS-CHAP-V2 | 7769 | 5631 | 5770 |
| EAP-TTLS/PAP(argon2) | 135 | 121 | 115 |

すべて送ると、待ち行列があふれてトレースの4割以上が欠けた。2%では1つも欠けなかった。速さはあまり戻らない。
