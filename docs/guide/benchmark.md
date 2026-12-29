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
ULNA_KEY=p384 mise run benchmark                 # P-384の証明書。rsaならRSA 2048ビット
```

podmanが必要。ほかに `--seconds`(1回の長さ)と `--rounds`(回数)がある。PostgreSQLをコンテナで起動し、ユーザーを入れ、測り終えたら消す。

## 結果

2026-12-29。TLSは1.3、証明書はECDSA P-256。

### 1・2・4コア

`mise run benchmark-all` の最後に出る表。`>` は、ulnaのCPU時間が余っていたもの。4コアでは、`>` がなくても負荷をかける側がほぼ手一杯だった(EAP-TTLS/PAPを除く)。

RADIUS (UDP), logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 25277 | 45673 | >63747 |
| PEAP/MS-CHAP-V2 | 4638 | 8743 | >12435 |
| EAP-TLS | 4414 | 8625 | 15702 |
| EAP-TTLS/MS-CHAP-V2 | 5458 | 10378 | >14304 |
| EAP-TTLS/PAP | 91 | 155 | 191 |

RADIUS (UDP), most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 78 | 132 | 194 |
| PEAP/MS-CHAP-V2 | 88 | 137 | 185 |
| EAP-TLS | 71 | 95 | 154 |
| EAP-TTLS/MS-CHAP-V2 | 81 | 121 | 154 |
| EAP-TTLS/PAP | 100 | 145 | 270 |

RadSec, logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 21849 | 39488 | 65522 |
| PEAP/MS-CHAP-V2 | 3996 | 7786 | 13073 |
| EAP-TLS | 4018 | 7891 | 15151 |
| EAP-TTLS/MS-CHAP-V2 | 4843 | 9307 | >13822 |
| EAP-TTLS/PAP | 90 | 154 | 191 |

RadSec, most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 80 | 130 | 202 |
| PEAP/MS-CHAP-V2 | 81 | 124 | 184 |
| EAP-TLS | 62 | 90 | 143 |
| EAP-TTLS/MS-CHAP-V2 | 76 | 111 | 148 |
| EAP-TTLS/PAP | 103 | 168 | 234 |

### 証明書とTLSの版

2コア、UDP、`--rounds 1 --seconds 12`。

`ULNA_KEY=p384`(ECDSA P-384、TLS 1.3):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45243 (45243 - 45243) | 0.09 | 1.41 | 1.57 | 0.087 | 0.043 | 3.9, 1.9, 0.9 | 132 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 7274 (7274 - 7274) | 0.93 | 8.65 | 11.55 | 0.543 | 0.063 | 3.9, 0.5, 5.8 | 121 | 0 |
| EAP-TLS | not used | 4107 (4107 - 4107) | 1.14 | 15.47 | 19.99 | 0.973 | 0.001 | 4.0, 0.0, 3.3 | 68 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 8217 (8217 - 8217) | 0.84 | 7.63 | 10.92 | 0.478 | 0.062 | 3.9, 0.5, 6.5 | 96 | 0 |
| EAP-TTLS/PAP | Argon2 | 149 (149 - 149) | 14.38 | 430.00 | 446.30 | 25.672 | 0.225 | 3.8, 0.0, 0.1 | 165 | 0 |

`ULNA_KEY=p384` と `--tls 1.2`(ECDSA P-384、TLS 1.2):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45496 (45496 - 45496) | 0.09 | 1.40 | 1.56 | 0.087 | 0.043 | 3.9, 2.0, 0.9 | 132 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 5913 (5913 - 5913) | 1.09 | 10.80 | 13.86 | 0.673 | 0.063 | 4.0, 0.4, 4.6 | 89 | 0 |
| EAP-TLS | not used | 3671 (3671 - 3671) | 1.28 | 17.39 | 23.94 | 1.089 | 0.002 | 4.0, 0.0, 3.0 | 53 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 6533 (6533 - 6533) | 1.02 | 9.77 | 12.92 | 0.611 | 0.062 | 4.0, 0.4, 5.0 | 80 | 0 |
| EAP-TTLS/PAP | Argon2 | 150 (150 - 150) | 14.59 | 427.04 | 441.00 | 25.986 | 0.232 | 3.9, 0.0, 0.1 | 162 | 0 |

`ULNA_KEY=rsa`(RSA 2048ビット、TLS 1.3):

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | ulna memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 45569 (45569 - 45569) | 0.10 | 1.40 | 1.55 | 0.087 | 0.041 | 3.9, 1.9, 0.9 | 131 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 4909 (4909 - 4909) | 0.79 | 12.92 | 15.52 | 0.813 | 0.065 | 4.0, 0.3, 1.8 | 93 | 0 |
| EAP-TLS | not used | 5285 (5285 - 5285) | 0.87 | 11.98 | 15.54 | 0.755 | 0.001 | 4.0, 0.0, 3.5 | 90 | 0 |
| EAP-TTLS/MS-CHAP-V2 | NT hash | 5337 (5337 - 5337) | 0.73 | 11.88 | 14.06 | 0.748 | 0.065 | 4.0, 0.3, 1.8 | 91 | 0 |
| EAP-TTLS/PAP | Argon2 | 154 (154 - 154) | 14.12 | 415.04 | 428.60 | 25.464 | 0.223 | 3.9, 0.0, 0.1 | 147 | 0 |

`--tls 1.2`(ECDSA、TLS 1.2):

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

```
11th Gen Intel(R) Core(TM) i7-11700K @ 3.60GHz; ulna on 2 cores (CPUs 0,1,8,9); load and PostgreSQL on CPUs 2,3,4,5,6,7,10,11,12,13,14,15
64 logins at a time, 3 rounds of 3 s, 10000 users of each kind
```

| method | password | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | ulna CPU ms/login | DB CPU ms/login | CPUs busy: ulna, DB, bench | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | cleartext | 43401 (43136 - 43869) | 0.10 | 1.47 | 1.63 | 0.091 | 0.042 | 3.9, 1.8, 0.9 | 0 |
| PEAP/MS-CHAP-V2 | NT hash | 8530 (8347 - 8645) | 0.62 | 7.35 | 9.88 | 0.464 | 0.062 | 4.0, 0.5, 3.9 | 0 |
| EAP-TLS | not used | 8544 (8467 - 8588) | 0.54 | 7.38 | 9.60 | 0.466 | 0.000 | 4.0, 0.0, 3.6 | 0 |
| EAP-TTLS/PAP | Argon2 | 153 (151 - 155) | 13.94 | 415.31 | 441.96 | 25.064 | 0.212 | 3.8, 0.0, 0.1 | 0 |

```
most memory of ulna for md5: 80 MB
most memory of ulna for peap: 92 MB
most memory of ulna for tls: 70 MB
most memory of ulna for ttls: 212 MB
```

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
