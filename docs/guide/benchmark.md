# ベンチマーク

結果の要約と、台数の考え方は [性能の目安](performance.md) にある。

## 測る

```bash
mise run benchmark-all                           # 1・2・4コアを、UDPとRadSecで。約6分
mise run benchmark                               # 2コアだけ。約1分
ULNA_CORES=4 mise run benchmark                  # ulnaに4コアを使わせる
mise run benchmark -- --concurrency 256          # 同時に256人
mise run benchmark -- --transport radsec         # UDPの代わりにRadSec
```

podmanが必要。ほかに `--seconds`(1回の長さ)と `--rounds`(回数)がある。PostgreSQLをコンテナで起動し、ユーザーを入れ、測り終えたら消す。

## 結果

2026-12-29。TLSは1.3、証明書はECDSA P-256。

### 1・2・4コア

`mise run benchmark-all` の最後に出る表。`>` は、ulnaのCPU時間が余っていたもの。4コアでは、`>` がなくても負荷をかける側がほぼ手一杯だった(EAP-TTLS/PAPを除く)。

RADIUS (UDP), logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 22585 | 44141 | >64301 |
| PEAP/MS-CHAP-V2 | 4290 | 8396 | >12475 |
| EAP-TLS | 4239 | 8463 | 15773 |
| EAP-TTLS/PAP | 82 | 155 | 192 |

RADIUS (UDP), most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 78 | 132 | 194 |
| PEAP/MS-CHAP-V2 | 85 | 133 | 184 |
| EAP-TLS | 64 | 95 | 154 |
| EAP-TTLS/PAP | 100 | 146 | 251 |

RadSec, logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 18917 | 38765 | 64524 |
| PEAP/MS-CHAP-V2 | 3813 | 7757 | 13065 |
| EAP-TLS | 3829 | 7881 | 15219 |
| EAP-TTLS/PAP | 85 | 155 | 191 |

RadSec, most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 77 | 127 | 197 |
| PEAP/MS-CHAP-V2 | 79 | 124 | 185 |
| EAP-TLS | 58 | 90 | 143 |
| EAP-TTLS/PAP | 103 | 168 | 252 |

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
