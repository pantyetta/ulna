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

2026-12-31。デモの環境を動かしたままのPCで、ほかの作業はせずに測った。TLSは1.3、証明書はECDSA P-384。1つの値は、12秒の測定1回。

### 1・2・4コア

`mise run benchmark-all` の最後に出る表。`>` は、ulnaのCPU時間が余っていたもの。P-384では端末の役の計算が重く、4コアのPEAPとEAP-TTLSではulnaの限界に届いていない。4コアでは、`>` がなくても負荷をかける側がほぼ手一杯だった。

RADIUS (UDP), logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 23461 | 45117 | >63941 |
| PEAP/MS-CHAP-V2 | 3805 | 7220 | >8082 |
| EAP-TLS | 2110 | 4105 | 7716 |
| EAP-TTLS/MS-CHAP-V2 | 4330 | 8210 | >8341 |
| EAP-TTLS/PAP | 4557 | 8576 | >8490 |

RADIUS (UDP), most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 78 | 133 | 196 |
| PEAP/MS-CHAP-V2 | 79 | 121 | 137 |
| EAP-TLS | 45 | 69 | 103 |
| EAP-TTLS/MS-CHAP-V2 | 65 | 96 | 103 |
| EAP-TTLS/PAP | 63 | 99 | 106 |

RadSec, logins per second (> if ulna still had CPU time left)

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 21303 | 38701 | 65796 |
| PEAP/MS-CHAP-V2 | 3404 | 6496 | >7870 |
| EAP-TLS | 2031 | 3913 | 7583 |
| EAP-TTLS/MS-CHAP-V2 | 3936 | 7540 | >8145 |
| EAP-TTLS/PAP | 4180 | 8008 | >8299 |

RadSec, most memory of ulna in MB

| method | 1 cores | 2 cores | 4 cores |
|---|---|---|---|
| EAP-MD5 | 81 | 128 | 204 |
| PEAP/MS-CHAP-V2 | 75 | 110 | 127 |
| EAP-TLS | 43 | 63 | 93 |
| EAP-TTLS/MS-CHAP-V2 | 65 | 94 | 95 |
| EAP-TTLS/PAP | 63 | 95 | 98 |

### 証明書とTLSの版

2コア、UDP、`--rounds 1 --seconds 12`。

`--tls 1.2`(ECDSA P-384、TLS 1.2):

| method | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | server CPU ms/login | DB CPU ms/login | CPUs busy: server, DB, bench | server memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | 45548 (45548 - 45548) | 0.09 | 1.40 | 1.55 | 0.087 | 0.037 | 3.9, 1.7, 0.8 | 132 | 0 |
| PEAP/MS-CHAP-V2 | 5894 (5894 - 5894) | 1.09 | 10.82 | 14.18 | 0.675 | 0.059 | 4.0, 0.4, 4.6 | 89 | 0 |
| EAP-TLS | 3674 (3674 - 3674) | 1.31 | 17.38 | 23.86 | 1.088 | 0.000 | 4.0, 0.0, 3.0 | 52 | 0 |
| EAP-TTLS/MS-CHAP-V2 | 6531 (6531 - 6531) | 1.01 | 9.77 | 12.98 | 0.610 | 0.059 | 4.0, 0.4, 4.9 | 80 | 0 |
| EAP-TTLS/PAP | 6793 (6793 - 6793) | 0.99 | 9.40 | 11.77 | 0.588 | 0.059 | 4.0, 0.4, 5.0 | 73 | 0 |

`ULNA_KEY=p256`(ECDSA P-256、TLS 1.3):

| method | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | server CPU ms/login | DB CPU ms/login | CPUs busy: server, DB, bench | server memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | 45528 (45528 - 45528) | 0.09 | 1.40 | 1.55 | 0.087 | 0.036 | 3.9, 1.7, 0.8 | 133 | 0 |
| PEAP/MS-CHAP-V2 | 8661 (8661 - 8661) | 0.60 | 7.26 | 9.34 | 0.457 | 0.058 | 4.0, 0.5, 3.9 | 136 | 0 |
| EAP-TLS | 8577 (8577 - 8577) | 0.53 | 7.36 | 9.53 | 0.464 | 0.000 | 4.0, 0.0, 3.6 | 95 | 0 |
| EAP-TTLS/MS-CHAP-V2 | 10252 (10252 - 10252) | 0.56 | 6.12 | 8.17 | 0.387 | 0.058 | 4.0, 0.6, 4.4 | 120 | 0 |
| EAP-TTLS/PAP | 10907 (10907 - 10907) | 0.50 | 5.74 | 7.69 | 0.363 | 0.057 | 4.0, 0.6, 4.4 | 114 | 0 |

`ULNA_KEY=rsa`(RSA 2048ビット、TLS 1.3):

| method | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | server CPU ms/login | DB CPU ms/login | CPUs busy: server, DB, bench | server memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | 45124 (45124 - 45124) | 0.09 | 1.42 | 1.56 | 0.087 | 0.037 | 3.9, 1.7, 0.8 | 132 | 0 |
| PEAP/MS-CHAP-V2 | 4894 (4894 - 4894) | 0.77 | 12.96 | 15.54 | 0.815 | 0.062 | 4.0, 0.3, 1.8 | 93 | 0 |
| EAP-TLS | 5272 (5272 - 5272) | 0.88 | 12.01 | 15.51 | 0.758 | 0.000 | 4.0, 0.0, 3.5 | 90 | 0 |
| EAP-TTLS/MS-CHAP-V2 | 5306 (5306 - 5306) | 0.73 | 11.96 | 14.14 | 0.752 | 0.062 | 4.0, 0.3, 1.8 | 91 | 0 |
| EAP-TTLS/PAP | 5475 (5475 - 5475) | 0.69 | 11.59 | 13.59 | 0.729 | 0.062 | 4.0, 0.3, 1.8 | 88 | 0 |

`ULNA_KEY=p256` と `--tls 1.2`(ECDSA P-256、TLS 1.2):

| method | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | server CPU ms/login | DB CPU ms/login | CPUs busy: server, DB, bench | server memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | 45487 (45487 - 45487) | 0.09 | 1.40 | 1.55 | 0.087 | 0.036 | 3.9, 1.7, 0.8 | 132 | 0 |
| PEAP/MS-CHAP-V2 | 6865 (6865 - 6865) | 0.79 | 9.29 | 11.45 | 0.580 | 0.059 | 4.0, 0.4, 3.1 | 105 | 0 |
| EAP-TLS | 6845 (6845 - 6845) | 0.69 | 9.33 | 12.64 | 0.584 | 0.000 | 4.0, 0.0, 2.9 | 73 | 0 |
| EAP-TTLS/MS-CHAP-V2 | 7736 (7736 - 7736) | 0.73 | 8.25 | 9.95 | 0.516 | 0.058 | 4.0, 0.4, 3.2 | 87 | 0 |
| EAP-TTLS/PAP | 8123 (8123 - 8123) | 0.69 | 7.86 | 9.41 | 0.491 | 0.057 | 4.0, 0.5, 3.3 | 80 | 0 |

`ULNA_KEY=rsa` と `--tls 1.2`(RSA、TLS 1.2):

| method | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | server CPU ms/login | DB CPU ms/login | CPUs busy: server, DB, bench | server memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | 45610 (45610 - 45610) | 0.09 | 1.40 | 1.55 | 0.087 | 0.036 | 3.9, 1.7, 0.8 | 132 | 0 |
| PEAP/MS-CHAP-V2 | 4215 (4215 - 4215) | 0.96 | 15.16 | 17.88 | 0.948 | 0.063 | 4.0, 0.3, 1.6 | 85 | 0 |
| EAP-TLS | 4541 (4541 - 4541) | 1.01 | 14.08 | 18.43 | 0.880 | 0.000 | 4.0, 0.0, 2.9 | 62 | 0 |
| EAP-TTLS/MS-CHAP-V2 | 4513 (4513 - 4513) | 0.90 | 14.17 | 16.57 | 0.885 | 0.063 | 4.0, 0.3, 1.6 | 73 | 0 |
| EAP-TTLS/PAP | 4623 (4623 - 4623) | 0.87 | 13.81 | 16.06 | 0.864 | 0.062 | 4.0, 0.3, 1.5 | 62 | 0 |

### 2コア、UDPをくわしく

| method | logins/s (lowest - highest) | alone p50 ms | loaded p50 ms | p99 ms | server CPU ms/login | DB CPU ms/login | CPUs busy: server, DB, bench | server memory MB | failed |
|---|---|---|---|---|---|---|---|---|---|
| EAP-MD5 | 45117 (45117 - 45117) | 0.09 | 1.42 | 1.56 | 0.087 | 0.037 | 3.9, 1.7, 0.8 | 133 | 0 |
| PEAP/MS-CHAP-V2 | 7220 (7220 - 7220) | 0.93 | 8.71 | 11.59 | 0.547 | 0.060 | 4.0, 0.4, 5.8 | 121 | 0 |
| EAP-TLS | 4105 (4105 - 4105) | 1.13 | 15.48 | 20.00 | 0.973 | 0.000 | 4.0, 0.0, 3.3 | 69 | 0 |
| EAP-TTLS/MS-CHAP-V2 | 8210 (8210 - 8210) | 0.84 | 7.63 | 10.97 | 0.480 | 0.059 | 3.9, 0.5, 6.5 | 96 | 0 |
| EAP-TTLS/PAP | 8576 (8576 - 8576) | 0.81 | 7.28 | 10.81 | 0.458 | 0.059 | 3.9, 0.5, 6.7 | 99 | 0 |

## 列の意味

| 列 | 意味 |
|---|---|
| `logins/s` | 1秒に終わった認証の数。かっこの中は、各回の最低と最高 |
| `alone p50` | 1人だけのときの、認証1回の時間の中央値 |
| `loaded p50`、`p99` | 混んだときの中央値と、100人中99人が収まる時間 |
| `server CPU`、`DB CPU` | 認証1回あたりに使ったCPU時間 |
| `CPUs busy` | 使っていた論理CPUの数 |
| `server memory` | サーバーの最大のメモリ |
| `failed` | 失敗した認証。0でなければ、ほかの数字も当てにならない |

`CPUs busy` でulnaが割り当てを使い切っていなければ、測れているのはulnaではなく、負荷をかける側かDBの限界。残りのコアを負荷とDBに使うので、ulnaには全体の3分の1までにする。

### テレメトリを送ると

2026-12-30、パスワードを暗号化する前の版。2コア、UDP、同時に64人。3秒の測定を3回した平均で、1秒あたりの認証の数。受けるVectorなども同じPCで動かしたので、負荷をかける側とCPUを取り合っている。

| 方式 | 送らない | すべて送る | トレースは2%だけ |
|---|---|---|---|
| EAP-MD5 | 42597 | 20594 | 23606 |
| PEAP/MS-CHAP-V2 | 6830 | 4861 | 5229 |
| EAP-TLS | 4056 | 3269 | 3558 |
| EAP-TTLS/MS-CHAP-V2 | 7769 | 5631 | 5770 |

すべて送ると、待ち行列があふれてトレースの4割以上が欠けた。2%では1つも欠けなかった。速さはあまり戻らない。
