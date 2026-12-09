# Update report, 2026-12-09 12:07

- **server**: debian 13 (regular support 609 days, security support 1299 days), reboot required
- **pi**: debian 12 (regular support -151 days, security support 569 days)

## Should update (15)

| Host | Layer | Target | Component | Installed | Fixed | Latest | Severity | CVEs | Note |
|---|---|---|---|---|---|---|---|---|---|
| pi | container | example/car-api:v3.7.10-local | bsdutils | 1:2.38.1-5+deb12u3 |  |  | HIGH | CVE-2026-13595, CVE-2026-27456, CVE-2026-3184, CVE-2026-53613 |  |
| pi | container | example/car-api:v3.7.10-local | curl | 7.88.1-10+deb12u15 |  |  | HIGH | CVE-2026-10536, CVE-2026-11856, CVE-2026-12064, CVE-2026-1965, CVE-2026-19931 (+11) |  |
| pi | container | example/car-api:v3.7.10-local | gzip | 1.12-1 |  |  | HIGH | CVE-2026-41991, CVE-2026-41992 |  |
| pi | container | example/car-api:v3.7.10-local | libacl1 | 2.3.1-3 |  |  | HIGH | CVE-2026-54369, CVE-2026-54370 |  |
| pi | container | example/collector:4f2c9e1 | bsdutils | 1:2.38.1-5+deb12u3 |  |  | HIGH | CVE-2026-13595, CVE-2026-27456, CVE-2026-3184, CVE-2026-53613 |  |
| pi | container | example/collector:4f2c9e1 | gzip | 1.12-1 |  |  | HIGH | CVE-2026-41991, CVE-2026-41992 |  |
| pi | container | example/collector:4f2c9e1 | krb5-locales | 1.20.1-2+deb12u5 |  |  | HIGH | CVE-2026-107364, CVE-2026-107708, CVE-2026-107778, CVE-2026-107884, CVE-2026-111423 (+14) |  |
| pi | container | example/collector:4f2c9e1 | libacl1 | 2.3.1-3 |  |  | HIGH | CVE-2026-54369, CVE-2026-54370 |  |
| pi | container | example/collector:4f2c9e1 | libblkid1 | 2.38.1-5+deb12u3 |  |  | HIGH | CVE-2026-13595, CVE-2026-27456, CVE-2026-3184, CVE-2026-53613 |  |
| pi | release | host | debian | 12 |  |  |  |  | regular support ended 2026-07-11, LTS security updates until 2028-06-30 |
| server | container | registry.example.com/update-scanner:1.0.0 | bsdutils | 1:2.41.5-0+deb13u1 |  |  | HIGH | CVE-2026-3184, CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410 |  |
| server | container | registry.example.com/update-scanner:1.0.0 | libacl1 | 2.3.2-2+b1 |  |  | HIGH | CVE-2026-54369, CVE-2026-54370 |  |
| server | container | registry.example.com/update-scanner:1.0.0 | libblkid1 | 2.41.5-0+deb13u1 |  |  | HIGH | CVE-2026-3184, CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410 |  |
| server | container | registry.example.com/update-scanner:1.0.0 | liblastlog2-2 | 2.41.5-0+deb13u1 |  |  | HIGH | CVE-2026-3184, CVE-2026-76642, CVE-2026-78408, CVE-2026-78409, CVE-2026-78410 |  |
| server | release | host | kernel | 6.12.121+deb13-amd64 |  |  |  |  | reboot required to run the installed updates |

## Can update (6)

| Host | Layer | Target | Component | Installed | Fixed | Latest | Severity | CVEs | Note |
|---|---|---|---|---|---|---|---|---|---|
| pi | os | host | bsdextrautils | 2.38.1-5+deb12u3 |  | 2.38.1-5+deb12u4 |  |  |  |
| pi | os | host | bsdutils | 1:2.38.1-5+deb12u3 |  | 1:2.38.1-5+deb12u4 |  |  |  |
| pi | os | host | chromium | 1:155.0.8059.79-1~deb12u1+rpt1 |  | 1:156.0.8078.129-1~deb12u1+rpt1 |  |  |  |
| pi | os | host | chromium-common | 1:155.0.8059.79-1~deb12u1+rpt1 |  | 1:156.0.8078.129-1~deb12u1+rpt1 |  |  |  |
| pi | os | host | chromium-l10n | 1:155.0.8059.79-1~deb12u1+rpt1 |  | 1:156.0.8078.129-1~deb12u1+rpt1 |  |  |  |
| server | container | burningalchemist/sql_exporter:0.24.14 | burningalchemist/sql_exporter | 0.24.14 |  | 0.25.0 | UNKNOWN | 7 in 3 packages |  |

## Waiting for upstream (9)

| Host | Layer | Target | Component | Installed | Fixed | Latest | Severity | CVEs | Note |
|---|---|---|---|---|---|---|---|---|---|
| pi | container | prom/node-exporter:v1.13.1 | prom/node-exporter | v1.13.1 |  |  | UNKNOWN | 7 in 3 packages | no newer tag; 7 unknown fixed upstream but not in a release; oldest fix waiting 3 days |
| pi | container | traefik:v3.8.1 | traefik | v3.8.1 |  |  | HIGH | 20 in 8 packages | no newer tag; 3 high, 6 medium, 5 low, 6 unknown fixed upstream but not in a release; oldest fix waiting 1 days |
| server | container | mariadb:10.11.20-noble | mariadb | 10.11.20-noble |  | 12.3.4-noble | MEDIUM | 20 in 13 packages | newest of its line, support unknown; new major version 12.3.4-noble; 18 medium fixed upstream but not in a release; oldest fix waiting 2 days |
| server | container | nginxinc/nginx-unprivileged:1.31.7-alpine | nginxinc/nginx-unprivileged | 1.31.7-alpine |  |  | CRITICAL | 65 in 14 packages | no newer tag; 1 critical, 20 high, 14 medium, 30 low fixed upstream but not in a release; oldest fix waiting 3 days |
| server | container | node:22.23.5-alpine | node | 22.23.5-alpine |  | 26.14.0-alpine | CRITICAL | 64 in 17 packages | newest of its line, supported until 2027-04-30; new major version 26.14.0-alpine; 1 critical, 36 high, 21 medium, 6 low fixed upstream but not in a release; oldest fix waiting 2 days |
| server | container | postgres:18.7-alpine | postgres | 18.7-alpine |  | 19.0-alpine | CRITICAL | 92 in 8 packages | newest of its line, supported until 2030-11-14; new major version 19.0-alpine; 1 critical, 35 high, 39 medium, 11 low, 6 unknown fixed upstream but not in a release; oldest fix waiting 2 days |
| server | container | prom/prometheus:v3.16.0 | prom/prometheus | v3.16.0 |  |  | HIGH | 10 in 3 packages | no newer tag; 1 high, 2 medium, 7 unknown fixed upstream but not in a release; oldest fix waiting 3 days |
| server | container | timescale/timescaledb-ha:pg16.16-ts2.32.2 | timescale/timescaledb-ha | pg16.16-ts2.32.2 |  | pg18.7-ts2.32.2 | CRITICAL | 140 in 17 packages | newest of its line, supported until 2028-11-09; new major version pg18.7-ts2.32.2; 1 critical, 46 high, 76 medium, 5 low, 8 unknown fixed upstream but not in a release; oldest fix waiting 2 days |
| server | container | traefik:v3.8.1 | traefik | v3.8.1 |  |  | HIGH | 20 in 8 packages | no newer tag; 3 high, 6 medium, 5 low, 6 unknown fixed upstream but not in a release; oldest fix waiting 1 days |

## Pinned (3)

| Host | Layer | Target | Component | Installed | Fixed | Latest | Severity | CVEs | Note |
|---|---|---|---|---|---|---|---|---|---|
| server | container | grafana/grafana:13.3.3 | grafana/grafana | 13.3.3 |  | 13.4.0 | HIGH | 26 in 13 packages | 13.4.0 has nearly the same fixable vulnerabilities; waiting for 13.4.1 (until 2027-01-09) |
| server | library | mariadb:10.11.20-noble | golang.org/x/sys | v0.1.0 | 0.44.0 |  | UNKNOWN | CVE-2026-39824 | gosu in every official image; it only drops privileges at start (until 2027-03-31) |
| server | library | mariadb:10.11.20-noble | stdlib | v1.24.6 | 1.24.13, 1.25.7, 1.26.0-rc.3 |  | CRITICAL | CVE-2025-47912, CVE-2025-58183, CVE-2025-58185, CVE-2025-58186, CVE-2025-58187 (+60) | gosu in every official image is built with Go 1.24.6; it only drops privileges at start (until 2027-03-31) |

## Packages in public images (33)

| Host | Layer | Target | Component | Installed | Fixed | Latest | Severity | CVEs | Note |
|---|---|---|---|---|---|---|---|---|---|
| server | container | grafana/grafana:13.3.3 | busybox | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | grafana/grafana:13.3.3 | busybox-binsh | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | grafana/grafana:13.3.3 | libcrypto3 | 3.5.9-r0 | 3.5.10-r0 |  | HIGH | CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 (+7) |  |
| server | library | burningalchemist/sql_exporter:0.24.14 | golang.org/x/crypto | v0.58.0 | 0.58.1-0.20261009181718-2f1f834330b2 |  | UNKNOWN | GO-2026-5932 |  |
| server | library | burningalchemist/sql_exporter:0.24.14 | golang.org/x/net | v0.62.0 | 0.64.0 |  | UNKNOWN | CVE-2026-97044, CVE-2026-97047 |  |
| server | library | burningalchemist/sql_exporter:0.24.14 | stdlib | v1.26.11 | 1.26.12, 1.27.5 |  | UNKNOWN | CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 (+1) |  |
| pi | container | traefik:v3.8.1 | busybox | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| pi | container | traefik:v3.8.1 | busybox-binsh | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| pi | container | traefik:v3.8.1 | libcrypto3 | 3.5.9-r0 | 3.5.10-r0 |  | HIGH | CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 (+7) |  |
| pi | library | prom/node-exporter:v1.13.1 | golang.org/x/crypto | v0.58.0 | 0.58.1-0.20261009181718-2f1f834330b2 |  | UNKNOWN | GO-2026-5932 |  |
| pi | library | prom/node-exporter:v1.13.1 | golang.org/x/net | v0.62.0 | 0.64.0 |  | UNKNOWN | CVE-2026-97044, CVE-2026-97047 |  |
| pi | library | prom/node-exporter:v1.13.1 | stdlib | v1.27.4 | 1.26.12, 1.27.5 |  | UNKNOWN | CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 (+1) |  |
| server | container | mariadb:10.11.20-noble | bsdutils | 1:2.39.3-9ubuntu6.6 | 2.39.3-9ubuntu6.7 |  | MEDIUM | CVE-2026-76642 |  |
| server | container | mariadb:10.11.20-noble | libblkid1 | 2.39.3-9ubuntu6.6 | 2.39.3-9ubuntu6.7 |  | MEDIUM | CVE-2026-76642 |  |
| server | container | mariadb:10.11.20-noble | libdbi-perl | 1.643-4ubuntu0.5 | 1.643-4ubuntu0.6 |  | MEDIUM | CVE-2026-108518, CVE-2026-111879 |  |
| server | container | nginxinc/nginx-unprivileged:1.31.7-alpine | brotli-libs | 1.2.0-r1 | 1.2.1-r0 |  | CRITICAL | CVE-2026-111497 |  |
| server | container | nginxinc/nginx-unprivileged:1.31.7-alpine | busybox | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | nginxinc/nginx-unprivileged:1.31.7-alpine | busybox-binsh | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | node:22.23.5-alpine | busybox | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | node:22.23.5-alpine | busybox-binsh | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | node:22.23.5-alpine | libcrypto3 | 3.5.9-r0 | 3.5.10-r0 |  | HIGH | CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 (+7) |  |
| server | container | postgres:18.7-alpine | busybox | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | postgres:18.7-alpine | busybox-binsh | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | postgres:18.7-alpine | libcrypto3 | 3.5.9-r0 | 3.5.10-r0 |  | HIGH | CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 (+7) |  |
| server | container | timescale/timescaledb-ha:pg16.16-ts2.32.2 | libexpat1 | 2.4.7-1ubuntu0.11 | 2.4.7-1ubuntu0.13 |  | MEDIUM | CVE-2025-66382, CVE-2026-139881, CVE-2026-141595, CVE-2026-141596, CVE-2026-41080 |  |
| server | container | timescale/timescaledb-ha:pg16.16-ts2.32.2 | libmysqlclient21 | 8.0.46-0ubuntu0.22.04.5 | 8.0.46-0ubuntu0.22.04.6 |  | MEDIUM | CVE-2026-114949, CVE-2026-114950, CVE-2026-114951, CVE-2026-114952, CVE-2026-114953 (+1) |  |
| server | container | timescale/timescaledb-ha:pg16.16-ts2.32.2 | libopenjp2-7 | 2.4.0-6ubuntu0.5 | 2.4.0-6ubuntu0.6 |  | MEDIUM | CVE-2023-39328, CVE-2023-39329, CVE-2026-107080 |  |
| server | container | traefik:v3.8.1 | busybox | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | traefik:v3.8.1 | busybox-binsh | 1.37.0-r31 | 1.37.0-r32 |  | HIGH | CVE-2026-140044 |  |
| server | container | traefik:v3.8.1 | libcrypto3 | 3.5.9-r0 | 3.5.10-r0 |  | HIGH | CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-120666, CVE-2026-121482 (+7) |  |
| server | library | prom/prometheus:v3.16.0 | golang.org/x/crypto | v0.58.0 | 0.58.1-0.20261009181718-2f1f834330b2 |  | UNKNOWN | GO-2026-5932 |  |
| server | library | prom/prometheus:v3.16.0 | golang.org/x/net | v0.61.0 | 0.62.0 |  | HIGH | CVE-2026-78661, CVE-2026-97044, CVE-2026-97045, CVE-2026-97047 |  |
| server | library | prom/prometheus:v3.16.0 | stdlib | v1.27.3 | 1.26.11, 1.27.4 |  | MEDIUM | CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 (+2) |  |
