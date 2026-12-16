# update-scanner

A daily update and vulnerability report for Debian hosts and the Docker
containers running on them. It only reads: it never installs or changes
anything on a host.

Once a day it fetches from every host, over a restricted SSH login, the
installed Debian packages, the running containers and the SBOMs of locally
built images. It scans them with [Trivy](https://trivy.dev), looks up newer
image tags with [regctl](https://github.com/regclient/regclient) and support
dates on [endoflife.date](https://endoflife.date), and sorts every finding by
what to do about it. The result is served as Prometheus metrics, Markdown
and JSON.

![A Grafana dashboard built on the scanner's metrics](docs/grafana-dashboard.png)

## Example output

[examples/](examples/) holds the output of one real scan of two hosts, a
Debian 13 server and a Raspberry Pi on Debian 12. It's shortened to a few
findings per image and anonymized: host names, locally built images and the
registry are replaced.

| File | Served at | What it shows |
|---|---|---|
| [report.md](examples/report.md) | `/report.md` | The report to read: the hosts' releases and support, then one table per status, worst first |
| [report.json](examples/report.json) | `/report.json` | The same per host, for scripts |
| [metrics.prom](examples/metrics.prom) | `/metrics` | What Prometheus scrapes, see [Metrics](#metrics) |

Things to look for in it:

- **Should update** has only the two things to act on: the server's pending
  reboot and the Pi's Debian release.
- **Waiting for upstream** lists packages of the locally built images
  (`example/collector`, `example/car-api`, the scanner itself) with a high
  vulnerability that Debian has not fixed yet. Once there is a fix they turn
  `act_now`, and a rebuild brings it. It also has `node:22.23.5-alpine`, the
  newest Node 22 image: its fixes are in no release yet, and Node 26 is a new
  major. Node 22 is supported until 2027-04-30, so it waits (see
  [New major versions](#new-major-versions-and-support)).
- **Pinned** has `grafana/grafana:13.3.3`, whose newer tag 13.4.0 brings
  nearly the same vulnerabilities, held back until a date.
- The Pi's Debian 12 is past regular support (`-151 days`) but has LTS security
  support for 569 more days: a `should_update` release finding.

The screenshot above is an example of the dashboard.

## What it checks

| Layer | What |
|---|---|
| `os` | Debian packages on the host (`/var/lib/dpkg/status`), plus `apt list --upgradable` |
| `release` | The Debian release's support end and a pending reboot |
| `container` | OS packages in every running image, and newer tags of the same pattern in its registry |
| `library` | Language packages in the images (Python, Go, …) |

Public images are pulled by digest from their registry. Images without a
registry digest (built and loaded locally) are scanned from a CycloneDX SBOM
that the host provides; a running local image without an SBOM is a scan error.

## Status of a finding

| Status | Meaning |
|---|---|
| `act_now` | A critical or high vulnerability with a fix you can get (`apt`, a rebuild, a newer tag in the image's major line) |
| `should_update` | A medium vulnerability with a fix; a release or major line close to or past its support end; a pending reboot |
| `can_update` | A newer version that fixes nothing above low severity, as far as known |
| `waiting_upstream` | A critical or high vulnerability without a fix, or a public image on the newest tag of its line whose fixes are in no release yet; nothing to do but wait |
| `pinned` | Matches a pin whose `until` date has not passed |

## New major versions and `support`

A new major version is a migration, not a routine update: going from
`node:22` to `node:26` or from `postgres:16` to `postgres:17` can break the
application or need a data upgrade. So the scanner never treats a new major
as the fix for an image's vulnerabilities while the image's own major line is
still supported. It looks for updates in two steps:

1. **A newer tag in the same line.** `node:22.23.4-alpine` with
   `22.23.5-alpine` in the registry is an ordinary update: the finding names
   `22.23.5-alpine`, with the status of the worst package it fixes.
2. **Only on the newest tag of its line**, with a newer major in the registry,
   does it ask whether the line is still supported. This is what `support` is
   for.

`support` maps an image repository to a product on
[endoflife.date](https://endoflife.date):

```json
"support": {
  "node": "nodejs",
  "postgres": "postgresql",
  "timescale/timescaledb-ha": "postgresql"
}
```

The scanner takes the first number of the running tag as the release, asks
`https://endoflife.date/api/v1/products/<product>/releases/<release>`, and uses
the end of security support (`eolFrom`):

| Running image | Repository → product | Release asked for | Answer (`eolFrom`) |
|---|---|---|---|
| `node:22.23.5-alpine` | `node` → `nodejs` | `nodejs` 22 | 2027-04-30 |
| `postgres:16.11-alpine` | `postgres` → `postgresql` | `postgresql` 16 | 2028-11-09 |
| `timescale/timescaledb-ha:pg16.16-ts2.32.2` | `timescale/timescaledb-ha` → `postgresql` | `postgresql` 16 | 2028-11-09 |

The last row maps an image to a product other than itself: TimescaleDB's tags
start with the PostgreSQL major, and the PostgreSQL line is what decides how
long the image gets fixes.

### What the answer does

Take `node:22.23.5-alpine`, the newest Node 22 tag, with `node:26.1.0` in the
registry and a fixed high vulnerability in OpenSSL that no Node 22 image
contains yet:

| Node 22's support end is … | Status | Note in the report |
|---|---|---|
| More than 90 days away (2027-04-30, seen in December 2026) | `waiting_upstream`: the next 22.x image will bring the fix; nothing to do but wait | `newest of its line, supported until 2027-04-30; new major version 26.1.0; 1 high fixed upstream but not in a release; oldest fix waiting 12 days` |
| Within 90 days (seen in February 2027) | `should_update`: time to plan the migration to 26 | `support ends 2027-04-30; new major version 26.1.0` |
| Passed (seen in May 2027) | `act_now`: no 22.x release will ever bring the fix | `support ended 2027-04-30; new major version 26.1.0` |

After the support end, `act_now` needs a fixed critical or high
vulnerability; with only medium or low ones it is `should_update`. On a
supported line without any vulnerability, the new major is listed as
`can_update`.

### Without an entry

A repository missing from `support` has unknown support. On the newest tag of
its line it is `waiting_upstream` with the note `newest of its line, support
unknown; new major version …`, whatever the date: the scanner cannot tell
that the line has ended. Watch `update_upstream_fix_waiting_days` for those
images (a fix that waits for months is a hint that the line is abandoned), or
add the product.

### Choosing a product

- **The key is the repository exactly as the container references it**,
  without the tag: `node`, `timescale/timescaledb-ha`,
  `ghcr.io/example/app`. An image run as `docker.io/library/node:22` needs the
  key `docker.io/library/node`.
- **The product's releases must be named by the major number alone.**
  endoflife.date names `nodejs` and `postgresql` releases `22` and `16`, which
  matches the tag's first number. It names `redis` releases `7.4`, `mariadb`
  `11.4` and `traefik` `3.6`: the scanner would ask for `redis` release `7`,
  get a 404, and report a scan error. Leave such images out.
- **Date tags don't work.** For `2026.12.0` the release would be `2026`.
- Check a mapping before adding it:
  `curl https://endoflife.date/api/v1/products/nodejs/releases/22`
  must answer 200 with an `eolFrom` date. A product without an `eolFrom` date
  counts as supported.

A failed lookup (wrong product, network error) is a scan error for the host's
`container` layer, and the image is treated as if it had no entry. Each
product and release is asked once per scan.

## Host setup

The scanner logs in as a user (default `scanner`) whose key is restricted to
one command:

```
command="/usr/local/bin/update-scanner-ssh",from="<scanner address>",restrict ssh-ed25519 AAAA... update-scanner
```

Install the two scripts from [host/](host/):

| File | Install as | Does |
|---|---|---|
| `update-scanner-ssh` | `/usr/local/bin/update-scanner-ssh`, 0755 | Accepts one word from `SSH_ORIGINAL_COMMAND` and runs the feed with sudo |
| `update-scanner-feed` | `/usr/local/bin/update-scanner-feed`, 0755, owned by root | Prints one feed |

and allow exactly the five feeds in sudoers:

```
scanner ALL=(root) NOPASSWD: /usr/local/bin/update-scanner-feed os, /usr/local/bin/update-scanner-feed packages, /usr/local/bin/update-scanner-feed upgradable, /usr/local/bin/update-scanner-feed containers, /usr/local/bin/update-scanner-feed sboms
```

| Feed | Prints |
|---|---|
| `os` | `/etc/os-release`, plus `KERNEL`, `ARCH` and `REBOOT_REQUIRED` |
| `packages` | `/var/lib/dpkg/status` |
| `upgradable` | `apt list --upgradable` |
| `containers` | One tab-separated line per running container: name, image, image ID, repo digests, platform |
| `sboms` | A tar of the SBOM directory |

The SBOM directory defaults to `/var/lib/update-scanner/sbom`. Set
`SBOM_DIR=<path>` in `/etc/update-scanner/feed.conf` (root-owned, it is
sourced by the feed) to use another one. Name each SBOM after its image with
`/`, `:` and `@` replaced by `_`, plus `.cdx.json`:

```sh
trivy image --image-src docker --format cyclonedx my_app:1a2b3c4 > /var/lib/update-scanner/sbom/my_app_1a2b3c4.cdx.json
```

## Configuration

A JSON file, `/config/config.json` by default (`--config` or
`UPDATE_SCANNER_CONFIG`):

```json
{
  "port": 9108,
  "run_at": "04:30",
  "work_dir": "/data",
  "cache_dir": "/data/trivy",
  "key_file": "/run/secrets/update_scanner_ssh_key",
  "known_hosts": "/data/known_hosts",
  "hosts": [
    {"name": "server", "address": "192.0.2.10"},
    {"name": "pi", "address": "192.0.2.20", "user": "scanner", "port": 22}
  ],
  "pins": [
    {"target": "mariadb:*", "component": "stdlib", "until": "2027-03-31", "reason": "only used at start"}
  ],
  "support": {"node": "nodejs", "postgres": "postgresql"}
}
```

| Key | Meaning |
|---|---|
| `port` | HTTP port |
| `run_at` | Daily scan time (local time, `TZ`); a scan also runs at start when the last one is older than 24 hours |
| `work_dir` | State, fetched SBOMs and the outputs |
| `cache_dir` | Trivy's database and cache, about 2 GB |
| `key_file`, `known_hosts` | The SSH key and known hosts file (new host keys are accepted on first contact) |
| `hosts` | `name` and `address`, optional `user` and `port`; or `command`, a list run with the feed word appended, instead of SSH |
| `pins` | Shell patterns on any of `host`, `layer`, `target`, `component`, with `until` (date) and `reason` |
| `support` | Image repository → endoflife.date product, see [New major versions and `support`](#new-major-versions-and-support) |

## Running

```sh
docker run -d --name update-scanner --read-only --cap-drop ALL \
  -v ./config.json:/config/config.json:ro \
  -v update-scanner-data:/data \
  -v ./id_ed25519:/run/secrets/update_scanner_ssh_key:ro \
  -e HOME=/data/home -e TMPDIR=/data/tmp \
  update-scanner:<tag>
```

The container runs as uid 10001; the key and the data directory must be
readable by it. `python -m update_scanner --once` runs one scan and exits.

| Path | Content |
|---|---|
| `/metrics` | Prometheus metrics |
| `/report.md`, `/report.json` | The last scan, worst findings first |
| `/healthz` | `ok` |

## Metrics

| Metric | Labels |
|---|---|
| `update_findings` | `host`, `layer`, `status` |
| `update_finding` | `host`, `layer`, `target`, `component`, `installed`, `fixed`, `latest`, `status`, `severity`, `cves`, `note`, `priority`; one series per finding |
| `update_image_package_finding` | As `update_finding`, one series per package of a public image |
| `update_upstream_fix_waiting_days` | `host`, `target`, `severity` |
| `update_unfixed_minor_vulnerabilities` | `host`, `layer` |
| `update_os_eol_days` | `host`, `release`, `support` |
| `update_reboot_required`, `update_running_containers` | `host` |
| `update_scan_errors`, `update_scan_last_success_timestamp_seconds` | `host`, `layer` |
| `update_scan_last_run_timestamp_seconds`, `update_scan_duration_seconds` | |

## Development

```sh
make venv            # .venv with pytest and ruff
make lint test
make image           # update-scanner:<version>, PLATFORM=linux/amd64 by default
make push REGISTRY=registry.example.com
```

GitHub Actions runs the same checks and the image build on every pull request,
push to `main` and `v*` tag.

On a commit tagged `v1.2.3` the image is `update-scanner:1.2.3`. Any other
commit, or a working tree with uncommitted changes, gets the commit hash
(`update-scanner:1a2b3c4`, `1a2b3c4-dirty`), and `make push` refuses dirty
builds.

Trivy and regctl are built from source, from the released versions in
`docker/Dockerfile`, with the newest Go and `golang.org/x/net`. Their official
binaries only get Go security fixes with their own next release. To take new
ones, raise the `golang` image, `GO_NET_VERSION`, `TRIVY_VERSION` or
`REGCTL_VERSION` there; the first build takes about three minutes.

`make image` rebuilds the final stage without the layer cache, so every
image has the current Debian fixes even on an unchanged base tag. A rebuild
only for those fixes is a new patch release, so a version tag always names
one image.

To release: set `version` in `pyproject.toml`, commit, tag the commit
`v<version>`, push both, then build and push the image from that tag.

## License

[MIT](LICENSE)
