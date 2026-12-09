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
| `can_update` | A newer version without security relevance |
| `waiting_upstream` | A public image on the newest tag of its line whose fixes are in no release yet; nothing to do but wait |
| `pinned` | Matches a pin whose `until` date has not passed |

A new major version (`postgres` 18 → 19) is not counted as the update of an
image whose line is still supported; `support` in the configuration maps an
image repository to its endoflife.date product for that check.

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
| `support` | Image repository → endoflife.date product |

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
make image           # update-scanner:<commit>, PLATFORM=linux/amd64 by default
make push REGISTRY=registry.example.com
```

`make image` rebuilds the final stage without the layer cache, so every
image has the current Debian fixes even on an unchanged base tag.
