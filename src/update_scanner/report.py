import json
from dataclasses import asdict

from .classify import ACT_NOW, CAN_UPDATE, PINNED, SEVERITY_RANK, SHOULD_UPDATE, STATUSES, WAITING_UPSTREAM
from .scan import LAYERS

TITLES = {
    ACT_NOW: "Act now",
    SHOULD_UPDATE: "Should update",
    CAN_UPDATE: "Can update",
    WAITING_UPSTREAM: "Waiting for upstream",
    PINNED: "Pinned",
}
MAX_LISTED_IDS = 5


def escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def priority(finding):
    return (STATUSES.index(finding.status) + 1) * 10 + 4 - max(SEVERITY_RANK.get(finding.severity, 0), 0)


def labels(**values):
    return "{" + ",".join(f'{k}="{escape(v)}"' for k, v in values.items()) + "}"


def finding_line(name, f):
    return (
        name
        + labels(
            host=f.host,
            layer=f.layer,
            target=f.target,
            component=f.component,
            installed=f.installed,
            fixed=f.fixed,
            latest=f.latest,
            status=f.status,
            severity=f.severity,
            cves="" if f.packages else " ".join(f.vulnerabilities),
            note=f.pin_reason or f.note,
            priority=priority(f),
        )
        + f" {len(f.vulnerabilities)}"
    )


def metrics(results, state, finished_at, duration):
    lines = []

    def family(name, kind, help_text):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {kind}")

    family("update_findings", "gauge", "Findings per host, layer and status.")
    for result in results:
        for layer in LAYERS:
            for status in STATUSES:
                count = sum(1 for f in result.findings if f.layer == layer and f.status == status)
                lines.append(f"update_findings{labels(host=result.host, layer=layer, status=status)} {count}")

    family("update_finding", "gauge", "One series per finding, the value is the number of vulnerabilities.")
    for result in results:
        for f in result.findings:
            lines.append(finding_line("update_finding", f))

    family(
        "update_image_package_finding",
        "gauge",
        "Packages with findings in public images, behind their update_finding of the image.",
    )
    for result in results:
        for image in result.images:
            for f in image.details:
                lines.append(finding_line("update_image_package_finding", f))

    family(
        "update_upstream_fix_waiting_days",
        "gauge",
        "Days the oldest fix of each severity has waited for a release of a public image on its newest tag.",
    )
    for result in results:
        for image in result.images:
            for severity, days in sorted(image.waiting_days.items()):
                lines.append(
                    f"update_upstream_fix_waiting_days{labels(host=image.host, target=image.target, severity=severity)} {days}"
                )

    family("update_unfixed_minor_vulnerabilities", "gauge", "Low or unknown severity vulnerabilities without a fix.")
    for result in results:
        for layer, count in sorted(result.unfixed_minor.items()):
            lines.append(f"update_unfixed_minor_vulnerabilities{labels(host=result.host, layer=layer)} {count}")

    family("update_os_eol_days", "gauge", "Days until the OS release loses regular or security support.")
    for result in results:
        for support, days in sorted(result.eol_days.items()):
            lines.append(
                f"update_os_eol_days{labels(host=result.host, release=result.release, support=support)} {days}"
            )

    family("update_reboot_required", "gauge", "1 when the host needs a reboot for installed updates.")
    for result in results:
        if result.reboot_required is not None:
            lines.append(f"update_reboot_required{labels(host=result.host)} {int(result.reboot_required)}")

    family("update_running_containers", "gauge", "Running containers seen on the host.")
    for result in results:
        lines.append(f"update_running_containers{labels(host=result.host)} {result.containers}")

    family("update_scan_errors", "gauge", "Errors of the last scan per host and layer.")
    for result in results:
        for layer in LAYERS:
            lines.append(
                f"update_scan_errors{labels(host=result.host, layer=layer)} {len(result.errors.get(layer, []))}"
            )

    family("update_scan_last_success_timestamp_seconds", "gauge", "When each host and layer was last scanned.")
    for (host, layer), stamp in sorted(state.items()):
        lines.append(f"update_scan_last_success_timestamp_seconds{labels(host=host, layer=layer)} {stamp:.0f}")

    family("update_scan_last_run_timestamp_seconds", "gauge", "When the last scan finished.")
    lines.append(f"update_scan_last_run_timestamp_seconds {finished_at:.0f}")
    family("update_scan_duration_seconds", "gauge", "How long the last scan took.")
    lines.append(f"update_scan_duration_seconds {duration:.1f}")
    return "\n".join(lines) + "\n"


def as_json(results, finished_at):
    return json.dumps(
        {
            "finished_at": finished_at,
            "hosts": [
                {
                    "host": r.host,
                    "release": r.release,
                    "eol_days": r.eol_days,
                    "reboot_required": r.reboot_required,
                    "errors": r.errors,
                    "findings": [asdict(f) for f in sorted(r.findings, key=sort_key)],
                    "image_packages": [asdict(f) for i in r.images for f in sorted(i.details, key=sort_key)],
                    "upstream_fix_waiting_days": {i.target: i.waiting_days for i in r.images if i.waiting_days},
                }
                for r in results
            ],
        },
        indent=2,
    )


def sort_key(finding):
    return (STATUSES.index(finding.status), finding.host, finding.layer, finding.target, finding.component)


def cell(value):
    return str(value).replace("|", "\\|")


def markdown(results, finished_at_text):
    findings = sorted((f for r in results for f in r.findings), key=sort_key)
    lines = [f"# Update report, {finished_at_text}", ""]
    for r in results:
        eol_text = ", ".join(f"{k} support {v} days" for k, v in sorted(r.eol_days.items()))
        lines.append(
            f"- **{r.host}**: {r.release or 'unknown'}"
            + (f" ({eol_text})" if eol_text else "")
            + (", reboot required" if r.reboot_required else "")
        )
        for layer, messages in sorted(r.errors.items()):
            for message in messages:
                lines.append(f"  - scan error ({layer}): {message}")
    for status in STATUSES:
        group = [f for f in findings if f.status == status]
        if group:
            lines += ["", f"## {TITLES[status]} ({len(group)})", ""] + table(group)
    details = sorted((f for r in results for i in r.images for f in i.details), key=sort_key)
    if details:
        lines += ["", f"## Packages in public images ({len(details)})", ""] + table(details)
    return "\n".join(lines) + "\n"


def table(findings):
    lines = [
        "| Host | Layer | Target | Component | Installed | Fixed | Latest | Severity | CVEs | Note |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        if f.packages:
            ids = f"{len(f.vulnerabilities)} in {f.packages} packages"
        else:
            ids = ", ".join(f.vulnerabilities[:MAX_LISTED_IDS])
            if len(f.vulnerabilities) > MAX_LISTED_IDS:
                ids += f" (+{len(f.vulnerabilities) - MAX_LISTED_IDS})"
        lines.append(
            "| "
            + " | ".join(
                cell(v)
                for v in (
                    f.host,
                    f.layer,
                    f.target,
                    f.component,
                    f.installed,
                    f.fixed,
                    f.latest,
                    f.severity,
                    ids,
                    f.pin_reason or f.note,
                )
            )
            + " |"
        )
    return lines
