from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import date
from fnmatch import fnmatchcase

ACT_NOW = "act_now"
SHOULD_UPDATE = "should_update"
CAN_UPDATE = "can_update"
WAITING_UPSTREAM = "waiting_upstream"
PINNED = "pinned"
STATUSES = (ACT_NOW, SHOULD_UPDATE, CAN_UPDATE, WAITING_UPSTREAM, PINNED)

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0, "": -1}
SERIOUS = ("CRITICAL", "HIGH")
SUPPORT_WARN_DAYS = 90


@dataclass(frozen=True)
class Finding:
    host: str
    layer: str
    target: str
    component: str
    installed: str
    status: str
    severity: str = ""
    fixed: str = ""
    latest: str = ""
    vulnerabilities: tuple = ()
    note: str = ""
    pin_reason: str = ""
    packages: int = 0

    def key(self):
        return (self.host, self.layer, self.target, self.component)


@dataclass
class PublicImage:
    host: str
    target: str
    repo: str
    tag: str
    newer: str | None
    major: str | None
    vulns: list
    support: dict | None = None
    details: list = field(default_factory=list)
    waiting_days: dict = field(default_factory=dict)

    @property
    def support_days(self):
        return self.support["days"] if self.support else None

    @property
    def line_ended(self):
        return self.support_days is not None and self.support_days < 0

    @property
    def line_ending(self):
        return self.support_days is not None and self.support_days < SUPPORT_WARN_DAYS

    @property
    def update(self):
        return self.newer or (self.major if self.line_ending else None)


@dataclass
class PackageVulns:
    package: str
    installed: str
    vulns: list = field(default_factory=list)


def group_by_package(vulns, library=None):
    packages = {}
    for vuln in vulns:
        if library is not None and vuln.library != library:
            continue
        entry = packages.setdefault((vuln.package, vuln.installed), PackageVulns(vuln.package, vuln.installed))
        entry.vulns.append(vuln)
    return list(packages.values())


def top_severity(vulns):
    return max((v.severity for v in vulns), key=lambda s: SEVERITY_RANK.get(s, 0), default="")


def package_status(vulns, upgradable, actionable):
    fixed = [v for v in vulns if v.fixed]
    unfixed = [v for v in vulns if not v.fixed]
    if any(v.severity in SERIOUS for v in fixed):
        return ACT_NOW if actionable else SHOULD_UPDATE
    if any(v.severity == "MEDIUM" for v in fixed) or any(v.severity in SERIOUS for v in unfixed):
        return SHOULD_UPDATE
    if fixed or upgradable:
        return CAN_UPDATE
    return None


def fixed_version(vulns):
    ranked = sorted((v for v in vulns if v.fixed), key=lambda v: -SEVERITY_RANK.get(v.severity, 0))
    return ranked[0].fixed if ranked else ""


def package_finding(host, layer, target, package, upgrade, actionable):
    status = package_status(package.vulns, upgrade is not None, actionable)
    if status is None:
        return None
    relevant = [v for v in package.vulns if v.fixed or v.severity in SERIOUS + ("MEDIUM",)] or package.vulns
    return Finding(
        host=host,
        layer=layer,
        target=target,
        component=package.package,
        installed=package.installed,
        status=status,
        severity=top_severity(relevant),
        fixed=fixed_version(package.vulns),
        latest=upgrade.candidate if upgrade else "",
        vulnerabilities=tuple(sorted({v.id for v in relevant})),
    )


def unfixed_minor_count(packages):
    return sum(1 for p in packages for v in p.vulns if not v.fixed and v.severity not in SERIOUS + ("MEDIUM",))


def pin_matches(pin, finding):
    for name in ("host", "layer", "target", "component"):
        pattern = pin.get(name)
        if pattern is not None and not fnmatchcase(getattr(finding, name), pattern):
            return False
    return True


def apply_pins(findings, pins, today):
    result = []
    for finding in findings:
        pin = next((p for p in pins if pin_matches(p, finding)), None)
        if pin and date.fromisoformat(pin["until"]) >= today:
            finding = replace(finding, status=PINNED, pin_reason=f"{pin['reason']} (until {pin['until']})")
        result.append(finding)
    return result


def summarize_image(image, waited_days):
    open_details = [f for f in image.details if f.status != PINNED]
    components = {f.component for f in open_details}
    ids = tuple(sorted({i for f in open_details for i in f.vulnerabilities}))
    statuses = {f.status for f in open_details}
    summary = {
        "host": image.host,
        "layer": "container",
        "target": image.target,
        "component": image.repo,
        "installed": image.tag,
        "severity": top_severity(open_details),
        "vulnerabilities": ids,
        "packages": len(components),
    }
    if image.newer:
        status = next((s for s in (ACT_NOW, SHOULD_UPDATE) if s in statuses), CAN_UPDATE)
        return Finding(**summary, status=status, latest=image.newer)
    if image.line_ending:
        status = ACT_NOW if ACT_NOW in statuses else SHOULD_UPDATE
        return Finding(**summary, status=status, latest=image.major, note=support_note(image))
    if not open_details:
        if image.major:
            return Finding(**summary, status=CAN_UPDATE, latest=image.major, note=support_note(image))
        return None
    image.details = [f if f.status == PINNED else replace(f, status=WAITING_UPSTREAM) for f in image.details]
    fixes = fixed_severities(v for v in image.vulns if v.fixed and v.package in components)
    for severity in set(fixes.values()):
        image.waiting_days[severity] = max(waited_days.get(i, 0) for i, s in fixes.items() if s == severity)
    note = waiting_note(fixes, max(image.waiting_days.values(), default=None))
    if image.major:
        note = f"{support_note(image)}; {note.removeprefix('no newer tag; ')}"
    return Finding(**summary, status=WAITING_UPSTREAM, latest=image.major or "", note=note)


def support_note(image):
    end = image.support.get("end") if image.support else None
    if image.line_ended:
        support = f"support ended {end}"
    elif image.line_ending:
        support = f"support ends {end}"
    elif end:
        support = f"newest of its line, supported until {end}"
    elif image.support:
        support = "newest of its line, supported"
    else:
        support = "newest of its line, support unknown"
    return f"{support}; new major version {image.major}"


def fix_wait_days(image, seen_before, seen_now, now):
    days = {}
    for v in image.vulns:
        if v.fixed:
            key = f"{image.repo} {v.id}"
            first = seen_now.setdefault(key, seen_before.get(key, now))
            days[v.id] = int((now - first) // 86400)
    return days


def fixed_severities(vulns):
    worst = {}
    for v in vulns:
        if SEVERITY_RANK.get(v.severity, 0) > SEVERITY_RANK.get(worst.get(v.id, ""), -1):
            worst[v.id] = v.severity
    return worst


def waiting_note(fixes, oldest_days):
    counts = Counter(fixes.values())
    parts = [f"{counts[s]} {s.lower()}" for s in sorted(counts, key=lambda s: -SEVERITY_RANK.get(s, 0))]
    if not parts:
        return "no newer tag; no fix released anywhere yet"
    note = f"no newer tag; {', '.join(parts)} fixed upstream but not in a release"
    if oldest_days is not None:
        note += f"; oldest fix waiting {oldest_days} days"
    return note
