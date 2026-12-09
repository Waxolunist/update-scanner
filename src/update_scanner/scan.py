from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import classify, eol, tags
from . import feed as feeds
from .classify import CAN_UPDATE, PINNED, SHOULD_UPDATE, SUPPORT_WARN_DAYS, Finding, PublicImage

LAYERS = ("os", "release", "container", "library")


@dataclass
class HostResult:
    host: str
    findings: list = field(default_factory=list)
    errors: dict = field(default_factory=dict)
    scanned: set = field(default_factory=set)
    unfixed_minor: dict = field(default_factory=dict)
    release: str = ""
    eol_days: dict = field(default_factory=dict)
    reboot_required: bool | None = None
    containers: int = 0
    images: list = field(default_factory=list)

    def error(self, layer, message):
        self.errors.setdefault(layer, []).append(message)


class Scanner:
    def __init__(self, trivy, registry, work_dir, eol_fetch=eol.fetch, today=date.today, support_products=None):
        self.trivy = trivy
        self.registry = registry
        self.work_dir = Path(work_dir)
        self.eol_fetch = eol_fetch
        self.today = today
        self.support_products = support_products or {}
        self.support_dates = {}

    def scan_host(self, name, feed):
        result = HostResult(name)
        try:
            os_text = feed.text("os")
        except feeds.FeedError as e:
            for layer in LAYERS:
                result.error(layer, str(e))
            return result
        os_info = feeds.parse_os(os_text)
        self._release(result, os_info)
        self._packages(result, feed, os_text)
        self._containers(result, feed)
        return result

    def _release(self, result, os_info):
        product, version = os_info.get("ID", ""), os_info.get("VERSION_ID", "")
        result.release = f"{product} {version}".strip()
        result.reboot_required = os_info.get("REBOOT_REQUIRED") == "1"
        if result.reboot_required:
            result.findings.append(
                Finding(
                    host=result.host,
                    layer="release",
                    target="host",
                    component="kernel",
                    installed=os_info.get("KERNEL", ""),
                    status=SHOULD_UPDATE,
                    note="reboot required to run the installed updates",
                )
            )
        try:
            dates = self.eol_fetch(product, version)
        except Exception as e:
            result.error("release", f"end of life lookup for {result.release}: {e}")
            return
        today = self.today()
        result.eol_days = {support: eol.days_until(day, today) for support, day in dates.items() if day}
        regular, security = result.eol_days.get("regular"), result.eol_days.get("security")
        if security is not None and security < SUPPORT_WARN_DAYS:
            note = f"security support ends {dates['security']}"
        elif regular is not None and regular < 0:
            note = f"regular support ended {dates['regular']}, LTS security updates until {dates['security']}"
        else:
            note = ""
        if note:
            result.findings.append(
                Finding(
                    host=result.host,
                    layer="release",
                    target="host",
                    component=product,
                    installed=version,
                    status=SHOULD_UPDATE,
                    note=note,
                )
            )
        result.scanned.add("release")

    def _packages(self, result, feed, os_text):
        root = self.work_dir / "hosts" / result.host / "rootfs"
        try:
            status = feed.fetch("packages")
            upgrades = feeds.parse_upgradable(feed.text("upgradable"))
            (root / "etc").mkdir(parents=True, exist_ok=True)
            (root / "var/lib/dpkg").mkdir(parents=True, exist_ok=True)
            (root / "etc/os-release").write_text(os_text)
            (root / "var/lib/dpkg/status").write_bytes(status)
            vulns = self.trivy.rootfs(str(root))
        except Exception as e:
            result.error("os", str(e))
            return
        packages = classify.group_by_package(vulns)
        seen = set()
        for package in packages:
            seen.add(package.package)
            finding = classify.package_finding(
                result.host, "os", "host", package, upgrades.get(package.package), actionable=True
            )
            if finding:
                result.findings.append(finding)
        for name, upgrade in sorted(upgrades.items()):
            if name not in seen:
                result.findings.append(
                    Finding(
                        host=result.host,
                        layer="os",
                        target="host",
                        component=name,
                        installed=upgrade.installed,
                        latest=upgrade.candidate,
                        status=CAN_UPDATE,
                    )
                )
        result.unfixed_minor["os"] = classify.unfixed_minor_count(packages)
        result.scanned.add("os")

    def _containers(self, result, feed):
        try:
            containers = feeds.parse_containers(feed.text("containers"))
            sboms = feeds.extract_sboms(feed.fetch("sboms"), self.work_dir / "hosts" / result.host / "sbom")
        except Exception as e:
            result.error("container", str(e))
            result.error("library", str(e))
            return
        result.containers = len(containers)
        images = {}
        for container in containers:
            images.setdefault((container.image, container.image_id), container)
        minor = {"container": 0, "library": 0}
        for container in images.values():
            try:
                self._image(result, container, sboms, minor)
            except Exception as e:
                result.error("container", f"{container.image}: {e}")
        result.unfixed_minor.update(minor)
        result.scanned.update(("container", "library"))

    def _image(self, result, container, sboms, minor):
        sbom = sboms.get(feeds.sbom_name(container.image))
        if sbom:
            vulns = self.trivy.sbom(str(sbom))
            result.findings += self._package_findings(result, container.image, vulns, minor, actionable=True)
            return
        repo, tag = tags.split_ref(container.image)
        digest = next((d for d in container.repo_digests if d.split("@", 1)[0] == repo), None)
        if digest is None and container.repo_digests:
            digest = container.repo_digests[0]
        if digest is None:
            raise RuntimeError("built locally and no SBOM found on the host")
        vulns = self.trivy.image(digest, container.platform)
        newer, major = self._newer_tags(result, repo, tag)
        image = PublicImage(
            host=result.host, target=container.image, repo=repo, tag=tag, newer=newer, major=major, vulns=vulns
        )
        if major and not newer:
            image.support = self._support(result, repo, tag)
        image.details = self._package_findings(
            result, container.image, vulns, minor, actionable=image.newer is not None or image.line_ended
        )
        result.images.append(image)

    def _package_findings(self, result, target, vulns, minor, actionable):
        findings = []
        for layer, library in (("container", False), ("library", True)):
            packages = classify.group_by_package(vulns, library=library)
            minor[layer] += classify.unfixed_minor_count(packages)
            for package in packages:
                finding = classify.package_finding(result.host, layer, target, package, None, actionable=actionable)
                if finding:
                    findings.append(finding)
        return findings

    def _newer_tags(self, result, repo, tag):
        if tags.tag_pattern(tag) is None:
            return None, None
        try:
            return tags.newer_tags(tag, self.registry.tags(repo))
        except Exception as e:
            result.error("container", f"tags of {repo}: {e}")
            return None, None

    def _support(self, result, repo, tag):
        product = self.support_products.get(repo)
        if product is None:
            return None
        release = tags.major_release(tag)
        key = (product, release)
        if key not in self.support_dates:
            try:
                self.support_dates[key] = self.eol_fetch(product, release)["security"]
            except Exception as e:
                result.error("container", f"end of life lookup for {product} {release}: {e}")
                return None
        end = self.support_dates[key]
        return {"end": end, "days": eol.days_until(end, self.today())}


def settle(result, pins, today, seen_before, seen_now, now):
    result.findings = classify.apply_pins(result.findings, pins, today)
    for image in result.images:
        image.details = classify.apply_pins(image.details, pins, today)
        waited = {} if image.update else classify.fix_wait_days(image, seen_before, seen_now, now)
        summary = classify.summarize_image(image, waited)
        if summary:
            result.findings += classify.apply_pins([summary], pins, today)
        result.findings += [f for f in image.details if f.status == PINNED]
