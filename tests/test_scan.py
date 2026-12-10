import io
import tarfile
from datetime import date

from update_scanner import report
from update_scanner.classify import ACT_NOW, CAN_UPDATE, PINNED, SHOULD_UPDATE, WAITING_UPSTREAM
from update_scanner.feed import FeedError
from update_scanner.scan import Scanner, settle
from update_scanner.trivy import Vulnerability

OS = 'ID=debian\nVERSION_ID="12"\nKERNEL=6.1.0-test\nREBOOT_REQUIRED=1\n'
CONTAINERS = (
    "/proxy\texample/proxy:v2.4.0\tsha256:a\t[example/proxy@sha256:111]\tlinux/arm64\n"
    "/app\tlocal_app:abc1234\tsha256:b\t[]\tlinux/arm64\n"
    "/tool\tlocal-tool:v1.0.0-local\tsha256:c\t[]\tlinux/arm64\n"
)


def sbom_tar(*names):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 2
            archive.addfile(info, io.BytesIO(b"{}"))
    return buffer.getvalue()


class FakeFeed:
    def __init__(self, answers):
        self.answers = answers

    def fetch(self, word):
        answer = self.answers[word]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else answer.encode()

    def text(self, word):
        return self.fetch(word).decode()


def v(package, severity, fixed="", library=False, id="CVE-1"):
    return Vulnerability(id=id, package=package, installed="1.0", fixed=fixed, severity=severity, library=library)


class FakeTrivy:
    def __init__(self):
        self.calls = []

    def rootfs(self, path):
        self.calls.append(("rootfs", path))
        return [v("libexample3", "HIGH", "3.0.9"), v("bash", "LOW")]

    def image(self, ref, platform):
        self.calls.append(("image", ref, platform))
        return [v("busybox", "CRITICAL", "1.37"), v("golang.org/x/net", "MEDIUM", "0.40", library=True, id="CVE-2")]

    def sbom(self, path):
        self.calls.append(("sbom", path))
        return [v("example-lib", "HIGH", "44.0.1", library=True)]


class FakeRegistry:
    def tags(self, repo):
        if repo == "example/runtime":
            return ["22.1.0", "22.1.1", "26.0.0", "latest"]
        return ["v2.4.0", "v2.4.1", "latest"]


def eol_fetch(product, release):
    return {"regular": "2026-07-11", "security": "2028-06-30"}


NOW = 1_796_000_000.0
DAY = 86400


def scan(tmp_path, answers, pins=(), seen_before=None, seen_now=None):
    trivy = FakeTrivy()
    scanner = Scanner(trivy, FakeRegistry(), tmp_path, eol_fetch=eol_fetch, today=lambda: date(2026, 12, 5))
    result = scanner.scan_host("Pi", FakeFeed(answers))
    settle(result, list(pins), date(2026, 12, 5), seen_before or {}, {} if seen_now is None else seen_now, NOW)
    return result, trivy


def answers(**overrides):
    base = {
        "os": OS,
        "packages": b"Package: bash\n",
        "upgradable": "Listing...\nvim/stable 2:9.0.2 arm64 [upgradable from: 2:9.0.1]\n",
        "containers": CONTAINERS,
        "sboms": sbom_tar("local_app_abc1234.cdx.json"),
    }
    base.update(overrides)
    return base


def by_component(result):
    return {(f.layer, f.target, f.component): f for f in result.findings}


def details(result):
    return {(f.layer, f.target, f.component): f for i in result.images for f in i.details}


NEWEST_PROXY = "/proxy\texample/proxy:v2.4.1\tsha256:a\t[example/proxy@sha256:2]\tlinux/arm64\n"


def test_full_host_scan(tmp_path):
    result, trivy = scan(tmp_path, answers())
    found = by_component(result)

    assert found[("os", "host", "libexample3")].status == ACT_NOW
    assert found[("os", "host", "vim")].status == CAN_UPDATE
    assert ("os", "host", "bash") not in found
    assert result.unfixed_minor["os"] == 1

    assert found[("release", "host", "kernel")].status == SHOULD_UPDATE
    assert found[("release", "host", "debian")].note.startswith("regular support ended 2026-07-11")
    assert result.eol_days == {"regular": -147, "security": 573}

    proxy = found[("container", "example/proxy:v2.4.0", "example/proxy")]
    assert (proxy.status, proxy.latest, proxy.severity, proxy.packages) == (ACT_NOW, "v2.4.1", "CRITICAL", 2)
    assert ("container", "example/proxy:v2.4.0", "busybox") not in found
    assert details(result)[("container", "example/proxy:v2.4.0", "busybox")].status == ACT_NOW
    assert details(result)[("library", "example/proxy:v2.4.0", "golang.org/x/net")].status == SHOULD_UPDATE
    assert found[("library", "local_app:abc1234", "example-lib")].status == ACT_NOW
    assert ("image", "example/proxy@sha256:111", "linux/arm64") in trivy.calls

    assert result.errors == {"container": ["local-tool:v1.0.0-local: built locally and no SBOM found on the host"]}
    assert result.scanned == {"os", "release", "container", "library"}
    assert (tmp_path / "hosts/Pi/rootfs/var/lib/dpkg/status").read_bytes() == b"Package: bash\n"


def test_public_image_on_its_newest_tag_is_one_waiting_finding(tmp_path):
    result, _ = scan(tmp_path, answers(containers=NEWEST_PROXY))
    images = [f for f in result.findings if f.layer in ("container", "library")]
    assert len(images) == 1
    proxy = images[0]
    assert (proxy.component, proxy.installed, proxy.status, proxy.severity) == (
        "example/proxy",
        "v2.4.1",
        WAITING_UPSTREAM,
        "CRITICAL",
    )
    assert (
        proxy.note
        == "no newer tag; 1 critical, 1 medium fixed upstream but not in a release; oldest fix waiting 0 days"
    )
    assert {f.status for f in result.images[0].details} == {WAITING_UPSTREAM}


def test_waiting_days_count_from_the_first_scan_that_saw_the_fix(tmp_path):
    seen_now = {}
    result, _ = scan(
        tmp_path,
        answers(containers=NEWEST_PROXY),
        seen_before={"example/proxy CVE-1": NOW - 61 * DAY, "gone/image CVE-9": NOW - 99 * DAY},
        seen_now=seen_now,
    )
    assert result.images[0].waiting_days == {"CRITICAL": 61, "MEDIUM": 0}
    assert seen_now == {"example/proxy CVE-1": NOW - 61 * DAY, "example/proxy CVE-2": NOW}


def test_image_with_a_newer_tag_does_not_count_waiting_days(tmp_path):
    seen_now = {}
    result, _ = scan(tmp_path, answers(), seen_now=seen_now)
    assert seen_now == {}
    assert all(not i.waiting_days for i in result.images)


def test_pinned_package_of_a_public_image_stays_listed_and_leaves_the_summary(tmp_path):
    pins = [{"target": "example/proxy:*", "component": "busybox", "until": "2027-03-31", "reason": "not reachable"}]
    result, _ = scan(tmp_path, answers(), pins=pins)
    found = by_component(result)
    assert found[("container", "example/proxy:v2.4.0", "busybox")].status == PINNED
    proxy = found[("container", "example/proxy:v2.4.0", "example/proxy")]
    assert (proxy.status, proxy.severity, proxy.packages) == (SHOULD_UPDATE, "MEDIUM", 1)


def test_serious_vulnerability_without_a_fix_in_a_local_image_waits(tmp_path):
    trivy = FakeTrivy()
    trivy.sbom = lambda path: [v("gzip", "HIGH")]
    scanner = Scanner(trivy, FakeRegistry(), tmp_path, eol_fetch=eol_fetch, today=lambda: date(2026, 12, 5))
    result = scanner.scan_host("Pi", FakeFeed(answers()))
    settle(result, [], date(2026, 12, 5), {}, {}, NOW)
    assert by_component(result)[("container", "local_app:abc1234", "gzip")].status == WAITING_UPSTREAM


def test_newer_tag_without_any_known_fix_can_update(tmp_path):
    trivy = FakeTrivy()
    trivy.image = lambda ref, platform: [v("busybox", "CRITICAL")]
    scanner = Scanner(trivy, FakeRegistry(), tmp_path, eol_fetch=eol_fetch, today=lambda: date(2026, 12, 5))
    result = scanner.scan_host("Pi", FakeFeed(answers()))
    settle(result, [], date(2026, 12, 5), {}, {}, NOW)
    proxy = by_component(result)[("container", "example/proxy:v2.4.0", "example/proxy")]
    assert (proxy.status, proxy.latest) == (CAN_UPDATE, "v2.4.1")


def test_public_image_on_its_newest_tag_without_findings_is_not_listed(tmp_path):
    trivy_clean = FakeTrivy()
    trivy_clean.image = lambda ref, platform: []
    scanner = Scanner(trivy_clean, FakeRegistry(), tmp_path, eol_fetch=eol_fetch, today=lambda: date(2026, 12, 5))
    result = scanner.scan_host("Pi", FakeFeed(answers(containers=NEWEST_PROXY)))
    settle(result, [], date(2026, 12, 5), {}, {}, NOW)
    assert [f for f in result.findings if f.layer == "container"] == []


def test_unreachable_host_reports_errors_for_every_layer(tmp_path):
    result, _ = scan(tmp_path, answers(os=FeedError("feed os failed (255): Connection timed out")))
    assert set(result.errors) == {"os", "release", "container", "library"}
    assert result.scanned == set()
    assert result.findings == []


def test_metrics_and_markdown_render(tmp_path):
    result, _ = scan(tmp_path, answers())
    text = report.metrics([result], {("Pi", "os"): 1000.0}, 2000.0, 12.3)
    assert 'update_findings{host="Pi",layer="os",status="act_now"} 1' in text
    assert (
        'component="libexample3",installed="1.0",fixed="3.0.9",latest="",status="act_now",severity="HIGH",cves="CVE-1",note="",priority="11"} 1'
        in text
    )
    assert 'update_scan_errors{host="Pi",layer="container"} 1' in text
    assert 'update_os_eol_days{host="Pi",release="debian 12",support="security"} 573' in text
    assert 'update_reboot_required{host="Pi"} 1' in text
    assert 'update_scan_last_success_timestamp_seconds{host="Pi",layer="os"} 1000' in text
    assert (
        'update_finding{host="Pi",layer="container",target="example/proxy:v2.4.0",component="example/proxy",installed="v2.4.0",fixed="",latest="v2.4.1",status="act_now",severity="CRITICAL",cves=""'
        in text
    )
    assert (
        'update_image_package_finding{host="Pi",layer="container",target="example/proxy:v2.4.0",component="busybox"'
        in text
    )
    md = report.markdown([result], "2026-12-05 04:30")
    assert (
        md.index("## Act now")
        < md.index("## Should update")
        < md.index("## Can update")
        < md.index("## Packages in public images")
    )
    assert "| 2 in 2 packages |" in md
    assert "scan error (container)" in md


def test_waiting_days_are_exported_per_image_and_severity(tmp_path):
    result, _ = scan(tmp_path, answers(containers=NEWEST_PROXY), seen_before={"example/proxy CVE-1": NOW - 3 * DAY})
    text = report.metrics([result], {}, 2000.0, 1.0)
    assert 'update_upstream_fix_waiting_days{host="Pi",target="example/proxy:v2.4.1",severity="CRITICAL"} 3' in text
    assert 'update_findings{host="Pi",layer="container",status="waiting_upstream"} 1' in text


RUNTIME = "/runtime\texample/runtime:22.1.1\tsha256:r\t[example/runtime@sha256:3]\tlinux/arm64\n"


def scan_runtime(tmp_path, support_end=None, products=None, trivy=None):
    def fetch(product, release):
        if product == "runtime":
            assert release == "22"
            return {"regular": None, "security": support_end}
        return eol_fetch(product, release)

    scanner = Scanner(
        trivy or FakeTrivy(),
        FakeRegistry(),
        tmp_path,
        eol_fetch=fetch,
        today=lambda: date(2026, 12, 5),
        support_products={"example/runtime": "runtime"} if products is None else products,
    )
    result = scanner.scan_host("Pi", FakeFeed(answers(containers=RUNTIME)))
    settle(result, [], date(2026, 12, 5), {}, {}, NOW)
    return by_component(result)[("container", "example/runtime:22.1.1", "example/runtime")], result


def test_newest_of_a_supported_line_waits_for_upstream_despite_a_new_major(tmp_path):
    runtime, result = scan_runtime(tmp_path, support_end="2027-04-30")
    assert (runtime.status, runtime.latest) == (WAITING_UPSTREAM, "26.0.0")
    assert runtime.note == (
        "newest of its line, supported until 2027-04-30; new major version 26.0.0; "
        "1 critical, 1 medium fixed upstream but not in a release; oldest fix waiting 0 days"
    )
    assert result.images[0].waiting_days


def test_newest_of_a_line_with_unknown_support_waits_for_upstream(tmp_path):
    runtime, _ = scan_runtime(tmp_path, products={})
    assert runtime.status == WAITING_UPSTREAM
    assert runtime.note.startswith("newest of its line, support unknown; new major version 26.0.0; ")


def test_line_ending_within_90_days_should_update_to_the_new_major(tmp_path):
    runtime, result = scan_runtime(tmp_path, support_end="2027-02-01")
    assert (runtime.status, runtime.latest, runtime.note) == (
        SHOULD_UPDATE,
        "26.0.0",
        "support ends 2027-02-01; new major version 26.0.0",
    )
    assert details(result)[("container", "example/runtime:22.1.1", "busybox")].status == SHOULD_UPDATE
    assert not result.images[0].waiting_days


def test_line_out_of_support_with_a_serious_fix_acts_now(tmp_path):
    runtime, result = scan_runtime(tmp_path, support_end="2026-10-21")
    assert (runtime.status, runtime.latest, runtime.note) == (
        ACT_NOW,
        "26.0.0",
        "support ended 2026-10-21; new major version 26.0.0",
    )
    assert details(result)[("container", "example/runtime:22.1.1", "busybox")].status == ACT_NOW


def test_line_out_of_support_without_a_serious_fix_should_update(tmp_path):
    trivy = FakeTrivy()
    trivy.image = lambda ref, platform: [v("busybox", "LOW", "1.37")]
    runtime, _ = scan_runtime(tmp_path, support_end="2026-10-21", trivy=trivy)
    assert runtime.status == SHOULD_UPDATE


def test_supported_line_without_findings_lists_the_new_major(tmp_path):
    trivy = FakeTrivy()
    trivy.image = lambda ref, platform: []
    runtime, _ = scan_runtime(tmp_path, support_end="2027-04-30", trivy=trivy)
    assert (runtime.status, runtime.latest) == (CAN_UPDATE, "26.0.0")


def test_failed_support_lookup_is_a_scan_error_and_waits(tmp_path):
    def fail(product, release):
        raise OSError("timed out")

    scanner = Scanner(
        FakeTrivy(),
        FakeRegistry(),
        tmp_path,
        eol_fetch=fail,
        today=lambda: date(2026, 12, 5),
        support_products={"example/runtime": "runtime"},
    )
    result = scanner.scan_host("Pi", FakeFeed(answers(os=OS, containers=RUNTIME)))
    settle(result, [], date(2026, 12, 5), {}, {}, NOW)
    assert "end of life lookup for runtime 22: timed out" in result.errors["container"]
    assert by_component(result)[("container", "example/runtime:22.1.1", "example/runtime")].status == WAITING_UPSTREAM
