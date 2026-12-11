"""Tests hors ligne : les API sont simulées avec des réponses au format documenté."""

import contextlib
import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vuln_prioritize as vp

HERE = Path(__file__).parent / "vuln_prioritize_data"

FAKE = {
    "known_exploited_vulnerabilities": {
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Log4Shell",
                "dateAdded": "2021-12-10",
            },
            {
                "cveID": "CVE-2099-1111",
                "vendorProject": "Acme",
                "product": "Widget",
                "vulnerabilityName": "Test",
                "dateAdded": "2026-12-01",
            },
        ]
    },
    "epss": {
        "data": [
            {"cve": "CVE-2021-44228", "epss": "0.94400"},
            {"cve": "CVE-2021-33503", "epss": "0.15000"},
            {"cve": "CVE-2024-22195", "epss": "0.00100"},
        ]
    },
    "nvd": {
        "vulnerabilities": [
            {"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}
        ]
    },
}


@pytest.fixture
def online(monkeypatch, tmp_path):
    calls = []

    def fake_get(url, headers=None):
        calls.append(url)
        for key, payload in FAKE.items():
            if key in url:
                return payload
        raise AssertionError(url)

    monkeypatch.setattr(vp, "http_get_json", fake_get)
    monkeypatch.setattr(vp, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(vp.time, "sleep", lambda s: None)
    return calls


def run(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = vp.main(args)
    return code, out.getvalue()


def test_thresholds():
    assert [vp.classify(s)[0] for s in (27, 18, 17, 12, 11, 6, 5, 2, 1, 0)] == [
        "P0",
        "P0",
        "P1",
        "P1",
        "P2",
        "P2",
        "P3",
        "P3",
        "P4",
        "P4",
    ]
    assert [vp.severity_points(x) for x in (None, 3.0, 6.9, 7.0, 8.9, 9.0, 10)] == [
        1,
        1,
        1,
        2,
        2,
        3,
        3,
    ]


def test_demo_online_log4shell_is_p0(online):
    code, out = run(["-f", "json"])
    data = json.loads(out)
    first = data[0]
    assert first["id"] == "CVE-2021-44228" and first["in_kev"] and first["score"] == 27
    assert first["priority"] == "P0" and first["sla_days"] == 1
    urllib3 = next(v for v in data if v["id"] == "CVE-2021-33503")
    assert (
        urllib3["exp_pts"] == 2
        and urllib3["score"] == 8
        and urllib3["priority"] == "P2"
    )
    scores = [v["score"] for v in data]
    assert scores == sorted(scores, reverse=True)


def test_nvd_used_only_when_cvss_missing(online, tmp_path):
    mock = tmp_path / "m.json"
    mock.write_text(
        json.dumps(
            [
                {"id": "CVE-2099-0001", "context": 3},
                {"id": "CVE-2099-0002", "cvss": 5.0},
            ]
        )
    )
    _, out = run(["-i", str(mock), "-f", "json"])
    data = {v["id"]: v for v in json.loads(out)}
    assert (
        data["CVE-2099-0001"]["cvss"] == 9.8
        and data["CVE-2099-0001"]["cvss_source"] == "nvd:api"
    )
    assert sum("nvd" in u for u in online) == 1


def test_trivy_report(online):
    code, out = run(
        [
            "-i",
            str(HERE / "sample-trivy.json"),
            "--context-map",
            str(HERE / "context-map.json"),
            "--unreachable",
            str(HERE / "unreachable.txt"),
            "-f",
            "json",
            "--fail-on",
            "P2",
        ]
    )
    data = json.loads(out)
    ids = [v["id"] for v in data]
    assert ids.count("GHSA-hq85-5cpj-mr62") == 1  # dédoublonné
    uv = data[ids.index("GHSA-hq85-5cpj-mr62")]
    assert (
        uv["cvss_source"] == "sévérité critical"
        and uv["score"] == 9
        and uv["priority"] == "P2"
    )
    assert "base.txt" in uv["target"] and "common.txt" in uv["target"]
    jinja = data[ids.index("CVE-2024-56201")]
    assert jinja["cvss"] == 8.8 and jinja["sev_pts"] == 2  # NVD prioritaire sur GHSA
    unc = data[ids.index("CVE-2026-48818")]
    assert unc["unreachable"] and unc["score"] == 0 and unc["priority"] == "P4"
    dev = data[ids.index("CVE-2024-35195")]
    assert dev["context"] == 1
    assert code == 1  # au moins un P2 -> échec


def test_offline_and_formats():
    for fmt in ("table", "markdown", "csv"):
        code, out = run(["--offline", "--no-color", "-f", fmt])
        assert code == 0 and "CVE-2021-44228" in out


def test_cve_ids_from_cli(online):
    _, out = run(["--cve", "cve-2021-44228", "CVE-2099-0002", "-c", "3", "-f", "json"])
    data = {v["id"]: v for v in json.loads(out)}
    log4j = data["CVE-2021-44228"]
    assert log4j["package"] == "Apache Log4j2" and log4j["cvss_source"] == "nvd:api"
    assert log4j["priority"] == "P0"
    assert data["CVE-2099-0002"]["package"] == "-"


def test_kev_recent(online):
    _, out = run(["--kev-recent", "1", "-f", "json"])
    data = json.loads(out)
    assert [v["id"] for v in data] == ["CVE-2099-1111"]
    assert data[0]["in_kev"] and data[0]["target"] == "KEV 2026-12-01"


def test_kev_recent_refuses_offline():
    with pytest.raises(SystemExit):
        run(["--kev-recent", "3", "--offline"])


def test_nvd_cache_avoids_second_call(online):
    run(["--cve", "CVE-2099-0005", "-f", "json"])
    first = sum("nvd" in u for u in online)
    _, out = run(["--cve", "CVE-2099-0005", "-f", "json"])
    assert sum("nvd" in u for u in online) == first == 1
    assert json.loads(out)[0]["cvss"] == 9.8


def test_ctrl_c_keeps_partial_result(online, monkeypatch):
    calls = []

    def fake_nvd(cve):
        calls.append(cve)
        if len(calls) == 2:
            raise KeyboardInterrupt
        return 9.8

    monkeypatch.setattr(vp, "nvd_cvss", fake_nvd)
    _, out = run(
        ["--cve", "CVE-2099-0011", "CVE-2099-0012", "CVE-2099-0013", "-f", "json"]
    )
    data = {v["id"]: v["cvss"] for v in json.loads(out)}
    assert data == {"CVE-2099-0011": 9.8, "CVE-2099-0012": None, "CVE-2099-0013": None}


def test_no_nvd(online):
    run(["--cve", "CVE-2099-0021", "--no-nvd", "-f", "json"])
    assert not any("nvd" in u for u in online)


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "ftp://example.com/x", "http://example.com/"]
)
def test_only_https_is_allowed(url):
    with pytest.raises(ValueError):
        vp.http_get_json(url)
    with pytest.raises(vp.urllib.error.URLError):
        vp.https_only_opener().open(url, timeout=1)
