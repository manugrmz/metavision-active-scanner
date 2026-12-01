"""Pruebas del diff entre escaneos."""

from __future__ import annotations

from metavision.diff import diff_dicts, diff_results
from metavision.models import Confidence, Finding, ScanResult, Severity


def _finding(title: str, parameter: str = "q") -> Finding:
    return Finding(
        title=title,
        severity=Severity.HIGH,
        module="xss",
        url="https://example.com/search?q=x",
        description="d",
        parameter=parameter,
        confidence=Confidence.FIRM,
    )


def _scan(scan_id: str, findings: list[Finding]) -> ScanResult:
    return ScanResult(target="https://example.com", scan_id=scan_id, findings=findings)


def test_diff_results():
    previous = _scan("aaa", [_finding("A"), _finding("B")])
    current = _scan("bbb", [_finding("B"), _finding("C")])
    diff = diff_results(current, previous)
    assert diff["counts"] == {"new": 1, "fixed": 1, "persistent": 1}
    assert diff["new"][0]["title"] == "C"
    assert diff["fixed"][0]["title"] == "A"


def test_diff_dicts_usa_ids():
    previous = {"scan_id": "a", "findings": [{"id": "1", "title": "A"}]}
    current = {"scan_id": "b", "findings": [{"id": "2", "title": "B"}]}
    diff = diff_dicts(current, previous)
    assert diff["counts"] == {"new": 1, "fixed": 1, "persistent": 0}
    assert diff["new"][0]["id"] == "2"
