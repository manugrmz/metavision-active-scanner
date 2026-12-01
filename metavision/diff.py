"""Comparacion de dos escaneos por huella de hallazgo."""

from __future__ import annotations

from typing import Any

from .models import ScanResult


def diff_results(current: ScanResult, previous: ScanResult) -> dict[str, Any]:
    """Devuelve hallazgos nuevos, corregidos y persistentes entre dos scans."""
    current_map = {finding.fingerprint(): finding for finding in current.findings}
    previous_map = {finding.fingerprint(): finding for finding in previous.findings}

    new = [f.to_dict() for key, f in current_map.items() if key not in previous_map]
    fixed = [f.to_dict() for key, f in previous_map.items() if key not in current_map]
    persistent = [
        f.to_dict() for key, f in current_map.items() if key in previous_map
    ]
    return {
        "current": current.scan_id,
        "previous": previous.scan_id,
        "counts": {
            "new": len(new),
            "fixed": len(fixed),
            "persistent": len(persistent),
        },
        "new": new,
        "fixed": fixed,
        "persistent": persistent,
    }


def diff_dicts(current: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    """Igual que ``diff_results`` pero sobre los JSON persistidos."""
    current_findings = {
        item.get("id"): item for item in (current.get("findings") or [])
    }
    previous_findings = {
        item.get("id"): item for item in (previous.get("findings") or [])
    }
    new = [item for key, item in current_findings.items() if key not in previous_findings]
    fixed = [
        item for key, item in previous_findings.items() if key not in current_findings
    ]
    persistent = [
        item for key, item in current_findings.items() if key in previous_findings
    ]
    return {
        "current": current.get("scan_id"),
        "previous": previous.get("scan_id"),
        "counts": {
            "new": len(new),
            "fixed": len(fixed),
            "persistent": len(persistent),
        },
        "new": new,
        "fixed": fixed,
        "persistent": persistent,
    }
