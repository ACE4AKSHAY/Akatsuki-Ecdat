"""M1 public entrypoint — scan a repository directory for crypto usage.

`scan_repository(path, scan_target_id) -> list[RawFinding]` combines Tier-1/2
inventory and Tier-3 misuse analysis, including source files with no Tier-1 hit.
Public findings contain closed API labels and validated structured evidence,
never call argument text. Source code is never executed.
"""
from __future__ import annotations

from pathlib import Path

from backend.scanners._finding import RawFinding
from backend.scanners.source.tier1 import iter_source_files, scan_file
from backend.scanners.source.tier2 import confirm
from backend.scanners.source.tier3 import scan_misuse, redact_signal


def scan_repository(path: str | Path, scan_target_id: str) -> list[RawFinding]:
    """Run all M1 tiers over `path` and return safe public findings."""
    root = Path(path)
    if not root.exists():
        return []
    return [finding for path in iter_source_files(root) for finding in scan_source_file(path, scan_target_id)]


def scan_source_file(path: str | Path, scan_target_id: str) -> list[RawFinding]:
    path = Path(path)
    findings = [*confirm(scan_file(path, scan_target_id=scan_target_id)), *scan_misuse(path, scan_target_id)]
    modes = {"ECB", "CBC", "GCM", "CTR", "CFB", "OFB", "CCM", "EAX", "SIV", "OCB"}
    return [f.model_copy(update={"rawSignal": redact_signal(f.rawSignal), "mode": f.mode.upper() if f.mode and f.mode.upper() in modes else None}) for f in findings]
