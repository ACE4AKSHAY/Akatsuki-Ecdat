"""Explicit report-to-configuration binding; no inferred service topology."""
from pathlib import Path, PurePosixPath, PureWindowsPath
import re

from backend.scanners.network.adapters import Endpoint, target_endpoint


def workspace_file(root: Path, relative: object) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("Network binding paths must be workspace-relative POSIX paths.")
    parts = PurePosixPath(relative)
    if parts.is_absolute() or PureWindowsPath(relative).drive or ".." in parts.parts:
        raise ValueError("Network binding paths must stay relative to the workspace.")
    candidate = root.joinpath(*parts.parts)
    cursor = candidate
    while cursor != root:
        if cursor.is_symlink():
            raise ValueError("Network binding paths cannot follow workspace links.")
        cursor = cursor.parent
    if not candidate.resolve().is_relative_to(root.resolve()) or not candidate.is_file():
        raise ValueError("Network binding must select an existing file inside the workspace.")
    return candidate


def compare_configuration(ep: Endpoint, config: Path, source: str) -> dict:
    if ep.sensor == "ssh-audit":
        raise ValueError("TLS configuration bindings cannot be applied to an SSH endpoint.")
    if config.stat().st_size > 1024 * 1024:
        raise ValueError("Bound TLS configuration exceeds the 1 MiB limit.")
    text = re.sub(r"#[^\n]*", "", config.read_text(encoding="utf-8-sig"))
    directives = re.findall(r"\bssl_protocols\s+([^;{}]+);", text)
    if len(directives) != 1:
        raise ValueError("TLS configuration is absent or ambiguous; bind a file with one ssl_protocols directive.")
    aliases = {"TLSv1.0": "TLSv1"}
    configured = {aliases.get(p, p) for p in directives[0].split()}
    if not configured or not configured <= {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}:
        raise ValueError("TLS configuration contains unsupported or dynamic protocol settings.")
    unexpected = sorted(p for p, supported in ep.protocols.items() if supported and p not in configured)
    rejected = sorted(p for p in configured if ep.protocols.get(p) is False)
    return {"source": source, "endpoint": target_endpoint(ep.endpoint), "configuredProtocols": sorted(configured),
            "testedProtocols": dict(ep.protocols), "unexpectedProtocols": unexpected,
            "configuredButRejectedProtocols": rejected, "untestedProtocols": sorted(configured - ep.protocols.keys()),
            "status": "drift" if unexpected or rejected else "consistent-tested-subset"}
