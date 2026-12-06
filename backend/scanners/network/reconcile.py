"""Explicit report-to-configuration binding; no inferred service topology."""
from pathlib import Path, PurePosixPath, PureWindowsPath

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


def _protocol_directives(text: str) -> list[list[str]]:
    directives, words, word = [], [], []
    quote = None
    escaped = comment = started = False
    for char in text:
        if comment:
            if char == "\n":
                comment = False
            continue
        if escaped:
            word.append(char)
            escaped = False
            started = True
            continue
        if char == "\\":
            escaped = True
            started = True
            continue
        if quote:
            if char == quote:
                quote = None
            else:
                word.append(char)
            continue
        if char in "\"'":
            quote = char
            started = True
            continue
        if char == "#":
            comment = True
        elif char.isspace() or char in ";{}":
            if started:
                words.append("".join(word))
                word, started = [], False
            if char == ";":
                if words and words[0] == "ssl_protocols":
                    directives.append(words[1:])
                words = []
            elif char in "{}":
                words = []
        else:
            word.append(char)
            started = True
    if quote or escaped or started or words:
        raise ValueError("TLS configuration has incomplete or ambiguous directive syntax.")
    return directives


def compare_configuration(ep: Endpoint, config: Path, source: str) -> dict:
    if ep.sensor == "ssh-audit":
        raise ValueError("TLS configuration bindings cannot be applied to an SSH endpoint.")
    if config.stat().st_size > 1024 * 1024:
        raise ValueError("Bound TLS configuration exceeds the 1 MiB limit.")
    directives = _protocol_directives(config.read_text(encoding="utf-8-sig"))
    if len(directives) != 1:
        raise ValueError("TLS configuration is absent or ambiguous; bind a file with one ssl_protocols directive.")
    aliases = {"TLSv1.0": "TLSv1"}
    configured = {aliases.get(p, p) for p in directives[0]}
    if not configured or not configured <= {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}:
        raise ValueError("TLS configuration contains unsupported or dynamic protocol settings.")
    unexpected = sorted(p for p, supported in ep.protocols.items() if supported and p not in configured)
    rejected = sorted(p for p in configured if ep.protocols.get(p) is False)
    return {"source": source, "endpoint": target_endpoint(ep.endpoint), "configuredProtocols": sorted(configured),
            "testedProtocols": dict(ep.protocols), "unexpectedProtocols": unexpected,
            "configuredButRejectedProtocols": rejected, "untestedProtocols": sorted(configured - ep.protocols.keys()),
            "status": "drift" if unexpected or rejected else "consistent-tested-subset"}
