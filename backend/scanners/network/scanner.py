"""Bounded filesystem import of native network reports and optional bindings."""
import json
from pathlib import Path
import re

from backend.input_limits import MIB, get_input_limits
from backend.scanners._finding import RawFinding
from backend.scanners.network.adapters import emit_findings, finding, parse_endpoints, recognized_report, target_endpoint
from backend.scanners.network.reconcile import compare_configuration, workspace_file


class NetworkInputLimitError(ValueError):
    """A batch must not silently drop a file that exceeds its safety budget."""


_JSON_TOKENS = re.compile(r'"(?:[^"\\]|\\.)*"|[{}\[\]]|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?')


def _check_json_budget(text: str) -> None:
    # Count tokens (including object keys) before json.loads allocates objects.
    # String contents, including quoted braces, are consumed as a single token.
    depth = count = 0
    for token in _JSON_TOKENS.finditer(text):
        first = text[token.start()]
        if first in "[{":
            depth += 1
        elif first in "]}":
            depth -= 1
            continue
        count += 1
        if depth > 48:
            raise NetworkInputLimitError("Network JSON nesting exceeds the 48-level limit.")
        if count > 100_000:
            raise NetworkInputLimitError("Network JSON exceeds the 100,000-value record limit (including object keys).")


def _read_json(path: Path) -> object:
    if path.is_symlink():
        raise ValueError("Network report cannot be a symbolic link.")
    if path.stat().st_size > get_input_limits().inventory_mib * MIB:
        raise NetworkInputLimitError("Network JSON exceeds the configured inventory size limit.")
    try:
        text = path.read_text(encoding="utf-8-sig")
        _check_json_budget(text)
        return json.loads(text)
    except NetworkInputLimitError:
        raise
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("Network input must contain valid, bounded JSON.") from exc


def scan_network_path(path: Path, scan_id: str, *, strict: bool = True) -> list[RawFinding]:
    root = Path(path)
    if not root.exists():
        raise ValueError("Network report path does not exist.")
    directory = root if root.is_dir() else root.parent
    candidates = sorted(root.rglob("*.json")) if root.is_dir() else [root]
    reports = {}
    manifest = None
    for candidate in candidates:
        try:
            data = _read_json(candidate)
        except NetworkInputLimitError:
            if strict or candidate.name == "ecdat-network.json":
                raise
            continue
        except ValueError:
            if (not root.is_dir() and strict) or candidate.name == "ecdat-network.json":
                raise
            continue
        if candidate.name == "ecdat-network.json" and (
            not isinstance(data, dict) or data.get("format") != "ecdat-network-v1"
        ):
            raise ValueError("Network manifest must declare format ecdat-network-v1.")
        if isinstance(data, dict) and data.get("format") == "ecdat-network-v1":
            if manifest is not None:
                raise ValueError("Use one network binding manifest per workspace.")
            manifest = (candidate.parent, data)
            continue
        if recognized_report(data):
            reports[candidate.resolve()] = (candidate, parse_endpoints(data))
        elif not root.is_dir() and strict:
            raise ValueError("Unsupported network JSON; use testssl.sh, SSLyze, or ssh-audit.")
    if manifest:
        base, data = manifest
        bindings = data.get("bindings")
        if not isinstance(bindings, list) or len(bindings) > 1000:
            raise ValueError("Network manifest bindings must be a list with at most 1,000 entries.")
        bound = set()
        for binding in bindings:
            if not isinstance(binding, dict):
                raise ValueError("Invalid network configuration binding.")
            report = workspace_file(base, binding.get("report"))
            config = workspace_file(base, binding.get("config"))
            if report.resolve() not in reports:
                reports[report.resolve()] = (report, parse_endpoints(_read_json(report)))
            endpoint = target_endpoint(binding.get("endpoint"))
            key = (report.resolve(), endpoint)
            if key in bound:
                raise ValueError("Network endpoint has ambiguous duplicate configuration bindings.")
            bound.add(key)
            matches = [ep for ep in reports[report.resolve()][1] if ep.endpoint == endpoint]
            if len(matches) != 1:
                raise ValueError("Binding endpoint must identify exactly one endpoint in its report.")
            matches[0].configuration = compare_configuration(matches[0], config, config.relative_to(directory).as_posix())
    if strict and not reports:
        raise ValueError("No supported network reports were found.")
    out = []
    for candidate, endpoints in reports.values():
        relative = candidate.relative_to(directory).as_posix()
        for ep in endpoints:
            out.extend(emit_findings(ep, relative, scan_id))
            if ep.configuration and ep.configuration["status"] == "drift":
                out.append(finding(ep, relative, scan_id, "TLS configuration drift", "protocol", "transport",
                                   protocol="TLS", kind="configuration-drift"))
    return out
