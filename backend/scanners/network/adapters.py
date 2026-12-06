"""Native report adapters for testssl.sh, SSLyze, and ssh-audit.

Only completed checks establish support or rejection. Cipher-suite and SSH
proposal evidence describes advertised capability, not a user's session.
See documentation/NETWORK_DISCOVERY.md for upstream format references.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from backend.scanners._finding import RawFinding
from backend.scanners.infra.certs import cert_facts


_PROTOCOLS = {
    "SSL2": "SSLv2", "SSL3": "SSLv3", "TLS1": "TLSv1", "TLS10": "TLSv1",
    "TLS11": "TLSv1.1", "TLS12": "TLSv1.2", "TLS13": "TLSv1.3",
}
_SSLYZE_COMMANDS = {
    "ssl_2_0_cipher_suites": "SSLv2", "ssl_3_0_cipher_suites": "SSLv3",
    "tls_1_0_cipher_suites": "TLSv1", "tls_1_1_cipher_suites": "TLSv1.1",
    "tls_1_2_cipher_suites": "TLSv1.2", "tls_1_3_cipher_suites": "TLSv1.3",
}


@dataclass
class Endpoint:
    sensor: str
    endpoint: str
    version: str | None = None
    observed_at: str | None = None
    protocols: dict[str, bool] = field(default_factory=dict)
    algorithms: list[dict[str, Any]] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)
    configuration: dict[str, Any] | None = None
    resolved_address: str | None = None
    sni: str | None = None


def endpoint_name(host: Any, port: Any) -> str:
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9_.:%-]+", host.strip("[]")):
        raise ValueError("Network endpoint must contain a hostname or IP address without credentials or paths.")
    if isinstance(port, bool) or not isinstance(port, (str, int)) or not str(port).isdecimal():
        raise ValueError("Network endpoint port must be an integer between 1 and 65535.")
    port_number = int(port)
    if not 1 <= port_number <= 65535:
        raise ValueError("Network endpoint port must be between 1 and 65535.")
    host = host.strip("[]").lower().rstrip(".")
    return f"[{host}]:{port_number}" if ":" in host else f"{host}:{port_number}"


def target_endpoint(target: Any) -> str:
    if not isinstance(target, str):
        raise ValueError("A network report must identify its endpoint.")
    try:
        parsed = urlsplit("//" + target)
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise ValueError
        return endpoint_name(parsed.hostname, parsed.port)
    except (ValueError, TypeError) as exc:
        raise ValueError("Network report endpoint must be a hostname:port or [IPv6]:port.") from exc


def _ssh_shape(data: object) -> bool:
    return isinstance(data, dict) and "target" in data and (
        "error" in data or "banner" in data and any(key in data for key in ("kex", "key", "enc", "mac"))
    )


def _flat_testssl(data: object) -> bool:
    return isinstance(data, list) and bool(data) and all(
        isinstance(row, dict) and {"id", "ip", "port", "finding"} <= row.keys() for row in data
    )


def recognized_report(data: object) -> bool:
    if isinstance(data, dict):
        return any(key in data for key in ("scanResult", "server_scan_results")) or _ssh_shape(data)
    return _flat_testssl(data) or isinstance(data, list) and bool(data) and all(_ssh_shape(row) for row in data)


def _bounded(data: object) -> None:
    todo = [(data, 0)]
    count = 0
    while todo:
        value, depth = todo.pop()
        count += 1
        if depth > 48:
            raise ValueError("Network JSON nesting exceeds the 48-level limit.")
        if count > 100_000:
            raise ValueError("Network JSON exceeds the 100,000-value record limit.")
        if isinstance(value, (dict, list)) and count + len(todo) + len(value) > 100_000:
            raise ValueError("Network JSON exceeds the 100,000-value record limit.")
        if isinstance(value, dict):
            todo.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            todo.extend((v, depth + 1) for v in value)


def _rows(value: Any, label: str) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError(f"Invalid {label} section in network JSON.")
    return value


def _protocol(name: str) -> str | None:
    key = re.sub(r"[^A-Z0-9]", "", name.upper()).replace("V", "")
    return _PROTOCOLS.get(key)


def _metadata(value: Any) -> str | None:
    if value is not None and (not isinstance(value, str) or len(value) > 256 or any(ord(c) < 32 for c in value)):
        raise ValueError("Invalid network sensor metadata.")
    return value


def _support(ep: Endpoint, protocol: str, supported: bool) -> None:
    if protocol in ep.protocols and ep.protocols[protocol] != supported:
        raise ValueError("Network report contains conflicting protocol results for one endpoint.")
    ep.protocols[protocol] = supported


def _algorithm_name(name: Any) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9@._+/-]{1,256}", name):
        raise ValueError("Invalid network algorithm name.")
    return name


def _testssl_time(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)) or not str(value).isdecimal():
        raise ValueError("Invalid testssl startTime metadata.")
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError("Invalid testssl startTime metadata.") from exc


def _address(value: Any) -> str | None:
    if value is None or value == "":
        return None
    try:
        if not isinstance(value, str):
            raise ValueError
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("Invalid resolved address in network report.") from exc


def _reported_sni(value: Any) -> str | None:
    if value is None or value == "":
        return None
    endpoint_name(value, 443)  # Validate as an inert hostname/IP, not a URL.
    return value.strip("[]").lower().rstrip(".")


def _cipher(name: str, protocol: str) -> dict:
    name = _algorithm_name(name)
    upper = name.upper()
    aes = re.search(r"AES[-_]?(128|192|256)", upper)
    mode = next((m for m in ("GCM", "CCM", "CBC", "CTR", "ECB") if m in upper), None)
    triple_des = "DES-CBC3" in upper or "3DES" in upper
    des = bool(re.search(r"(?:^|-)DES(?:-|$)", upper))
    primitive = (f"AES-{aes.group(1)}" if aes else "ChaCha20-Poly1305" if "CHACHA20" in upper and "POLY1305" in upper
                 else "3DES" if triple_des else "DES" if des else "RC4" if "RC4" in upper else name)
    return {"name": name, "primitive": primitive, "category": "symmetric-cipher" if aes or "CHACHA20" in upper or triple_des or des or "RC4" in upper else "cipher",
            "role": "encryption", "protocol": protocol, "mode": mode,
            "bits": int(aes.group(1)) if aes else 168 if triple_des else 56 if des else None}


def _cipher_protocol(text: str) -> str | None:
    match = re.search(r"(?:TLS|SSL)v?\d(?:[._]\d)?", text, re.I)
    return _protocol(match.group()) if match else None


def _is_suite(token: str) -> bool:
    return bool(re.fullmatch(r"(?:TLS|SSL)_[A-Z0-9_]+", token) or
                re.search(r"(?:^|-)(?:AES(?:128|192|256)|DES|RC[24]|CHACHA20|CAMELLIA(?:128|256)|ARIA(?:128|256)|IDEA|SEED|NULL)(?:-|$)", token))


def _testssl_ciphers(row: dict) -> list[dict]:
    identifier, text = str(row.get("id", "")), row.get("finding", "")
    if not isinstance(text, str) or re.search(r"not\s+(?:offered|supported|tested)|unable|could not|couldn't|failed|no matching", text, re.I):
        return []
    is_list = bool(re.fullmatch(r"(?:supportedciphers|cipherorder|cipher_order)_(?:TLS|SSL)v?\d(?:[._]\d)?", identifier, re.I))
    is_table_row = bool(re.fullmatch(r"cipher(?:[-_](?:tls|ssl)v?\d(?:[._]\d)?)?_[x0-9a-f]+", identifier, re.I))
    if not is_list and not is_table_row:
        return []
    tokens = text.split()
    if is_list and (not tokens or not all(_is_suite(token) and re.fullmatch(r"[A-Z0-9_-]{1,256}", token) for token in tokens)):
        return []
    protocol = _cipher_protocol(identifier) or _cipher_protocol(text) or "TLS"
    return [_cipher(token, protocol) for token in tokens if _is_suite(token)]


def _testssl(data: dict | list) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    if isinstance(data, list):
        grouped: dict[str, tuple[Endpoint, list]] = {}
        for row in data:
            if not isinstance(row["ip"], str):
                raise ValueError("Invalid testssl endpoint address.")
            parts = row["ip"].split("/", 1)
            host = parts[0]
            address = _address(parts[1]) if len(parts) == 2 else None
            endpoint = endpoint_name(host, row["port"])
            key = (endpoint, address)
            grouped.setdefault(key, (Endpoint("testssl.sh", endpoint, resolved_address=address), []))[1].append(row)
        inputs = [(ep, {"protocols": rows}) for ep, rows in grouped.values()]
    else:
        inputs = []
        if data.get("scanTime") == "Scan interrupted":
            raise ValueError("Cannot import an interrupted testssl report as completed evidence.")
        for result in _rows(data["scanResult"], "testssl scanResult"):
            endpoint = endpoint_name(result.get("targetHost") or result.get("ip"), result.get("port"))
            inputs.append((Endpoint("testssl.sh", endpoint, _metadata(data.get("version", data.get("testsslVersion"))),
                                    _testssl_time(data.get("startTime")), resolved_address=_address(result.get("ip"))), result))
    for ep, result in inputs:
        inconclusive = set()
        for section in ("protocols", "ciphers", "serverPreferences", "cipherTests"):
            for row in _rows(result.get(section, []), f"testssl {section}"):
                finding = row.get("finding", "")
                protocol = _protocol(str(row.get("id", "")))
                severity = str(row.get("severity", "")).upper()
                if protocol and (severity in {"WARN", "ERROR", "FATAL"} or isinstance(finding, str) and
                                 re.search(r"STARTTLS|handshake|not tested|couldn't|could not|timeout|interrupted", finding, re.I)):
                    inconclusive.add(protocol)
                    continue
                if not isinstance(finding, str) or severity in {"ERROR", "FATAL"}:
                    continue
                if protocol:
                    if re.search(r"(?:^|\bis\s+)not offered\b", finding, re.I):
                        _support(ep, protocol, False)
                    elif re.search(r"(?:^|\bis\s+)offered\b", finding, re.I):
                        _support(ep, protocol, True)
                else:
                    ep.algorithms.extend(_testssl_ciphers(row))
        for protocol in inconclusive:
            ep.protocols.pop(protocol, None)
        endpoints.append(ep)
    return endpoints


def _sslyze(data: dict) -> list[Endpoint]:
    endpoints = []
    for server in _rows(data["server_scan_results"], "SSLyze server_scan_results"):
        if server.get("scan_status") != "COMPLETED" or server.get("connectivity_status") != "COMPLETED":
            continue
        location = server.get("server_location") or {}
        if not isinstance(location, dict):
            raise ValueError("Invalid SSLyze server location.")
        ep = Endpoint("SSLyze", endpoint_name(location.get("hostname"), location.get("port")),
                      _metadata(data.get("sslyze_version")), _metadata(data.get("date_scans_completed")),
                      resolved_address=_address(location.get("ip_address")))
        network_configuration = server.get("network_configuration") or {}
        if not isinstance(network_configuration, dict):
            raise ValueError("Invalid SSLyze network configuration.")
        ep.sni = _reported_sni(network_configuration.get("tls_server_name_indication"))
        commands = server.get("scan_result") or {}
        if not isinstance(commands, dict):
            raise ValueError("Invalid SSLyze scan result.")
        for command, protocol in _SSLYZE_COMMANDS.items():
            attempt = commands.get(command) or {}
            if not isinstance(attempt, dict) or attempt.get("status") != "COMPLETED":
                continue
            result = attempt.get("result") or {}
            if not isinstance(result, dict) or not isinstance(result.get("is_tls_version_supported"), bool):
                continue
            ep.protocols[protocol] = result["is_tls_version_supported"]
            if not ep.protocols[protocol]:
                continue
            for accepted in _rows(result.get("accepted_cipher_suites", []), "SSLyze accepted ciphers"):
                cipher = accepted.get("cipher_suite") or {}
                if isinstance(cipher, dict) and isinstance(cipher.get("name"), str):
                    ep.algorithms.append(_cipher(cipher["name"], protocol))
        cert_attempt = commands.get("certificate_info") or {}
        if isinstance(cert_attempt, dict) and cert_attempt.get("status") == "COMPLETED":
            result = cert_attempt.get("result") or {}
            if not isinstance(result, dict):
                raise ValueError("Invalid SSLyze certificate result.")
            for deployment in _rows(result.get("certificate_deployments", []), "SSLyze certificates"):
                for entry in _rows(deployment.get("received_certificate_chain", []), "SSLyze certificate chain"):
                    pem = entry.get("as_pem")
                    if not isinstance(pem, str) or len(pem) > 65536:
                        raise ValueError("SSLyze certificate PEM is absent or exceeds its limit.")
                    try:
                        certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
                        facts = cert_facts(certificate)
                        facts["fingerprintSha256"] = certificate.fingerprint(hashes.SHA256()).hex()
                        ep.certificates.append(facts)
                    except (ValueError, TypeError, UnicodeError) as exc:
                        raise ValueError("Invalid certificate in SSLyze JSON.") from exc
        endpoints.append(ep)
    return endpoints


def _ssh(data: dict) -> list[Endpoint]:
    if data.get("error") or "client_ip" in data:
        raise ValueError("Only completed server ssh-audit reports are supported.")
    target = data.get("target")
    if isinstance(target, str) and not target.startswith("[") and target.count(":") > 1:
        host, port = target.rsplit(":", 1)
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("Invalid IPv6 ssh-audit target.") from exc
        endpoint = endpoint_name(host, port)
    else:
        endpoint = target_endpoint(target)
    ep = Endpoint("ssh-audit", endpoint)
    for section, role, category in (("kex", "key-establishment", "asymmetric-cipher"),
                                    ("key", "signing", "signature"),
                                    ("enc", "encryption", "symmetric-cipher"), ("mac", "integrity", "mac")):
        entries = data.get(section, [])
        if not isinstance(entries, list):
            raise ValueError("Invalid ssh-audit algorithm list.")
        for entry in entries:
            name = entry if isinstance(entry, str) else entry.get("algorithm") if isinstance(entry, dict) else None
            name = _algorithm_name(name)
            bits = entry.get("keysize") if isinstance(entry, dict) else None
            primitive = name
            # Never classify an unknown hybrid as only its classical component.
            if not any(marker in name.lower() for marker in ("mlkem", "ml-kem", "kyber", "sntrup")):
                if section == "kex":
                    primitive = "X25519" if "curve25519" in name else "ECDH" if name.startswith("ecdh-") else "DH" if "diffie-hellman" in name else name
                elif section == "key":
                    primitive = "Ed25519" if name == "ssh-ed25519" else "ECDSA" if name.startswith("ecdsa-") else "RSA" if "rsa" in name else name
                elif section == "mac":
                    # Preserve MAC role; a bare SHA-1 collision finding would be misleading.
                    primitive = "HMAC-SHA256" if name.startswith("hmac-sha2-256") else "SSH MAC"
            algorithm = _cipher(name, "SSH") if section == "enc" else {
                "name": name, "primitive": primitive, "category": category, "role": role,
                "protocol": "SSH", "mode": None, "bits": bits if isinstance(bits, int) and not isinstance(bits, bool) and bits > 0 else None,
            }
            ep.algorithms.append(algorithm)
    return [ep]


def parse_endpoints(data: object) -> list[Endpoint]:
    if not recognized_report(data):
        raise ValueError("Unsupported network JSON; use testssl.sh, SSLyze, or server ssh-audit output.")
    _bounded(data)
    if _flat_testssl(data) or isinstance(data, dict) and "scanResult" in data:
        endpoints = _testssl(data)
    elif isinstance(data, dict) and "server_scan_results" in data:
        endpoints = _sslyze(data)
    elif isinstance(data, list):
        endpoints = [ep for row in data if not row.get("error") for ep in _ssh(row)]
    else:
        endpoints = _ssh(data)
    if not any(ep.protocols or ep.algorithms or ep.certificates for ep in endpoints):
        raise ValueError("Network report contains no completed cryptographic checks.")
    return endpoints


def finding(ep: Endpoint, report_path: str, scan_id: str, primitive: str, category: str,
            role: str, *, name: str | None = None, protocol: str | None = None,
            mode: str | None = None, bits: int | None = None, certificate: dict | None = None,
            kind: str = "supported") -> RawFinding:
    identity = json.dumps([ep.endpoint, ep.resolved_address, ep.sni, protocol, category, name or primitive, kind])
    network = {"sensor": ep.sensor, "sensorVersion": ep.version, "endpoint": ep.endpoint,
               "resolvedAddress": ep.resolved_address, "sni": ep.sni,
               "observedAt": ep.observed_at, "report": report_path, "observationKind": kind,
               "identity": hashlib.sha256(identity.encode()).hexdigest()[:24],
               "testedProtocols": dict(ep.protocols), "protocol": protocol,
               "algorithm": name or primitive, "configuration": ep.configuration}
    if name and category in {"cipher", "symmetric-cipher"}:
        network["cipherSuite"] = name
    return RawFinding(sourceModule="M10_network_report_scanner", scanTargetId=scan_id,
                      filePath=report_path, lineNumber=1, library=None,
                      rawSignal=f"{ep.sensor} report: {ep.endpoint} {kind} {name or primitive}",
                      detectedPrimitive=primitive, primitiveCategory=category, confidence=0.95,
                      detectionTier="network-report", usageContext=role,
                      artifactType="certificate" if certificate else "protocol" if category == "protocol" else "algorithm",
                      protocol=protocol, mode=mode, keySizeBits=bits,
                      certificateFacts=certificate, networkFacts=network)


def emit_findings(ep: Endpoint, report_path: str, scan_id: str) -> list[RawFinding]:
    findings = [finding(ep, report_path, scan_id, proto, "protocol", "transport", protocol=proto)
                for proto, supported in ep.protocols.items() if supported]
    for a in ep.algorithms:
        findings.append(finding(ep, report_path, scan_id, a["primitive"], a["category"], a["role"],
                                name=a["name"], protocol=a["protocol"], mode=a["mode"], bits=a["bits"],
                                kind="advertised" if ep.sensor == "ssh-audit" else "supported"))
    for cert in ep.certificates:
        findings.append(finding(ep, report_path, scan_id, cert["keyAlgorithm"], "certificate", "certificate",
                                name=cert["fingerprintSha256"], protocol="TLS", certificate=cert,
                                bits=cert.get("keySizeBits"), kind="certificate-presented"))
    return list({f.networkFacts["identity"]: f for f in findings}.values())


def parse_report(data: object, report_path: str, scan_id: str) -> list[RawFinding]:
    return [f for ep in parse_endpoints(data) for f in emit_findings(ep, report_path, scan_id)]
