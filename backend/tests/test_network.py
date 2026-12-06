"""M10 imports observations, never guesses support from incomplete reports."""
import json
from pathlib import Path

import pytest

from backend.scanners.network.adapters import parse_report
from backend.scanners.network.scanner import scan_network_path


def make_testssl_report(host="edge.example"):
    return {"testsslVersion": "3.2", "scanResult": [{
        "targetHost": host, "ip": "192.0.2.1", "port": "443",
        "protocols": [
            {"id": "TLS1", "severity": "HIGH", "finding": "offered"},
            {"id": "TLS1_2", "severity": "OK", "finding": "not offered"},
            {"id": "TLS1_3", "severity": "OK", "finding": "offered"},
        ],
        "serverPreferences": [{"id": "cipher_order_TLSv1_3", "severity": "OK",
                               "finding": "TLS_AES_256_GCM_SHA384"}],
    }]}


def sslyze_report():
    return {"sslyze_version": "6.2.0", "server_scan_results": [{
        "server_location": {"hostname": "api.example", "port": 8443},
        "connectivity_status": "COMPLETED", "scan_status": "COMPLETED",
        "scan_result": {
            "tls_1_0_cipher_suites": {"status": "ERROR", "result": None},
            "tls_1_2_cipher_suites": {"status": "COMPLETED", "result": {
                "is_tls_version_supported": False, "accepted_cipher_suites": []}},
            "tls_1_3_cipher_suites": {"status": "COMPLETED", "result": {
                "is_tls_version_supported": True,
                "accepted_cipher_suites": [{"cipher_suite": {
                    "name": "TLS_AES_128_GCM_SHA256", "key_size": 128}}],
            }},
        },
    }]}


def write_report(tmp_path, data, name="report.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_testssl_structured_support_and_cipher_evidence():
    findings = parse_report(make_testssl_report(), "testssl.json", "net-test")
    names = {f.detectedPrimitive for f in findings}
    assert names == {"TLSv1", "TLSv1.3", "AES-256"}
    cipher = next(f for f in findings if f.detectedPrimitive == "AES-256")
    assert cipher.mode == "GCM"
    assert cipher.networkFacts["endpoint"] == "edge.example:443"
    assert cipher.networkFacts["cipherSuite"] == "TLS_AES_256_GCM_SHA384"
    assert cipher.networkFacts["observationKind"] == "supported"
    assert all(f.sourceModule == "M10_network_report_scanner" for f in findings)


def test_testssl_flat_groups_endpoints_and_does_not_import_negative_checks():
    data = [
        {"id": "TLS1_3", "ip": "a.example/192.0.2.1", "port": "443", "severity": "OK", "finding": "offered"},
        {"id": "TLS1_3", "ip": "b.example/192.0.2.2", "port": "443", "severity": "OK", "finding": "offered"},
        {"id": "TLS1", "ip": "a.example/192.0.2.1", "port": "443", "severity": "OK", "finding": "not offered"},
    ]
    findings = parse_report(data, "flat.json", "net-test")
    assert len(findings) == 2
    assert {f.networkFacts["endpoint"] for f in findings} == {"a.example:443", "b.example:443"}


def test_sslyze_uses_completed_attempts_and_does_not_infer_key_exchange():
    findings = parse_report(sslyze_report(), "sslyze.json", "net-test")
    assert {f.detectedPrimitive for f in findings} == {"TLSv1.3", "AES-128"}
    assert all(f.networkFacts["endpoint"] == "api.example:8443" for f in findings)
    assert all("TLSv1" not in f.networkFacts["testedProtocols"] for f in findings)
    assert not any(f.primitiveCategory == "asymmetric-cipher" for f in findings)


def test_sslyze_certificate_facts_exclude_raw_pem():
    data = sslyze_report()
    cert_path = Path(__file__).resolve().parents[2] / "seed_corpus/certs/good_rsa2048.pem"
    pem = cert_path.read_text(encoding="utf-8")
    pem = pem[pem.index("-----BEGIN CERTIFICATE-----"):]
    data["server_scan_results"][0]["scan_result"]["certificate_info"] = {
        "status": "COMPLETED", "result": {"certificate_deployments": [{
            "received_certificate_chain": [{"as_pem": pem}],
        }]},
    }
    findings = parse_report(data, "sslyze.json", "net-test")
    cert = next(f for f in findings if f.artifactType == "certificate")
    assert cert.certificateFacts["keySizeBits"] == 2048
    assert cert.certificateFacts["fingerprintSha256"]
    assert "BEGIN CERTIFICATE" not in cert.model_dump_json()


@pytest.mark.parametrize("modern", [True, False])
def test_ssh_audit_proposals_keep_their_roles_and_endpoint(modern):
    def entries(names):
        return [{"algorithm": name, "notes": {}} for name in names] if modern else names
    data = {"target": "ssh.example:2222", "banner": {"protocol": "2.0"},
            "kex": entries(["curve25519-sha256", "mlkem768x25519-sha256"]),
            "key": entries(["ssh-ed25519"]), "enc": entries(["aes256-gcm@openssh.com"]),
            "mac": entries(["hmac-sha2-256"])}
    findings = parse_report(data, "ssh.json", "net-test")
    assert len(findings) == 5
    assert {f.networkFacts["observationKind"] for f in findings} == {"advertised"}
    assert {f.networkFacts["endpoint"] for f in findings} == {"ssh.example:2222"}
    assert next(f for f in findings if f.detectedPrimitive == "X25519").usageContext == "key-establishment"
    assert any(f.detectedPrimitive == "mlkem768x25519-sha256" for f in findings)


@pytest.mark.parametrize("data", [
    {}, {"components": []}, {"target": "ssh.example:22", "error": "connection refused"},
    {"client_ip": "192.0.2.2", "banner": {}, "kex": []},
])
def test_unsupported_or_error_only_input_fails_visibly(data):
    with pytest.raises(ValueError):
        parse_report(data, "bad.json", "net-test")


@pytest.mark.parametrize("port", [0, 65536, "invalid", True])
def test_invalid_endpoint_port_is_rejected(port):
    data = make_testssl_report()
    data["scanResult"][0]["port"] = port
    with pytest.raises(ValueError):
        parse_report(data, "bad-port.json", "net-test")


def test_sslyze_all_failed_is_not_a_successful_empty_inventory():
    data = sslyze_report()
    data["server_scan_results"][0]["scan_status"] = "ERROR_NO_CONNECTIVITY"
    with pytest.raises(ValueError, match="completed"):
        parse_report(data, "failed.json", "net-test")


def test_negative_only_completed_checks_are_a_valid_empty_inventory():
    data = make_testssl_report()
    data["scanResult"][0]["protocols"] = [
        {"id": "TLS1", "severity": "OK", "finding": "not offered"},
    ]
    data["scanResult"][0].pop("serverPreferences")
    assert parse_report(data, "negative.json", "net-test") == []


def test_report_size_limit_and_bad_json(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_MAX_INVENTORY_MIB", "1")
    big = tmp_path / "big.json"
    big.write_text(" " * (1024 * 1024 + 1))
    with pytest.raises(ValueError, match="limit"):
        scan_network_path(big, "net-test")
    broken = tmp_path / "broken.json"
    broken.write_text("{broken")
    with pytest.raises(ValueError, match="JSON"):
        scan_network_path(broken, "net-test")


def test_nested_report_is_bounded():
    data = make_testssl_report()
    node = data
    for _ in range(70):
        node["nested"] = {}
        node = node["nested"]
    with pytest.raises(ValueError, match="nesting"):
        parse_report(data, "deep.json", "net-test")


@pytest.mark.parametrize("name", ["<b>ssh-rsa</b>", "ssh-rsa\nspoofed", "\x00rsa"])
def test_ssh_algorithm_names_are_bounded_protocol_identifiers(name):
    data = {"target": "ssh.example:22", "banner": {}, "key": [name]}
    with pytest.raises(ValueError, match="algorithm"):
        parse_report(data, "bad-ssh.json", "net-test")


def test_malformed_completed_certificate_result_fails_as_invalid_input():
    data = sslyze_report()
    data["server_scan_results"][0]["scan_result"]["certificate_info"] = {
        "status": "COMPLETED", "result": ["not a certificate result"],
    }
    with pytest.raises(ValueError, match="SSLyze"):
        parse_report(data, "bad-certificate.json", "net-test")


def test_report_record_limit_rejects_large_arrays():
    data = make_testssl_report()
    data["unused"] = [None] * 100_001
    with pytest.raises(ValueError, match="record limit"):
        parse_report(data, "many-records.json", "net-test")


def test_sensor_metadata_cannot_contain_objects():
    data = make_testssl_report()
    data["version"] = {"unexpected": "object"}
    with pytest.raises(ValueError, match="metadata"):
        parse_report(data, "bad-version.json", "net-test")


def test_conflicting_protocol_results_are_not_silently_overwritten():
    data = make_testssl_report()
    data["scanResult"][0]["protocols"].append({"id": "TLS1", "finding": "not offered"})
    with pytest.raises(ValueError, match="conflicting"):
        parse_report(data, "conflicting.json", "net-test")


def test_native_testssl_timestamp_is_start_epoch_and_scan_time_is_duration():
    data = make_testssl_report()
    data.update(version="3.3dev", startTime="1700000000", scanTime=42)
    facts = parse_report(data, "native.json", "net-test")[0].networkFacts
    assert facts["sensorVersion"] == "3.3dev"
    assert facts["observedAt"] == "2023-11-14T22:13:20+00:00"


def test_interrupted_testssl_report_cannot_become_completed_evidence():
    data = make_testssl_report()
    data["scanTime"] = "Scan interrupted"
    with pytest.raises(ValueError, match="interrupted"):
        parse_report(data, "interrupted.json", "net-test")


def make_binding(tmp_path, config="nginx.conf", endpoint="edge.example:443"):
    write_report(tmp_path, make_testssl_report())
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;\n")
    return write_report(tmp_path, {"format": "ecdat-network-v1", "bindings": [
        {"report": "report.json", "endpoint": endpoint, "config": config},
    ]}, "ecdat-network.json")


def test_binding_compares_only_observed_or_explicitly_rejected_protocols(tmp_path):
    make_binding(tmp_path)
    findings = scan_network_path(tmp_path, "net-test")
    drift = next(f for f in findings if f.networkFacts["observationKind"] == "configuration-drift")
    compare = drift.networkFacts["configuration"]
    assert compare["unexpectedProtocols"] == ["TLSv1"]
    assert compare["configuredButRejectedProtocols"] == ["TLSv1.2"]
    assert compare["status"] == "drift"
    assert compare["source"] == "nginx.conf"


def test_partial_report_does_not_turn_missing_tests_into_rejections(tmp_path):
    make_binding(tmp_path)
    data = make_testssl_report()
    data["scanResult"][0]["protocols"] = [
        {"id": "TLS1_3", "severity": "OK", "finding": "offered"},
    ]
    write_report(tmp_path, data)
    findings = scan_network_path(tmp_path, "net-test")
    assert not any(f.networkFacts["observationKind"] == "configuration-drift" for f in findings)
    assert findings[0].networkFacts["configuration"]["untestedProtocols"] == ["TLSv1.2"]


@pytest.mark.parametrize("config", ["../outside.conf", "C:/Windows/win.ini", "/etc/ssl.conf"])
def test_binding_cannot_read_outside_workspace(tmp_path, config):
    make_binding(tmp_path, config=config)
    with pytest.raises(ValueError, match="relative|workspace"):
        scan_network_path(tmp_path, "net-test")


def test_binding_cannot_guess_an_endpoint_or_merge_multiple_server_policies(tmp_path):
    make_binding(tmp_path, endpoint="other.example:443")
    with pytest.raises(ValueError, match="endpoint"):
        scan_network_path(tmp_path, "net-test")
    make_binding(tmp_path)
    (tmp_path / "nginx.conf").write_text("server { ssl_protocols TLSv1.2; }\nserver { ssl_protocols TLSv1.3; }")
    with pytest.raises(ValueError, match="ambiguous"):
        scan_network_path(tmp_path, "net-test")


def test_network_input_does_not_run_external_sensors(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Offline import attempted a subprocess or a network connection")
    monkeypatch.setattr("subprocess.run", forbidden)
    monkeypatch.setattr("socket.create_connection", forbidden)
    path = write_report(tmp_path, make_testssl_report())
    assert scan_network_path(path, "net-test")


def test_auto_detection_skips_unrelated_json(tmp_path):
    write_report(tmp_path, {"name": "not-a-network-report"})
    assert scan_network_path(tmp_path, "net-test", strict=False) == []
