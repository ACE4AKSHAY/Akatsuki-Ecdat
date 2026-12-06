"""Regression cases from the native-format and integration review."""
import copy
import io
import json
from pathlib import Path
import zipfile

import pytest

from backend.engine.cbom_validator import validate_document
from backend.engine.normalizer import build_cyclonedx_document, normalize_findings
from backend.ingestion import extract_zip
from backend.scanners.network.adapters import parse_report
from backend.scanners.network.scanner import scan_network_path
from backend.scanners.runner import run_scanners
from backend.tests.test_network import make_binding, make_testssl_report, sslyze_report, write_report


@pytest.mark.parametrize("name", ["folder/Z:escaped.txt", "folder/file.txt:stream", "folder/.. /escaped.txt"])
def test_zip_rejects_windows_special_segments_before_writes(tmp_path, monkeypatch, name):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(name, "benign fixture")
    archive.seek(0)
    def forbidden(*args, **kwargs):
        pytest.fail("Unsafe archive reached an output-file write")
    monkeypatch.setattr(Path, "open", forbidden)
    with pytest.raises(ValueError, match="ordinary|relative|workspace"):
        extract_zip(archive, tmp_path / "expanded")


@pytest.mark.parametrize("sensor", ["testssl", "sslyze"])
def test_same_host_different_resolved_addresses_remain_distinct(sensor):
    if sensor == "testssl":
        data = make_testssl_report()
        other = copy.deepcopy(data["scanResult"][0])
        other["ip"] = "192.0.2.2"
        data["scanResult"].append(other)
        expected = 6
    else:
        data = sslyze_report()
        first = data["server_scan_results"][0]
        first["server_location"]["ip_address"] = "192.0.2.1"
        other = copy.deepcopy(first)
        other["server_location"]["ip_address"] = "192.0.2.2"
        data["server_scan_results"].append(other)
        expected = 4
    assets = normalize_findings(parse_report(data, "report.json", "backends"))
    assert len(assets) == expected
    assert {a.ecdatEnrichment.evidence["network"]["resolvedAddress"] for a in assets} == {"192.0.2.1", "192.0.2.2"}


def test_flat_testssl_checks_do_not_conflict_across_backend_addresses():
    rows = [{"id": "TLS1_3", "ip": f"edge.example/192.0.2.{i}", "port": "443", "finding": "offered"}
            for i in (1, 2)]
    rows += [{"id": "TLS1", "ip": "edge.example/192.0.2.1", "port": "443", "finding": "offered"},
             {"id": "TLS1", "ip": "edge.example/192.0.2.2", "port": "443", "finding": "not offered"}]
    assets = normalize_findings(parse_report(rows, "flat.json", "backends"))
    assert len(assets) == 3


def test_sslyze_sni_is_part_of_the_observation_identity():
    data = sslyze_report()
    first = data["server_scan_results"][0]
    first["network_configuration"] = {"tls_server_name_indication": "a.example"}
    other = copy.deepcopy(first)
    other["network_configuration"]["tls_server_name_indication"] = "b.example"
    data["server_scan_results"].append(other)
    assets = normalize_findings(parse_report(data, "sni.json", "sni"))
    assert len(assets) == 4
    assert {a.ecdatEnrichment.evidence["network"]["sni"] for a in assets} == {"a.example", "b.example"}


def test_native_ssh_batch_and_unbracketed_ipv6_target():
    data = [{"target": host, "banner": {}, "kex": ["curve25519-sha256"]}
            for host in ("a.example:22", "2001:db8::1:2222")]
    data.append({"target": "failed.example:22", "error": "connection refused"})
    facts = [f.networkFacts for f in parse_report(data, "ssh-batch.json", "batch")]
    assert {f["endpoint"] for f in facts} == {"a.example:22", "[2001:db8::1]:2222"}


def certificate_report():
    data = sslyze_report()
    pem = (Path(__file__).resolve().parents[2] / "seed_corpus/certs/good_rsa2048.pem").read_text()
    pem = pem[pem.index("-----BEGIN CERTIFICATE-----"):]
    data["server_scan_results"][0]["scan_result"]["certificate_info"] = {
        "status": "COMPLETED", "result": {"certificate_deployments": [{"received_certificate_chain": [{"as_pem": pem}]}]},
    }
    return data


@pytest.mark.parametrize("source_type", ["network", "path"])
def test_certificate_exports_consistently_for_both_import_routes(tmp_path, monkeypatch, source_type):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    report = write_report(tmp_path, certificate_report())
    assets = normalize_findings(run_scanners(source_type, str(report), "certificate"))
    cert = next(a for a in assets if a.ecdatEnrichment.artifactType == "certificate")
    document = build_cyclonedx_document("certificate", assets).model_dump(by_alias=True)
    assert validate_document(document) == []
    component = next(c for c in document["components"] if c["bom-ref"] == cert.bom_ref)
    assert component["cryptoProperties"]["assetType"] == "certificate"


def test_testssl_native_cipher_lists_keep_weak_suites_and_protocols():
    data = make_testssl_report()
    data["scanResult"][0]["serverPreferences"] = [
        {"id": "supportedciphers_TLSv1_2", "severity": "INFO", "finding": "DES-CBC3-SHA RC4-SHA AES128-SHA"},
        {"id": "supportedciphers_TLSv1_1", "severity": "INFO", "finding": "AES128-SHA"},
        {"id": "supportedciphers_TLSv1_3", "severity": "WARN", "finding": "TLS_AES_256_GCM_SHA384 not offered"},
        {"id": "cipher_order", "severity": "WARN", "finding": "Could not determine AES256-GCM-SHA384 support"},
    ]
    findings = parse_report(data, "ciphers.json", "ciphers")
    ciphers = [f for f in findings if f.networkFacts.get("cipherSuite")]
    assert len(ciphers) == 4
    assert {f.detectedPrimitive for f in ciphers} == {"3DES", "RC4", "AES-128"}
    assert {(f.networkFacts["cipherSuite"], f.protocol) for f in ciphers if f.detectedPrimitive == "AES-128"} == {
        ("AES128-SHA", "TLSv1.1"), ("AES128-SHA", "TLSv1.2"),
    }


def test_starttls_diagnostic_invalidates_the_paired_negative_result(tmp_path):
    make_binding(tmp_path)
    data = make_testssl_report()
    data["scanResult"][0]["protocols"].append({"id": "TLS1_2", "severity": "WARN",
        "finding": "received 4xx/5xx after STARTTLS handshake"})
    write_report(tmp_path, data)
    facts = scan_network_path(tmp_path, "starttls")[0].networkFacts
    assert "TLSv1.2" not in facts["testedProtocols"]
    assert facts["configuration"]["configuredButRejectedProtocols"] == []
    assert facts["configuration"]["untestedProtocols"] == ["TLSv1.2"]


@pytest.mark.parametrize("text", [
    'return 200 "ssl_protocols TLSv1.2; # not a directive";',
    "set $x 'ssl_protocols TLSv1.2;';",
])
def test_nginx_quoted_text_cannot_supply_protocol_policy(tmp_path, text):
    make_binding(tmp_path)
    (tmp_path / "nginx.conf").write_text(text)
    with pytest.raises(ValueError, match="absent|ambiguous"):
        scan_network_path(tmp_path, "quoted")


def test_nginx_quote_comment_and_escape_lexing_retains_the_real_directive(tmp_path):
    make_binding(tmp_path)
    (tmp_path / "nginx.conf").write_text('return 200 "escaped \\" quote # ssl_protocols TLSv1;";\nssl_protocols TLSv1.3; # actual policy\n')
    facts = scan_network_path(tmp_path, "quoted")[0].networkFacts
    assert facts["configuration"]["configuredProtocols"] == ["TLSv1.3"]


def test_explicit_network_directory_cannot_silently_skip_oversized_json(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_MAX_INVENTORY_MIB", "1")
    write_report(tmp_path, make_testssl_report())
    (tmp_path / "large.json").write_text(" " * (1024 * 1024 + 1))
    with pytest.raises(ValueError, match="limit"):
        scan_network_path(tmp_path, "batch")


def test_named_manifest_must_have_the_known_format(tmp_path):
    write_report(tmp_path, make_testssl_report())
    write_report(tmp_path, {"format": "ecdat-netwrok-v1", "bindings": []}, "ecdat-network.json")
    with pytest.raises(ValueError, match="manifest|format"):
        scan_network_path(tmp_path, "batch")


def test_token_budget_is_checked_before_json_object_materialization(tmp_path, monkeypatch):
    report = tmp_path / "large-array.json"
    report.write_text('{"scanResult":[],"unused":[' + ','.join(['null'] * 100_001) + ']}')
    def forbidden(*args, **kwargs):
        pytest.fail("Oversized value array reached json.loads")
    monkeypatch.setattr("backend.scanners.network.scanner.json.loads", forbidden)
    with pytest.raises(ValueError, match="record limit"):
        scan_network_path(report, "budget")
