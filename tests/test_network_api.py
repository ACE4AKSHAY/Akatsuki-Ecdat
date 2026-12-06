"""Network evidence survives the actual queue, API, assessment and CBOM export."""
import io
import csv
import json
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import validate

from backend.engine.cbom_validator import validate_document
from backend.engine.normalizer import normalize_findings
from backend.main import app
from backend.scanners.network.adapters import parse_report
from backend.scanners.runner import run_scanners
from backend.tests.test_network import make_testssl_report, sslyze_report, write_report


def wait_finished(client, scan_id):
    for _ in range(120):
        response = client.get(f"/scans/{scan_id}")
        assert response.status_code == 200
        item = response.json()
        if item["status"] in {"completed", "failed"}:
            return item
        time.sleep(0.05)
    pytest.fail("Network import did not complete")


@pytest.mark.parametrize("data", [make_testssl_report(), sslyze_report(), {
    "target": "ssh.example:22", "banner": {"protocol": "2.0"},
    "kex": [{"algorithm": "curve25519-sha256", "notes": {}}],
    "key": [{"algorithm": "ssh-ed25519", "notes": {}}], "enc": [], "mac": [],
}])
def test_network_upload_persists_endpoint_and_schema_valid_export(tmp_path, monkeypatch, data):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    with TestClient(app) as client:
        response = client.post("/scans/upload", data={"sourceType": "network"},
                               files={"file": ("sensor.json", json.dumps(data), "application/json")})
        assert response.status_code == 202, response.text
        result = wait_finished(client, response.json()["scanId"])
        assert result["status"] == "completed", result
        scan_id = result["scanId"]
        inventory = client.get("/assets", params={"scanId": scan_id}).json()["items"]
        assert inventory
        for item in inventory:
            network = item["ecdatEnrichment"]["evidence"]["network"]
            assert network["endpoint"]
            assert network["report"] == "sensor.json"
            assert item["ecdatEnrichment"]["exposure"] == "unknown"
        exported = client.get(f"/cbom/{scan_id}").json()
        assert validate_document(exported) == []
        assert any(prop["name"] == "ecdat:evidence" and "endpoint" in prop["value"]
                   for comp in exported["components"] for prop in comp.get("properties", []))
        csv_report = client.get(f"/reports/{scan_id}", params={"format": "csv"})
        rows = list(csv.DictReader(io.StringIO(csv_report.text)))
        assert rows and all(row["Network Endpoint"] and row["Network Sensor"] for row in rows)


def test_normalization_keeps_two_endpoints_and_distinct_ciphers_in_one_report():
    data = make_testssl_report()
    other = make_testssl_report("other.example")["scanResult"][0]
    data["scanResult"].append(other)
    raw = parse_report(data, "public-report.json", "multi-endpoint")
    assets = normalize_findings(raw)
    assert len(assets) == 6
    assert len({a.bom_ref for a in assets}) == 6
    assert {a.ecdatEnrichment.evidence["network"]["endpoint"] for a in assets} == {
        "edge.example:443", "other.example:443",
    }
    tls = next(a for a in assets if a.name == "TLSv1.3")
    assert tls.ecdatEnrichment.dataClassification == "Unknown"
    assert tls.ecdatEnrichment.hndlTier == "Unknown"


def test_local_network_input_uses_existing_snapshot_boundary(tmp_path):
    path = write_report(tmp_path, make_testssl_report())
    findings = run_scanners("network", str(path), "network-local")
    assert len(findings) == 3
    assert all(f.networkFacts["endpoint"] == "edge.example:443" for f in findings)


def test_ssh_context_never_inherits_a_tls_migration_plan():
    raw = parse_report({"target": "ssh.example:22", "banner": {"protocol": "2.0"},
                        "kex": ["curve25519-sha256"], "key": ["ssh-ed25519"], "enc": [], "mac": []},
                       "ssh.json", "ssh-planning")
    assets = normalize_findings(raw)
    for asset in assets:
        enc = asset.ecdatEnrichment
        assert enc.migrationAction == "manual-review"
        assert enc.recommendedReplacement == "Review required"
        assert not enc.candidates
        assert "TLS" not in json.dumps(enc.playbook)


def test_unclassified_ssh_hybrid_is_not_classified_as_its_classical_substring():
    name = "mlkem768x25519-sha256"
    raw = parse_report({"target": "ssh.example:22", "banner": {}, "kex": [name]}, "ssh.json", "hybrid")
    asset = normalize_findings(raw)[0]
    assert asset.name == name
    assert asset.ecdatEnrichment.quantumStatus == "unknown"
    assert asset.ecdatEnrichment.classicalStatus == "unknown"
    assert asset.ecdatEnrichment.migrationAction == "manual-review"


def test_ssh_context_save_keeps_sensor_protocol_and_network_assumptions(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    report = write_report(tmp_path, {"target": "ssh.example:22", "banner": {}, "kex": ["curve25519-sha256"]})
    with TestClient(app) as client:
        scan = client.post("/scans", json={"sourceType": "network", "target": str(report)}).json()
        wait_finished(client, scan["scanId"])
        asset = client.get("/assets", params={"scanId": scan["scanId"]}).json()["items"][0]
        ref = asset["bom-ref"]
        response = client.patch(f"/assets/{ref}/context", json={"usageContext": "transport"})
        assert response.status_code == 200, response.text
        enrichment = response.json()["asset"]["ecdatEnrichment"]
        assert "TLS" not in json.dumps(enrichment["blockers"] + enrichment["playbook"])
        assert any("scenario defaults" in item for item in enrichment["assumptions"])
        response = client.patch(f"/assets/{ref}/context", json={"protocol": "TLSv1.3"})
        assert response.status_code == 422


def test_cbom_diff_identifies_changed_network_configuration(tmp_path, monkeypatch):
    from backend.tests.test_network import make_binding
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    reports = tmp_path / "reports"
    reports.mkdir()
    make_binding(reports)
    with TestClient(app) as client:
        first = client.post("/scans", json={"sourceType": "network", "target": str(reports)}).json()["scanId"]
        assert wait_finished(client, first)["status"] == "completed"
        (reports / "nginx.conf").write_text("ssl_protocols TLSv1.3;\n")
        second = client.post("/scans", json={"sourceType": "network", "target": str(reports)}).json()["scanId"]
        assert wait_finished(client, second)["status"] == "completed"
        diff = client.get(f"/cbom/{second}/diff", params={"against": first}).json()
        assert diff["summary"]["changed"] > 0
        drift = next(row for row in diff["changed"] if row["name"] == "TLS configuration drift")
        assert drift["networkEndpoint"] == "edge.example:443"
        assert drift["observationIdentity"]
        assert drift["before"]["networkEvidence"] != drift["after"]["networkEvidence"]


@pytest.mark.parametrize("format", ["csv", "xlsx"])
def test_spreadsheet_exports_include_the_reported_observation_time(tmp_path, monkeypatch, format):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    data = make_testssl_report()
    data["startTime"] = "1700000000"
    with TestClient(app) as client:
        scan_id = client.post("/scans/upload", data={"sourceType": "network"},
            files={"file": ("time.json", json.dumps(data), "application/json")}).json()["scanId"]
        assert wait_finished(client, scan_id)["status"] == "completed"
        response = client.get(f"/reports/{scan_id}", params={"format": format})
        assert response.status_code == 200
        if format == "csv":
            rows = list(csv.DictReader(io.StringIO(response.text)))
        else:
            from openpyxl import load_workbook
            values = list(load_workbook(io.BytesIO(response.content), read_only=True).active.values)
            rows = [dict(zip(values[0], row)) for row in values[1:]]
        assert rows and all(row["Observed At"] == "2023-11-14T22:13:20+00:00" for row in rows)


def test_zip_workspace_reconciles_only_the_explicitly_bound_endpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("report.json", json.dumps(make_testssl_report()))
        archive.writestr("nginx.conf", "ssl_protocols TLSv1.3;\n")
        archive.writestr("ecdat-network.json", json.dumps({"format": "ecdat-network-v1", "bindings": [{
            "report": "report.json", "endpoint": "edge.example:443", "config": "nginx.conf",
        }]}))
    with TestClient(app) as client:
        response = client.post("/scans/upload", files={"file": ("network.zip", buffer.getvalue(), "application/zip")})
        assert response.status_code == 202
        result = wait_finished(client, response.json()["scanId"])
        assert result["status"] == "completed", result
        items = client.get("/assets", params={"scanId": result["scanId"]}).json()["items"]
        drift = next(item for item in items if item["name"] == "TLS configuration drift")
        assert drift["ecdatEnrichment"]["evidence"]["network"]["configuration"]["unexpectedProtocols"] == ["TLSv1"]


def test_invalid_explicit_network_upload_is_a_failed_scan_not_a_clean_result(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    with TestClient(app) as client:
        response = client.post("/scans/upload", data={"sourceType": "network"},
                               files={"file": ("bad.json", "{bad json", "application/json")})
        assert response.status_code == 202
        result = wait_finished(client, response.json()["scanId"])
        assert result["status"] == "failed"
        assert result["assetCount"] == 0


def test_network_raw_findings_validate_against_shared_contract():
    schema = json.loads((Path(__file__).resolve().parents[1] / "shared/schemas/raw_finding.schema.json").read_text())
    for finding in parse_report(make_testssl_report(), "report.json", "contract"):
        validate(finding.model_dump(), schema)


def test_network_diff_does_not_collapse_same_algorithm_across_endpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    data = make_testssl_report()
    data["scanResult"].append(make_testssl_report("other.example")["scanResult"][0])
    report = write_report(tmp_path, data)
    with TestClient(app) as client:
        first = client.post("/scans", json={"sourceType": "network", "target": str(report)})
        assert first.status_code == 202
        baseline = wait_finished(client, first.json()["scanId"])
        assert baseline["assetCount"] == 6
        write_report(tmp_path, make_testssl_report())
        second = client.post("/scans", json={"sourceType": "network", "target": str(report)})
        assert second.status_code == 202
        current = wait_finished(client, second.json()["scanId"])
        assert current["assetCount"] == 3
        diff = client.get(f"/cbom/{current['scanId']}/diff", params={"against": baseline["scanId"]}).json()
        assert diff["summary"] == {"added": 0, "removed": 3, "changed": 0, "unchanged": 3}
