"""Transition snapshots survive persistence, re-planning and interchange."""
import copy
import csv
import io
import json

import pytest
from fastapi.testclient import TestClient

from backend.api.cbom import _fingerprint
from backend.database import SessionLocal
from backend.engine.cbom_validator import validate_document
from backend.main import app
from backend.models.db_models import Asset, AuditEvent
from tests.test_network_api import wait_finished


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    report = tmp_path / "ssh.json"
    report.write_text(json.dumps({"target": "ssh.example:22", "banner": {},
        "key": [{"algorithm": "ssh-rsa", "keysize": 2048}]}))
    with TestClient(app) as client:
        sid = client.post("/scans", json={"sourceType": "network", "target": str(report)}).json()["scanId"]
        assert wait_finished(client, sid)["status"] == "completed"
        asset = client.get("/assets", params={"scanId": sid}).json()["items"][0]
        yield client, sid, asset


def test_posture_is_saved_and_exposed_in_roadmap_and_cbom(scanned):
    client, sid, asset = scanned
    posture = asset["ecdatEnrichment"]["transitionPosture"]
    assert posture["deprecationOn"] == "2031-01-01"
    assert posture["disallowedOn"] == "2036-01-01"
    assert posture["parameterStatus"] == "meets-size-minimum"
    assert client.get(f"/assets/{asset['bom-ref']}").json()["assessment"]["transitionPosture"] == posture
    roadmap = client.get(f"/roadmap/{sid}").json()
    item = next(row for phase in roadmap["phases"] for row in phase["items"] if row["bomRef"] == asset["bom-ref"])
    assert item["transitionPosture"] == posture
    document = client.get(f"/cbom/{sid}").json()
    assert validate_document(document) == []
    props = document["components"][0]["properties"]
    assert json.loads(next(p["value"] for p in props if p["name"] == "ecdat:transitionPosture")) == posture


def test_legacy_scan_is_not_silently_reassessed(scanned):
    client, sid, asset = scanned
    with SessionLocal() as db:
        row = db.query(Asset).filter(Asset.bom_ref == asset["bom-ref"]).one()
        data = json.loads(row.asset_json)
        data["ecdatEnrichment"].pop("transitionPosture", None)
        row.asset_json = json.dumps(data)
        db.commit()
    roadmap = client.get(f"/roadmap/{sid}").json()
    assert all(row["transitionPosture"] is None for phase in roadmap["phases"] for row in phase["items"])


def test_context_override_audits_posture_and_refreshes_the_cbom(scanned):
    client, sid, asset = scanned
    ref = asset["bom-ref"]
    old = asset["ecdatEnrichment"]["transitionPosture"]
    result = client.patch(f"/assets/{ref}/context", json={"usageContext": "key-establishment"})
    assert result.status_code == 200, result.text
    new = result.json()["asset"]["ecdatEnrichment"]["transitionPosture"]
    assert new["policyId"] != old["policyId"]
    assert new["parameterStatus"] == "meets-size-minimum"
    assert new["disallowedOn"] == "2036-01-01"
    with SessionLocal() as db:
        event = db.query(AuditEvent).filter(AuditEvent.asset_ref == ref).one()
        assert json.loads(event.before_json)["transitionPosture"] == old
        assert json.loads(event.after_json)["transitionPosture"] == new
    document = client.get(f"/cbom/{sid}").json()
    props = document["components"][0]["properties"]
    assert json.loads(next(p["value"] for p in props if p["name"] == "ecdat:transitionPosture")) == new


@pytest.mark.parametrize("format", ["csv", "xlsx"])
def test_transition_dates_and_provenance_in_spreadsheets(scanned, format):
    client, sid, asset = scanned
    response = client.get(f"/reports/{sid}", params={"format": format})
    assert response.status_code == 200
    if format == "csv":
        rows = list(csv.DictReader(io.StringIO(response.text)))
    else:
        from openpyxl import load_workbook
        values = list(load_workbook(io.BytesIO(response.content), read_only=True).active.values)
        rows = [dict(zip(values[0], row)) for row in values[1:]]
    assert rows[0]["NIST Deprecation Starts"] == "2031-01-01"
    assert rows[0]["NIST Disallowance Starts"] == "2036-01-01"
    assert rows[0]["Transition Assessed On"] == asset["ecdatEnrichment"]["transitionPosture"]["assessedOn"]
    assert "nist.gov" in rows[0]["Transition Source"]


def test_catalog_exposes_policy_and_source_together():
    with TestClient(app) as client:
        catalog = client.get("/standards").json()
        assert catalog["transitionSources"][0]["status"] == "final"
        detail = client.get("/standards/rsa").json()
        assert len(detail["transitionPolicies"]) == 2


def test_diff_compares_policy_outcomes_but_ignores_assessment_date():
    view = dict(riskTier="High", migrationAction="hybridize", usageContext="signing", artifactType="algorithm",
        transitionPosture={"status": "scheduled", "assessedOn": "2026-12-06", "disallowedOn": "2036-01-01"})
    later = copy.deepcopy(view)
    later["transitionPosture"]["assessedOn"] = "2026-12-07"
    assert _fingerprint(later) == _fingerprint(view)
    later["transitionPosture"]["status"] = "deprecation-window"
    assert _fingerprint(later) != _fingerprint(view)


def test_routine_context_save_preserves_zero_size_evidence(scanned):
    client, _, asset = scanned
    with SessionLocal() as db:
        row = db.query(Asset).filter(Asset.bom_ref == asset["bom-ref"]).one()
        data = json.loads(row.asset_json)
        evidence = data["ecdatEnrichment"]["evidence"]
        evidence.pop("transitionInputs", None)  # Legacy raw parameter evidence.
        evidence["keySizeBits"] = 0
        data["ecdatEnrichment"]["certificateFacts"] = {"keyAlgorithm": "RSA", "keySizeBits": 2048}
        row.asset_json = json.dumps(data)
        db.commit()
    result = client.patch(f"/assets/{asset['bom-ref']}/context", json={"usageContext": "signing"})
    assert result.status_code == 200, result.text
    assert result.json()["asset"]["ecdatEnrichment"]["transitionPosture"]["status"] == "needs-context"


def test_catalog_does_not_label_general_nist_rules_as_cnsa():
    with TestClient(app) as client:
        data = client.get("/standards", params={"complianceTarget": "CNSA2.0"}).json()
        assert data["transitionProfile"] == "NIST-general"
        assert data["transitionPolicies"] == []
        assert all(not row["transitionPolicies"] for row in data["entries"])


def test_context_revisions_preserve_cbom_identity(scanned):
    client, sid, asset = scanned
    before = client.get(f"/cbom/{sid}").json()
    response = client.patch(f"/assets/{asset['bom-ref']}/context", json={"usageContext": "key-establishment"})
    assert response.status_code == 200
    after = client.get(f"/cbom/{sid}").json()
    assert after["serialNumber"] == before["serialNumber"]
    assert after["version"] == before["version"] + 1


def test_concurrent_context_edits_survive_together_in_the_cbom(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from sqlalchemy import event
    from sqlalchemy.dialects import postgresql
    from backend.database import engine
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    report = tmp_path / "ssh.json"
    report.write_text(json.dumps({"target": "ssh.example:22", "banner": {}, "key": [
        {"algorithm": "rsa-sha2-256", "keysize": 2048}, {"algorithm": "rsa-sha2-512", "keysize": 2048}]}))
    locked = []
    def observe(conn, clause, *args):
        if getattr(clause, "_for_update_arg", None) is not None:
            locked.append(str(clause.compile(dialect=postgresql.dialect())))
    with TestClient(app) as client:
        sid = client.post("/scans", json={"sourceType": "network", "target": str(report)}).json()["scanId"]
        assert wait_finished(client, sid)["status"] == "completed"
        assets = client.get("/assets", params={"scanId": sid}).json()["items"]
        before = client.get(f"/cbom/{sid}").json()
        roles = ["token-signing", "firmware-signing"]
        event.listen(engine, "before_execute", observe)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda pair: client.patch(f"/assets/{pair[0]['bom-ref']}/context", json={"usageContext": pair[1]}), zip(assets, roles)))
        finally:
            event.remove(engine, "before_execute", observe)
        assert all(result.status_code == 200 for result in results)
        document = client.get(f"/cbom/{sid}").json()
        assert document["serialNumber"] == before["serialNumber"]
        assert document["version"] == before["version"] + 2
        assert len(locked) == 2 and all("FOR UPDATE" in query for query in locked)
        use = {c["bom-ref"]: next(p["value"] for p in c["properties"] if p["name"] == "ecdat:usageContext") for c in document["components"]}
        assert [use[a["bom-ref"]] for a in assets] == roles
