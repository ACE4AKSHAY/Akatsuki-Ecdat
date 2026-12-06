"""Real Tier-3 -> assessment -> persistence/export integration, synthetic data."""
import csv
import io
import json
import uuid
import zipfile

import pytest

from backend.engine.cbom_validator import validate_document
from backend.engine.normalizer import build_cyclonedx_document, normalize_findings
from backend.scanners.runner import run_scanners


CANARY = "R7g2B9p4L6w1T8x5"


def source(tmp_path, code=None):
    path = tmp_path / "crypto.py"
    path.write_text(code or f'from Crypto.Cipher import AES\nk = b"{CANARY}"\nAES.new(k, AES.MODE_ECB)\n', encoding="utf-8")
    return path


def assets_for(path):
    return normalize_findings(run_scanners("path", str(path), "misuse-integration"), threat_timeline_z=40)


def test_material_export_is_schema_valid_redacted_and_not_a_quantum_algorithm(tmp_path):
    assets = assets_for(source(tmp_path))
    material = next((a for a in assets if a.cryptoProperties.assetType == "related-crypto-material"), None)
    assert material is not None
    e = material.ecdatEnrichment
    assert e.migrationAction == "rotate"
    assert e.migrationPhase == "immediate"
    assert e.moscaRiskTier == "High"
    assert e.quantumStatus == "unknown"
    assert e.quantumVulnerable is False
    assert e.hndlApplicable is False
    assert "ML-KEM" not in e.recommendedReplacement
    assert not e.transitionPosture or not e.transitionPosture.get("disallowedOn")
    document = build_cyclonedx_document("misuse", assets).model_dump(by_alias=True)
    assert validate_document(document) == []
    component = next(c for c in document["components"] if c["bom-ref"] == material.bom_ref)
    properties = component["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert properties["type"] == "secret-key"
    assert "value" not in properties
    assert CANARY not in json.dumps(document)


def test_each_misuse_identity_survives_grouping_and_potential_candidates_stay_review(tmp_path):
    code = f'from Crypto.Cipher import AES\na = b"{CANARY}"; b = b"{CANARY}"\nAES.new(a, AES.MODE_ECB)\nAES.new(b, AES.MODE_ECB)\nAPI_SECRET = "{CANARY}"\n'
    assets = assets_for(source(tmp_path, code))
    misuse_assets = [a for a in assets if a.ecdatEnrichment.evidence.get("misuse")]
    assert len(misuse_assets) == 5  # two keys, two ECB sites, one potential secret
    identities = {a.ecdatEnrichment.evidence["misuse"]["identity"] for a in misuse_assets}
    assert len(identities) == 5
    candidate = next(a for a in misuse_assets if a.ecdatEnrichment.evidence["misuse"]["certainty"] == "potential")
    assert candidate.ecdatEnrichment.migrationAction == "manual-review"
    assert candidate.ecdatEnrichment.moscaRiskTier == "Medium"


def test_algorithm_misuse_does_not_mark_aes_as_quantum_broken(tmp_path):
    aes = next((a for a in assets_for(source(tmp_path)) if a.ecdatEnrichment.evidence.get("misuse", {}).get("ruleId") == "ecb-mode"), None)
    assert aes is not None
    assert aes.ecdatEnrichment.migrationAction == "reconfigure"
    assert aes.ecdatEnrichment.quantumStatus in {"weakened", "resistant"}
    assert aes.ecdatEnrichment.moscaRiskTier == "High"


@pytest.fixture
def persisted(tmp_path):
    from backend.database import init_db, SessionLocal
    from backend.engine.orchestrator import run_scan_pipeline_sync
    from backend.models.db_models import Scan
    from backend.main import app
    from fastapi.testclient import TestClient
    init_db()
    scan_id = "misuse-" + uuid.uuid4().hex[:10]
    path = source(tmp_path)
    with SessionLocal() as db:
        db.add(Scan(id=scan_id, source_type="path", target=str(path), status="queued"))
        db.commit()
    run_scan_pipeline_sync(scan_id, "path", str(path))
    yield TestClient(app), scan_id


def test_persisted_context_edit_keeps_misuse_action_risk_and_evidence(persisted):
    client, scan_id = persisted
    response = client.get("/assets", params={"scanId": scan_id, "pageSize": 100})
    assert response.status_code == 200
    key = next(a for a in response.json()["items"] if a["cryptoProperties"]["assetType"] == "related-crypto-material")
    original = key["ecdatEnrichment"]["evidence"]["misuse"]
    changed = client.patch(f'/assets/{key["bom-ref"]}/context', json={"usageContext": "encryption", "complianceTarget": "CNSA2.0"})
    assert changed.status_code == 200
    e = changed.json()["asset"]["ecdatEnrichment"]
    assert e["migrationAction"] == "rotate"
    assert e["moscaRiskTier"] == "High"
    assert e["evidence"]["misuse"] == original
    assert e["quantumStatus"] == "unknown"
    preview = client.get("/assets", params={"scanId": scan_id, "z": 50, "pageSize": 100}).json()
    assert next(a for a in preview["items"] if a["bom-ref"] == key["bom-ref"])["ecdatEnrichment"]["moscaRiskTier"] == "High"


def test_reports_carry_misuse_specific_rules_and_no_secret(persisted):
    client, scan_id = persisted
    for format in ("json", "csv", "sarif", "xlsx", "pdf"):
        response = client.get(f"/reports/{scan_id}", params={"format": format})
        assert response.status_code == 200
        assert CANARY.encode() not in response.content
        if format == "sarif":
            run = response.json()["runs"][0]
            result = next((r for r in run["results"] if r["ruleId"] == "ECDAT/misuse/hardcoded-key"), None)
            assert result is not None
            assert result["properties"]["misuse"]["certainty"] == "observed"
            assert result["level"] == "warning"
        if format == "csv":
            rows = list(csv.DictReader(io.StringIO(response.text)))
            assert any(r["Source Misuse Rule"] == "hardcoded-key" for r in rows)
        if format == "xlsx":
            with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
                assert all(CANARY.encode() not in archive.read(n) for n in archive.namelist())
    assert validate_document(client.get(f"/cbom/{scan_id}").json()) == []


def test_zip_import_reaches_tier3_without_leaking_source(tmp_path, monkeypatch):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    archive = tmp_path / "state" / "uploads" / "project.zip"
    archive.parent.mkdir(parents=True)
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("config.py", f'API_SECRET = "{CANARY}"\n')
    findings = run_scanners("upload", str(archive), "zip")
    assert any(f.misuseFacts for f in findings)
    assert CANARY not in json.dumps([f.model_dump() for f in findings])


def test_shared_raw_contract_accepts_tier3_and_rejects_secret_evidence_fields(tmp_path):
    import jsonschema
    from pathlib import Path
    schema = json.loads((Path(__file__).resolve().parents[2] / "shared/schemas/raw_finding.schema.json").read_text())
    from backend.scanners.source.scanner import scan_repository
    findings = scan_repository(source(tmp_path).parent, "schema")
    finding = next(f for f in findings if f.misuseFacts).model_dump()
    jsonschema.validate(finding, schema)
    finding["misuseFacts"]["value"] = CANARY
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(finding, schema)


def test_drift_keeps_individual_misuse_sites_in_the_same_file(persisted):
    from backend.database import SessionLocal
    from backend.models.db_models import Scan
    from backend.engine.orchestrator import run_scan_pipeline_sync
    client, baseline = persisted
    current = baseline + "-again"
    with SessionLocal() as db:
        target = db.get(Scan, baseline).target
        db.get(Scan, baseline).status = "queued"
        db.add(Scan(id=current, source_type="path", target=target, status="queued"))
        db.commit()
    from pathlib import Path
    path = Path(target)
    path.write_text(path.read_text() + '\nAES.new(k, AES.MODE_ECB)\n', encoding="utf-8")
    run_scan_pipeline_sync(baseline, "path", target)
    run_scan_pipeline_sync(current, "path", target)
    total = client.get("/assets", params={"scanId": baseline}).json()["total"]
    assert total >= 3
    diff = client.get(f"/cbom/{current}/diff", params={"against": baseline}).json()
    assert diff["summary"] == {"added": 0, "removed": 0, "changed": 0, "unchanged": total}


def test_headless_cli_carries_misuse_sarif_rules_and_redacts_values(tmp_path):
    from backend.tests.test_scan_cli import _run
    path = source(tmp_path)
    output = tmp_path / "out"
    result = _run("--target", str(path), "--output", str(output))
    assert result.returncode == 0, result.stderr
    assert CANARY not in result.stdout + result.stderr
    document = (output / "cbom.json").read_text(encoding="utf-8")
    sarif = (output / "results.sarif").read_text(encoding="utf-8")
    assert CANARY not in document + sarif
    assert "ECDAT/misuse/hardcoded-key" in sarif
    assert validate_document(json.loads(document)) == []
