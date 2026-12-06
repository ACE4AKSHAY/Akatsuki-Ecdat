"""Policy references must follow the original evidence across every handoff."""
import copy
from datetime import date

import pytest

from backend.engine.normalizer import normalize_findings
from backend.engine.standards import get_registry
from backend.engine.transitions import assess_transition, validate_transition_registry
from backend.engine.transition_evidence import assess_transition_inputs
from backend.models.schemas import RawFinding
from backend.scanners.network.adapters import parse_report
from backend.scanners.runner import run_scanners


def finding(bits=256, role="signing", **overrides):
    data = dict(sourceModule="M1_source_scanner", scanTargetId="review", filePath="example.py", lineNumber=1,
        rawSignal="key.sign(data)", detectedPrimitive="ECDSA", primitiveCategory="signature", keySizeBits=bits,
        confidence=0.95, detectionTier="ast", usageContext=role)
    data.update(overrides)
    return RawFinding(**data)


@pytest.mark.parametrize("wire", ["unknown-rsa-wrapper", "rsa-dilithium3@example.com"])
def test_original_ssh_token_cannot_inherit_the_lossy_rsa_mapping(wire):
    raw = parse_report({"target": "ssh.example:22", "banner": {}, "key": [{"algorithm": wire, "keysize": 3072}]}, "ssh.json", "review")
    result = normalize_findings(raw)[0].ecdatEnrichment.transitionPosture
    assert result["status"] == "not-covered"
    assert result["disallowedOn"] is None


def test_fixed_weak_ssh_group_cannot_receive_a_future_grace_period():
    raw = parse_report({"target": "ssh.example:22", "banner": {}, "kex": ["diffie-hellman-group1-sha1"]}, "ssh.json", "review")
    result = normalize_findings(raw)[0].ecdatEnrichment.transitionPosture
    assert result["status"] == "needs-context"
    assert result["disallowedOn"] is None


@pytest.mark.parametrize("name,code,expected", [
    ("keygen.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nkey=rsa.generate_private_key(public_exponent=65537,key_size=2048)", "needs-context"),
    ("Example.java", 'import java.security.Signature;\nclass Example { void f() throws Exception { Signature s=Signature.getInstance("SHA256withRSA"); }}', "scheduled"),
])
def test_real_source_calls_establish_purpose_without_category_guessing(tmp_path, monkeypatch, name, code, expected):
    monkeypatch.setenv("ECDAT_STATE_DIR", str(tmp_path / "state"))
    path = tmp_path / name
    path.write_text(code)
    assets = normalize_findings(run_scanners("path", str(path), "review"))
    rsa = next(a for a in assets if a.name.startswith("RSA"))
    result = rsa.ecdatEnrichment.transitionPosture
    assert result["status"] == expected
    if expected == "scheduled":
        assert result["policyId"] == "nist-8547-rsa-signing"


@pytest.mark.parametrize("role", ["token-signing", "firmware-signing"])
def test_confirmed_signing_subroles_use_the_signature_table(role):
    result = assess_transition("RSA", role, key_size_bits=2048)
    assert result["policyId"] == "nist-8547-rsa-signing"


def test_weak_grouped_occurrence_is_preserved_independent_of_order():
    raw = [finding(256), finding(160, lineNumber=2)]
    first = normalize_findings(raw)[0].ecdatEnrichment
    reverse = normalize_findings(list(reversed(raw)))[0].ecdatEnrichment
    assert first.transitionPosture["status"] == "needs-context"
    assert first.transitionPosture == reverse.transitionPosture


def test_mixed_grouped_purposes_require_context_in_both_orders():
    raw = [finding(256, "signing", detectedPrimitive="RSA", keySizeBits=2048),
           finding(256, "key-establishment", detectedPrimitive="RSA", keySizeBits=2048, lineNumber=2)]
    for inputs in (raw, list(reversed(raw))):
        assert normalize_findings(inputs)[0].ecdatEnrichment.transitionPosture["status"] == "needs-context"


def test_certificate_key_size_is_preserved_without_guessing_certificate_purpose():
    raw = finding(None, "certificate", detectedPrimitive="RSA", primitiveCategory="cert", artifactType="certificate",
        certificateFacts={"keyAlgorithm": "RSA", "keySizeBits": 1024})
    enriched = normalize_findings([raw])[0].ecdatEnrichment
    assert enriched.transitionPosture["status"] == "needs-context"
    assert enriched.evidence["transitionInputs"][0]["keySizeBits"] == 1024


def test_grouped_certificate_fallback_keeps_the_weak_key_on_later_confirmation():
    raw = [finding(None, "certificate", detectedPrimitive="RSA", primitiveCategory="cert", certificateFacts={"keyAlgorithm": "RSA", "keySizeBits": bits}, lineNumber=i)
           for i, bits in enumerate((2048, 1024), 1)]
    saved = normalize_findings(raw)[0].ecdatEnrichment
    reassessed = assess_transition_inputs(saved.evidence["transitionInputs"], override_usage="signing")
    assert reassessed["status"] == "needs-context"
    assert reassessed["disallowedOn"] is None


def test_conflicting_named_and_reported_parameters_do_not_become_approved_size():
    result = assess_transition("RSA-1024", "signing", key_size_bits=2048)
    assert result["status"] == "needs-context"
    assert result["disallowedOn"] is None


@pytest.mark.parametrize("defect", ["url", "review-date", "source-ref"])
def test_assessor_fails_closed_before_using_invalid_registry(defect):
    registry = copy.deepcopy(get_registry())
    if defect == "url": registry["transitionSources"][0]["url"] = "https://bad host:bogus/policy"
    elif defect == "review-date": registry["transitionSources"][0]["reviewedOn"] = "2026-02-30"
    else: registry["transitionPolicies"][0]["sourceId"] = "missing"
    with pytest.raises(ValueError, match="registry"):
        assess_transition("RSA", "signing", registry=registry, as_of=date(2030, 1, 1))


def test_draft_policy_is_previewable_but_fails_the_release_gate():
    registry = copy.deepcopy(get_registry())
    registry["transitionSources"][0]["status"] = "draft"
    assert validate_transition_registry(registry)
    assert assess_transition("RSA", "signing", registry=registry)["status"] == "draft-reference"
