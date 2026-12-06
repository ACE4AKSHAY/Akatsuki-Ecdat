"""Published horizons are a separate, dated reference axis, never approval."""
import copy
from datetime import date

import pytest

from backend.engine.standards import get_registry
from backend.engine.transitions import assess_transition, validate_transition_registry


@pytest.mark.parametrize("day,status", [
    ("2030-12-31", "scheduled"), ("2031-01-01", "deprecation-window"),
    ("2035-12-31", "deprecation-window"), ("2036-01-01", "past-disallowance"),
])
def test_nist_end_of_year_boundaries(day, status):
    result = assess_transition("RSA-2048", "signing", key_size_bits=2048, as_of=date.fromisoformat(day))
    assert result["status"] == status
    assert result["deprecationOn"] == "2031-01-01"
    assert result["disallowedOn"] == "2036-01-01"
    assert result["referenceOnly"] is True
    assert result["assessedOn"] == day
    assert result["sourceStatus"] == "final"


@pytest.mark.parametrize("name,role,bits", [
    ("RSA", "signing", 2048), ("RSA", "key-establishment", 3072),
    ("ECDSA", "signing", 256), ("Ed25519", "signing", 255),
    ("ECDH", "key-establishment", 256), ("DH", "key-establishment", 2048),
])
def test_each_published_public_key_family_role_maps_exactly(name, role, bits):
    result = assess_transition(name, role, key_size_bits=bits)
    assert result["policyId"]
    assert result["deprecationOn"] == "2031-01-01"
    assert result["parameterStatus"] == "meets-size-minimum"
    assert "nist.gov" in result["sourceUrl"]


@pytest.mark.parametrize("name", ["AES-256", "SHA-1", "HMAC-SHA256", "TLSv1.3", "mlkem768x25519-sha256", "unknown-rsa-wrapper"])
def test_unmapped_names_do_not_inherit_a_public_key_deadline(name):
    result = assess_transition(name, "signing")
    assert result["status"] == "not-covered"
    assert result["deprecationOn"] is None and result["disallowedOn"] is None


@pytest.mark.parametrize("role", ["unknown", "certificate", "encryption", "integrity"])
def test_ambiguous_role_does_not_assert_a_deadline(role):
    result = assess_transition("RSA", role)
    assert result["status"] == "needs-context"
    assert result["disallowedOn"] is None


def test_unknown_parameters_are_explicit_and_weak_parameters_get_no_grace_period():
    unknown = assess_transition("RSA", "signing")
    assert unknown["parameterStatus"] == "unknown"
    assert "parameter" in unknown["note"].lower()
    weak = assess_transition("RSA-1024", "signing", key_size_bits=1024)
    assert weak["status"] == "needs-context"
    assert weak["parameterStatus"] == "below-size-minimum"
    assert weak["disallowedOn"] is None


def test_explicit_weak_parameter_name_is_not_treated_as_unknown_size():
    result = assess_transition("RSA-1024", "signing")
    assert result["parameterStatus"] == "below-size-minimum"
    assert result["disallowedOn"] is None


def test_cnsa_does_not_inherit_general_nist_dates():
    result = assess_transition("RSA", "signing", compliance_target="CNSA2.0")
    assert result["status"] == "profile-not-covered"
    assert result["disallowedOn"] is None


def test_draft_and_withdrawn_sources_cannot_become_operative_dates():
    for source_status in ("draft", "withdrawn"):
        registry = copy.deepcopy(get_registry())
        registry["transitionSources"][0]["status"] = source_status
        result = assess_transition("RSA", "signing", registry=registry, as_of=date(2040, 1, 1))
        assert result["status"] == ("draft-reference" if source_status == "draft" else "source-not-current")
        assert result["disallowedOn"] is None


@pytest.mark.parametrize("mutation", ["date", "year-order", "year-bool", "source", "entry", "duplicate", "role", "url", "status-list", "role-list", "missing-sources", "missing-rules"])
def test_registry_rejects_malformed_transition_policy(mutation):
    registry = copy.deepcopy(get_registry())
    rule = registry["transitionPolicies"][0]
    if mutation == "date": registry["transitionSources"][0]["reviewedOn"] = "2026-02-30"
    elif mutation == "year-order": rule["disallowedAfterYear"] = rule["deprecationAfterYear"] - 1
    elif mutation == "year-bool": rule["deprecationAfterYear"] = True
    elif mutation == "source": rule["sourceId"] = "missing"
    elif mutation == "entry": rule["entryId"] = "missing"
    elif mutation == "duplicate": registry["transitionPolicies"].append(copy.deepcopy(rule))
    elif mutation == "role": rule["usageContext"] = "anything"
    elif mutation == "url": registry["transitionSources"][0]["url"] = "javascript:alert(1)"
    elif mutation == "status-list": registry["transitionSources"][0]["status"] = []
    elif mutation == "role-list": rule["usageContext"] = []
    elif mutation == "missing-sources": registry.pop("transitionSources")
    elif mutation == "missing-rules": registry.pop("transitionPolicies")
    assert validate_transition_registry(registry)


def test_registry_policy_is_valid_and_source_version_is_auditable():
    assert validate_transition_registry(get_registry()) == []
    result = assess_transition("RSA", "signing")
    assert result["registryVersion"] == get_registry()["registryVersion"]
    assert result["sourcePublishedOn"] == "2026-10-27"
