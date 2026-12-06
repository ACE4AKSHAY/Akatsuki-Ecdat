"""Final-review regressions through public scanner, CBOM and report boundaries."""
import json
import re

import pytest

from backend.engine.normalizer import build_cyclonedx_document, normalize_findings
from backend.scanners.runner import run_scanners
from backend.tests.test_source_misuse import scan, misuses

CANARY = "SYNTHETIC_CANARY"


@pytest.mark.parametrize("suffix,code", [
    ("js", f'const c=require("crypto"); c.createHmac("sha256", /{CANARY}/.source);'),
    ("js", 'const c=require("crypto"); c.createHmac("sha256", `prefix${`SYNTHETIC_CANARY`}suffix`);'),
    ("js", 'const c=require("crypto"); c.createHmac("sha256", Buffer.from([0b01000001,0o101,1e2]));'),
    ("java", f'import javax.crypto.Cipher; class T {{ void f() throws Exception {{ Cipher.getInstance("AES/{CANARY}/NoPadding"); }} }}'),
    ("py", f'from Crypto.Cipher import AES\nAES.new(load_key(), "{CANARY}", iv=b"0000000000000000")'),
])
def test_no_argument_text_or_unrecognized_mode_can_reach_findings_or_cbom(tmp_path, suffix, code):
    findings = scan(tmp_path, code, suffix)
    assert findings
    payload = json.dumps([f.model_dump() for f in findings])
    document = build_cyclonedx_document("redaction", normalize_findings(findings)).model_dump_json(by_alias=True)
    for forbidden in (CANARY, "0b01000001", "0o101", "1e2", "prefix", "suffix"):
        assert forbidden not in payload + document


def test_numeric_pycryptodome_cbc_mode_is_normalized_without_aborting(tmp_path):
    findings = scan(tmp_path, 'from Crypto.Cipher import AES\nAES.new(load_key(), 2, iv=b"0000000000000000")')
    iv = next(m for m in misuses(findings) if m["ruleId"] == "constant-iv")
    assert iv["cwe"] == "CWE-329"
    assert all(f.mode in (None, "CBC") for f in findings)


@pytest.mark.parametrize("suffix,code", [
    ("js", 'const c=require("crypto"); let k=c.randomBytes(16); { let k="0123456789abcdef"; } c.createCipheriv("aes-128-ecb",k,null);'),
    ("py", 'from Crypto.Cipher import AES\nmatch choice:\n case 1:\n  k=b"0123456789abcdef"\nAES.new(k,AES.MODE_ECB)'),
    ("py", 'from Crypto.Cipher import AES\nclass AES:\n pass\nAES.new(b"0123456789abcdef", "ECB")'),
    ("py", 'from Crypto.Cipher import AES\ndef AES():\n pass\nAES.new(b"0123456789abcdef", "ECB")'),
    ("js", 'const c=require("crypto"); let k=Buffer.from("0123456789abcdef"); k += dynamicValue; c.createCipheriv("aes-128-ecb",k,null);'),
])
def test_shadowing_branches_and_augmented_writes_do_not_invent_literal_keys(tmp_path, suffix, code):
    assert not [m for m in misuses(scan(tmp_path, code, suffix)) if m["ruleId"] == "hardcoded-key"]


@pytest.mark.parametrize("definition", ["class AES:\n  pass", "def AES():\n  pass"])
def test_python_local_declarations_shadow_imports_throughout_function_scope(tmp_path, definition):
    code = 'from Crypto.Cipher import AES\ndef f():\n AES.new(b"0123456789abcdef", AES.MODE_ECB)\n ' + definition + '\n'
    assert not [m for m in misuses(scan(tmp_path, code)) if m["ruleId"] == "hardcoded-key"]


@pytest.mark.parametrize("expression", [
    'export const run = () => { const k="0123456789abcdef"; return createCipheriv("aes-128-ecb",k,null); };',
    'queue(() => { const k="0123456789abcdef"; createCipheriv("aes-128-ecb",k,null); });',
])
def test_function_expressions_and_callbacks_get_their_own_analysis_scope(tmp_path, expression):
    code = 'import {createCipheriv} from "crypto"; ' + expression
    assert {"hardcoded-key", "ecb-mode"} <= {m["ruleId"] for m in misuses(scan(tmp_path, code, "js"))}


def test_rsa_provider_placeholder_is_not_symmetric_ecb(tmp_path):
    code = 'import javax.crypto.Cipher; class T { void f() throws Exception { Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); } }'
    assert not [m for m in misuses(scan(tmp_path, code, "java")) if m["ruleId"] == "ecb-mode"]


def test_unresolved_array_dimension_is_not_a_known_iv_size(tmp_path):
    code = 'import javax.crypto.spec.IvParameterSpec; class T { void f(int n) { new IvParameterSpec(new byte[n+12]); } }'
    assert not [m for m in misuses(scan(tmp_path, code, "java")) if m["ruleId"] == "constant-iv"]


def test_zero_length_random_fill_does_not_erase_known_constant_iv(tmp_path):
    code = 'const c=require("crypto"); const iv=Buffer.alloc(16); c.randomFillSync(iv,0,0); c.createCipheriv("aes-128-cbc",loadKey(),iv);'
    assert any(m["ruleId"] == "constant-iv" for m in misuses(scan(tmp_path, code, "js")))


def test_security_names_use_actual_word_boundaries(tmp_path):
    assert not misuses(scan(tmp_path, 'import random\nmonkey = random.random()\n'))
    assert any(m["ruleId"] == "weak-random" for m in misuses(scan(tmp_path, 'import random\napiKey = random.random()\n')))


def test_unknown_iv_identity_omits_security_levels_and_pqc_size_comparisons(tmp_path):
    findings = scan(tmp_path, 'import javax.crypto.spec.IvParameterSpec; class T { void f() { new IvParameterSpec(new byte[16]); } }', "java")
    asset = next(a for a in normalize_findings(findings) if a.ecdatEnrichment.evidence.get("misuse"))
    assert asset.ecdatEnrichment.relativeSizeDelta is None
    document = build_cyclonedx_document("iv", [asset]).model_dump(by_alias=True)
    properties = document["components"][0]["cryptoProperties"].get("algorithmProperties", {})
    assert "classicalSecurityLevel" not in properties
    assert "nistQuantumSecurityLevel" not in properties
    assert "ML-KEM" not in json.dumps(document)


def test_explicit_node_aes_256_strength_is_retained(tmp_path):
    findings = scan(tmp_path, 'const c=require("crypto"); c.createCipheriv("aes-256-ecb", loadKey(), null);', "js")
    asset = next(a for a in normalize_findings(findings) if a.ecdatEnrichment.evidence.get("misuse"))
    assert asset.name == "AES-256"
    assert asset.cryptoProperties.algorithmProperties.classicalSecurityLevel == 256
    assert asset.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel == 5


def test_one_material_asset_keeps_all_its_use_occurrences(tmp_path):
    findings = scan(tmp_path, 'from Crypto.Cipher import AES\nk=b"0123456789abcdef"\nAES.new(k,AES.MODE_ECB)\nAES.new(k,AES.MODE_ECB)')
    materials = [a for a in normalize_findings(findings) if a.cryptoProperties.assetType == "related-crypto-material"]
    assert len(materials) == 1
    assert {o.line for o in materials[0].occurrences} == {3, 4}


def test_pdf_does_not_defer_immediate_source_remediation(monkeypatch):
    from reportlab import rl_config
    from backend.engine.reporting.pdf_report import export_pdf
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    content, _, _ = export_pdf("source", [{"name":"Embedded key material", "risk_tier":"High", "urgency_ratio_r":.1,
        "migration_phase":"immediate", "migration_action":"rotate", "quantum_vulnerable":False,
        "recommended_replacement":"Rotate deployed key now", "misuse":{"ruleId":"hardcoded-key"}}])
    text = b" ".join(re.findall(rb"\(((?:\\.|[^)\\])*)\)\s*Tj", content))
    assert b"Immediate source remediation" in text
    assert b"12" not in text[text.find(b"High"):text.find(b"Medium")]
