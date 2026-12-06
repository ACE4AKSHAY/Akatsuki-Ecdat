"""Tier-3 behavior and secret-free public M1 boundary (synthetic secrets only)."""
import json
from pathlib import Path

import pytest

from backend.scanners.source.scanner import scan_repository


KEY = "A9f3K7m2Q8v5Z1n6"  # synthetic, deliberately 16 bytes


def scan(tmp_path, code, suffix="py"):
    path = tmp_path / f"sample.{suffix}"
    path.write_text(code, encoding="utf-8")
    return scan_repository(tmp_path, "misuse-test")


def misuses(findings):
    return [f.model_dump()["misuseFacts"] for f in findings if f.model_dump().get("misuseFacts")]


@pytest.mark.parametrize("suffix,code", [
    ("py", f'from Crypto.Cipher import AES\nk = b"{KEY}"\na = k\nm = AES.MODE_ECB\nAES.new(a, m)\n'),
    ("js", f'const crypto = require("node:crypto");\nconst k = Buffer.from("{KEY}");\nconst alias = k;\nconst mode = "aes-128-ecb";\ncrypto.createCipheriv(mode, alias, null);'),
    ("ts", f'import {{createCipheriv}} from "node:crypto";\nconst key: Buffer = Buffer.from("{KEY}");\nconst m: string = "aes-128-ecb";\ncreateCipheriv(m, key, null);'),
    ("java", f'import javax.crypto.Cipher;\nimport javax.crypto.spec.SecretKeySpec;\nclass Test {{ void f() throws Exception {{\nbyte[] k = "{KEY}".getBytes();\nbyte[] alias = k;\nnew SecretKeySpec(alias, "AES");\nString mode = "AES/ECB/PKCS5Padding";\nCipher.getInstance(mode);\n}} }}'),
])
def test_local_chains_reach_crypto_sinks_in_supported_languages(tmp_path, suffix, code):
    findings = scan(tmp_path, code, suffix)
    facts = misuses(findings)
    assert {"hardcoded-key", "ecb-mode"} <= {m["ruleId"] for m in facts}
    key = next(f for f in findings if f.model_dump().get("misuseFacts", {}).get("ruleId") == "hardcoded-key")
    assert key.artifactType == "related-crypto-material"
    assert key.misuseFacts["certainty"] == "observed"
    assert KEY not in json.dumps([f.model_dump() for f in findings])


@pytest.mark.parametrize("suffix,code", [
    ("py", f'from Crypto.Cipher import AES\nk = b"{KEY}"\niv = b"0" * 16\na = iv\nAES.new(k, AES.MODE_CBC, a)\n'),
    ("js", f'const c = require("crypto");\nconst key = Buffer.from("{KEY}");\nconst iv = Buffer.alloc(16);\nconst alias = iv;\nc.createCipheriv("aes-128-cbc", key, alias);'),
    ("go", f'package main\nimport ("crypto/aes"; "crypto/cipher")\nfunc f() {{\nk := []byte("{KEY}")\nb, _ := aes.NewCipher(k)\niv := make([]byte, 16)\na := iv\ncipher.NewCBCEncrypter(b, a)\n}}'),
    ("java", 'import javax.crypto.spec.IvParameterSpec;\nclass T { void f() { byte[] iv = new byte[16]; byte[] x = iv; new IvParameterSpec(x); } }'),
])
def test_constant_iv_detected_through_alias_without_claiming_runtime_reuse(tmp_path, suffix, code):
    facts = misuses(scan(tmp_path, code, suffix))
    iv = next((m for m in facts if m["ruleId"] == "constant-iv"), None)
    assert iv is not None
    assert iv["certainty"] == "observed"
    assert "runtime" in iv["limitation"].lower()


def test_go_literal_key_is_a_material_asset(tmp_path):
    findings = scan(tmp_path, f'package main\nimport "crypto/aes"\nfunc f() {{ k := []byte("{KEY}"); alias := k; aes.NewCipher(alias) }}', "go")
    assert any(m["ruleId"] == "hardcoded-key" for m in misuses(findings))


@pytest.mark.parametrize("suffix,code", [
    ("py", 'import random as rng\ntoken = str(rng.random())\n'),
    ("js", 'const token = Math.random().toString(36);'),
    ("java", 'import java.util.Random;\nclass T { void f() { Random r = new Random(); String token = "" + r.nextInt(); } }'),
    ("go", 'package main\nimport r "math/rand"\nfunc f() { token := r.Int63(); _ = token }'),
])
def test_weak_prng_requires_a_security_context(tmp_path, suffix, code):
    assert any(m["ruleId"] == "weak-random" for m in misuses(scan(tmp_path, code, suffix)))


def test_standalone_secret_is_potential_and_does_not_require_a_tier1_hit(tmp_path):
    findings = scan(tmp_path, f'API_SECRET = "{KEY}"\n')
    facts = misuses(findings)
    assert len(facts) == 1
    assert facts[0]["ruleId"] == "hardcoded-secret"
    assert facts[0]["certainty"] == "potential"
    assert facts[0]["materialType"] == "credential"
    assert KEY not in json.dumps([f.model_dump() for f in findings])


@pytest.mark.parametrize("code", [
    'import random\nposition = random.random()\n',
    'import secrets\ntoken = secrets.token_hex(32)\n',
    f'public_key = "{KEY}"\n',
    f'# API_SECRET = "{KEY}"\n',
    f'from Crypto.Cipher import AES\nk = b"{KEY}"\nk = load_key()\nAES.new(k, AES.MODE_GCM)\n',
    f'from Crypto.Cipher import AES\nk = b"{KEY}"\nif condition:\n    k = load_key()\nAES.new(k, AES.MODE_GCM)\n',
    f'from Crypto.Cipher import AES\ndef f(k):\n    AES.new(k, AES.MODE_GCM)\ndef g():\n    k = b"{KEY}"\n',
    'import random\ndef f(random):\n    token = random.random()\n',
])
def test_unknown_reassigned_shadowed_or_nonsecurity_values_do_not_become_observed_misuses(tmp_path, code):
    assert not [m for m in misuses(scan(tmp_path, code)) if m["certainty"] == "observed"]


def test_secure_random_fill_invalidates_zero_iv(tmp_path):
    code = 'import javax.crypto.spec.IvParameterSpec;\nimport java.security.SecureRandom;\nclass T { void f() { byte[] iv = new byte[16]; SecureRandom r = new SecureRandom(); r.nextBytes(iv); new IvParameterSpec(iv); } }'
    assert not [m for m in misuses(scan(tmp_path, code, "java")) if m["ruleId"] == "constant-iv"]


def test_single_file_scans_use_tier3(tmp_path):
    from backend.scanners.runner import run_scanners
    path = tmp_path / "config.py"
    path.write_text(f'API_SECRET = "{KEY}"', encoding="utf-8")
    assert any(m["ruleId"] == "hardcoded-secret" for m in misuses(run_scanners("path", str(path), "one")))


def test_unknown_receiver_mutation_invalidates_all_literal_aliases(tmp_path):
    code = f'from Crypto.Cipher import AES\niv = b"{KEY}"\na = iv\na.mutate()\nAES.new(load_key(), AES.MODE_CBC, iv)\n'
    assert not [m for m in misuses(scan(tmp_path, code)) if m["ruleId"] == "constant-iv"]


def test_random_constructor_alias_reaches_security_variable(tmp_path):
    assert any(m["ruleId"] == "weak-random" for m in misuses(scan(tmp_path, 'import random\nr = random.Random()\ntoken = r.getrandbits(128)\n')))


def test_prng_configuration_is_not_a_random_security_value(tmp_path):
    assert not misuses(scan(tmp_path, 'import random\nseed = random.seed(42)\n'))


def test_destructured_node_import_and_shadowing(tmp_path):
    code = f'const {{createCipheriv: cipher}} = require("crypto"); const k = Buffer.from("{KEY}"); cipher("aes-128-ecb", k, null);'
    assert {"hardcoded-key", "ecb-mode"} <= {m["ruleId"] for m in misuses(scan(tmp_path, code, "js"))}


def test_redaction_covers_legacy_crypto_calls_and_library_fallback(tmp_path):
    # Low entropy and naming do not determine whether raw evidence may expose data.
    literal = "known-example-password"
    code = f'import hashlib\nhashlib.pbkdf2_hmac("sha256", b"{literal}", b"salt", 100000)\n'
    findings = scan(tmp_path, code)
    assert findings  # ensures the test exercises a legacy Tier-1/2 signal
    assert literal not in json.dumps([f.model_dump() for f in findings])


def test_typed_tsx_source_uses_real_grammar(tmp_path):
    code = f'import {{createCipheriv as cipher}} from "crypto"; const k: Buffer = Buffer.from("{KEY}"); const view = <div/>; cipher("aes-128-ecb", k, null);'
    assert any(m["ruleId"] == "hardcoded-key" for m in misuses(scan(tmp_path, code, "tsx")))


def test_iv_spec_without_an_algorithm_does_not_invent_aes(tmp_path):
    findings = scan(tmp_path, 'import javax.crypto.spec.IvParameterSpec; class T { void f() { new IvParameterSpec(new byte[16]); } }', "java")
    misuse = next(f for f in findings if f.model_dump().get("misuseFacts", {}).get("ruleId") == "constant-iv")
    assert misuse.detectedPrimitive == "Cipher IV configuration"


def test_legacy_import_fallback_does_not_copy_comment_into_library(tmp_path):
    findings = scan(tmp_path, f'package main\nimport "crypto/sha1" // private comment {KEY}\n', "go")
    assert findings
    assert KEY not in json.dumps([f.model_dump() for f in findings])


def test_secure_fill_of_unknown_parameter_does_not_erase_crypto_imports(tmp_path):
    code = 'import javax.crypto.spec.IvParameterSpec; import java.security.SecureRandom; class T { void f(byte[] output) { SecureRandom r = new SecureRandom(); r.nextBytes(output); new IvParameterSpec(new byte[16]); } }'
    assert any(m["ruleId"] == "constant-iv" for m in misuses(scan(tmp_path, code, "java")))


def test_node_secure_fill_invalidates_all_zero_buffer_aliases(tmp_path):
    code = 'const crypto = require("crypto"); const key = crypto.randomBytes(16); const iv = Buffer.alloc(16); const alias = iv; crypto.randomFillSync(alias); crypto.createCipheriv("aes-128-cbc", key, iv);'
    assert not [m for m in misuses(scan(tmp_path, code, "js")) if m["ruleId"] == "constant-iv"]


def test_weak_random_iv_survives_aliases_into_cipher_sink(tmp_path):
    code = 'from Crypto.Cipher import AES\nimport random\nv = random.randbytes(16)\na = v\nAES.new(load_key(), AES.MODE_CBC, a)\n'
    assert any(m["ruleId"] == "weak-random" for m in misuses(scan(tmp_path, code)))


def test_go_weak_fill_replaces_zero_iv_evidence(tmp_path):
    code = 'package main\nimport ("crypto/cipher"; "math/rand")\nfunc f() { iv := make([]byte,16); rand.Read(iv); cipher.NewCBCEncrypter(block, iv) }'
    facts = misuses(scan(tmp_path, code, "go"))
    assert any(m["ruleId"] == "weak-random" for m in facts)
    assert not any(m["ruleId"] == "constant-iv" for m in facts)


def test_literal_bound_is_in_utf8_bytes_and_does_not_fail_the_scan(tmp_path):
    code = 'from Crypto.Cipher import AES\nAES.new("' + '\u20b9' * 3000 + '", AES.MODE_CBC)\n'
    assert not [m for m in misuses(scan(tmp_path, code)) if m["ruleId"] == "hardcoded-key"]


def test_algorithm_looking_literal_keys_numeric_bytes_and_comments_are_redacted(tmp_path):
    code = f'const crypto = require("crypto");\ncrypto.createHmac("sha256", "AES");\ncrypto.createHmac("sha256", /* {KEY} */ Buffer.from([71, 82, 77]));'
    findings = scan(tmp_path, code, "js")
    assert findings
    signals = " ".join(f.rawSignal for f in findings)
    assert '"AES"' not in signals
    assert "[71, 82, 77]" not in signals
    assert KEY not in signals
