"""Conservative evidence resolution shared by scanning and context reassessment."""
import re

from backend.engine.transitions import assess_transition, transition_purpose


_SSH_KEYS = {
    "ssh-rsa": ("RSA", "signing", None),
    "rsa-sha2-256": ("RSA", "signing", None),
    "rsa-sha2-512": ("RSA", "signing", None),
    "ssh-ed25519": ("Ed25519", "signing", 255),
    **{f"ecdsa-sha2-nistp{n}": ("ECDSA", "signing", n) for n in (256, 384, 521)},
    **{f"ecdh-sha2-nistp{n}": ("ECDH", "key-establishment", n) for n in (256, 384, 521)},
    "diffie-hellman-group1-sha1": ("DH", "key-establishment", 1024),
    "diffie-hellman-group14-sha1": ("DH", "key-establishment", 2048),
    "diffie-hellman-group14-sha256": ("DH", "key-establishment", 2048),
    **{f"diffie-hellman-group{group}-sha512": ("DH", "key-establishment", bits)
       for group, bits in ((15, 3072), (16, 4096), (17, 6144), (18, 8192))},
    **{f"diffie-hellman-group-exchange-{digest}": ("DH", "key-establishment", None) for digest in ("sha1", "sha256")},
}


def _family(name: str) -> str:
    upper = name.upper()
    return "RSA" if re.fullmatch(r"RSA(?:-\d+)?", upper) else "ECDSA" if upper.startswith("ECDSA") else "EDDSA" if upper in {"ED25519", "ED448", "EDDSA"} else upper


def transition_input(name: str, usage_context: str, *, key_size_bits=None, certificate_facts=None,
                     artifact_type="algorithm", raw_signal="", network=None, explicit_purpose=False) -> dict:
    role, basis, known_bits = "unknown", "insufficient", None
    if network and network.get("protocol") == "SSH":
        wire = network.get("algorithm", "")
        mapped = _SSH_KEYS.get(wire)
        if mapped:
            name, role, known_bits = mapped
            basis = "ssh-wire-algorithm"
        else:
            name = wire  # Never recover a family from a lossy adapter label.
    elif artifact_type == "certificate":
        pass  # A certificate's public key alone does not establish its purpose.
    elif explicit_purpose:
        role, basis = transition_purpose(usage_context), "scanner-declared"
    elif re.search(r"Signature\s*\.\s*getInstance|\bcreate(?:Sign|Verify)\s*\(|\.\s*(?:sign|verify)\s*\(", raw_signal, re.I):
        role, basis = "signing", "observed-api-purpose"
    elif re.search(r"\.\s*(?:exchange|derive_shared_secret)\s*\(", raw_signal, re.I):
        role, basis = "key-establishment", "observed-api-purpose"
    sizes = []
    if key_size_bits is not None:
        sizes.append(key_size_bits)
    if known_bits is not None:
        sizes.append(known_bits)
    cert = certificate_facts or {}
    if artifact_type == "certificate" and cert.get("keySizeBits") is not None and _family(str(cert.get("keyAlgorithm", ""))) == _family(name):
        sizes.append(cert["keySizeBits"])
    named = re.fullmatch(r"RSA-(\d+)", name.upper())
    if named:
        sizes.append(int(named.group(1)))
    invalid = any(isinstance(n, bool) or not isinstance(n, int) or n <= 0 for n in sizes)
    return {"name": name, "usageContext": role, "keySizeBits": 0 if invalid else min(sizes) if sizes else None,
            "parameterConflict": len(set(str(n) for n in sizes)) > 1, "purposeBasis": basis}


def assess_transition_inputs(inputs: list[dict], *, compliance_target="NIST-general", override_usage=None) -> dict:
    names = sorted({i["name"] for i in inputs})
    roles = {transition_purpose(override_usage) if override_usage is not None else i["usageContext"] for i in inputs}
    sizes = [i["keySizeBits"] for i in inputs if i.get("keySizeBits") is not None]
    result = assess_transition(names[0] if len(names) == 1 else "Unresolved mixed algorithms",
        next(iter(roles)) if len(roles) == 1 else "unknown", key_size_bits=min(sizes) if sizes else None,
        compliance_target=compliance_target)
    if compliance_target != "NIST-general" or result["status"] in {"not-covered", "draft-reference", "source-not-current"}:
        return result
    if len(names) > 1 or len(roles) > 1 or any(i.get("parameterConflict") for i in inputs):
        result.update(status="needs-context", deprecationOn=None, disallowedOn=None,
            parameterStatus="conflicting-evidence" if any(i.get("parameterConflict") for i in inputs) else result["parameterStatus"],
            note="Grouped evidence contains conflicting parameters or purposes. Resolve it before applying a horizon.")
    elif sizes and any(i.get("keySizeBits") is None for i in inputs):
        result["parameterStatus"] = "partially-unknown"
        result["note"] += " Some grouped key parameters remain unknown."
    return result
