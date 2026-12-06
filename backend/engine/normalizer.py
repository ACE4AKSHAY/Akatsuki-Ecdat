"""
M4: CBOM Aggregation & Normalization Engine
Deduplicates raw findings, canonicalizes algorithm names/OIDs,
enriches with business context, and builds CycloneDX 1.6 CBOM components.
"""
import json
import uuid
from typing import List, Dict, Any, Optional
from backend.models.schemas import (
    RawFinding,
    CanonicalCBOMAsset,
    CryptoProperties,
    AlgorithmProperties,
    Occurrence,
    EcdatEnrichment,
    CycloneDXDocument,
)
from backend.engine.risk import evaluate_risk
from backend.engine.recommend import generate_recommendation
from backend.engine.standards import classify
from backend.engine.transition_evidence import assess_transition_inputs, transition_input
from backend.engine.context import build_context, infer_artifact_type
from backend.engine.hndl import assess_hndl
from backend.engine.readiness import assess_readiness
from backend.engine.strategy import NETWORK_CONTEXT_ASSUMPTION, build_migration_strategy
from backend.engine.misuse import apply_misuse_assessment, MATERIAL_RULES

CANONICAL_ALGORITHM_MAP = {
    "SHA1": ("SHA-1", "1.3.14.3.2.26", "hash", ["digest"], 80, 0),
    "SHA-1": ("SHA-1", "1.3.14.3.2.26", "hash", ["digest"], 80, 0),
    "MD5": ("MD5", "1.2.840.113549.2.5", "hash", ["digest"], 64, 0),
    "SHA256": ("SHA-256", "2.16.840.1.101.3.4.2.1", "hash", ["digest"], 128, 1),
    "SHA-256": ("SHA-256", "2.16.840.1.101.3.4.2.1", "hash", ["digest"], 128, 1),
    "SHA384": ("SHA-384", "2.16.840.1.101.3.4.2.2", "hash", ["digest"], 192, 2),
    "SHA-384": ("SHA-384", "2.16.840.1.101.3.4.2.2", "hash", ["digest"], 192, 2),
    "SHA512": ("SHA-512", "2.16.840.1.101.3.4.2.3", "hash", ["digest"], 256, 3),
    "SHA-512": ("SHA-512", "2.16.840.1.101.3.4.2.3", "hash", ["digest"], 256, 3),
    "RSA": ("RSA", "1.2.840.113549.1.1.1", "asymmetric_kem", ["key-exchange", "signature"], 112, 0),
    "RSA-2048": ("RSA-2048", "1.2.840.113549.1.1.1", "asymmetric_kem", ["key-exchange", "signature"], 112, 0),
    "RSA-4096": ("RSA-4096", "1.2.840.113549.1.1.1", "asymmetric_kem", ["key-exchange", "signature"], 128, 0),
    "ECDSA": ("ECDSA", "1.2.840.10045.2.1", "asymmetric_sig", ["signature"], 128, 0),
    "ECDSA-P256": ("ECDSA-P256", "1.2.840.10045.3.1.7", "asymmetric_sig", ["signature"], 128, 0),
    "ECDH": ("ECDH", "1.3.132.1.12", "asymmetric_kem", ["key-exchange"], 128, 0),
    "X25519": ("X25519", "1.3.101.110", "asymmetric_kem", ["key-exchange"], 128, 0),
    "ED25519": ("Ed25519", "1.3.101.112", "asymmetric_sig", ["signature"], 128, 0),
    "AES-128": ("AES-128", "2.16.840.1.101.3.4.1.2", "symmetric", ["encrypt", "decrypt"], 128, 1),
    "AES-256": ("AES-256", "2.16.840.1.101.3.4.1.42", "symmetric", ["encrypt", "decrypt"], 256, 5),
    "DES": ("DES", "1.3.14.3.2.7", "symmetric", ["encrypt", "decrypt"], 56, 0),
    "3DES": ("3DES", "1.2.840.113549.3.7", "symmetric", ["encrypt", "decrypt"], 112, 0),
    "RC4": ("RC4", "1.2.840.113549.3.4", "symmetric", ["encrypt", "decrypt"], 40, 0),
    "CHACHA20-POLY1305": ("ChaCha20-Poly1305", "1.2.840.113549.1.9.16.3.18", "symmetric", ["encrypt", "decrypt"], 128, 1),
    "HMAC-SHA256": ("HMAC-SHA256", "1.2.840.113549.2.9", "mac", ["authenticate"], 128, 1),
    "BCRYPT": ("bcrypt", None, "kdf", ["key-derivation"], 112, 0),
    "ARGON2ID": ("Argon2id", None, "kdf", ["key-derivation"], 128, 0),
    "SCRYPT": ("scrypt", None, "kdf", ["key-derivation"], 128, 0),
    "PBKDF2": ("PBKDF2", "1.2.840.113549.1.5.12", "kdf", ["key-derivation"], 112, 0),
    "TLSV1": ("TLSv1", None, "protocol", ["transport"], 0, 0),
    "TLSV1.1": ("TLSv1.1", None, "protocol", ["transport"], 0, 0),
    "TLSV1.2": ("TLSv1.2", None, "protocol", ["transport"], 112, 0),
    "TLSV1.3": ("TLSv1.3", None, "protocol", ["transport"], 128, 0),
    "AES": ("AES", None, "symmetric", ["encrypt", "decrypt"], 128, 1),
    "CHACHA20": ("ChaCha20", None, "symmetric", ["encrypt", "decrypt"], 128, 1),
}

# Base name -> canonical name per detected key size. A generic "RSA" hit and a
# parameterised "RSA-2048" hit on the same line describe one artefact, so the
# size is promoted onto the base name to keep a single asset in the CBOM.
_KEY_SIZE_VARIANTS = {
    "RSA": {2048: "RSA-2048", 4096: "RSA-4096", 3072: "RSA-3072"},
    "AES": {128: "AES-128", 192: "AES-192", 256: "AES-256"},
    "3DES": {168: "3DES"},
    "CHACHA20-POLY1305": {256: "ChaCha20-Poly1305"},
}


def canonicalize_primitive(
    raw_name: str, key_size: Optional[int] = None
) -> tuple[str, Optional[str], str, list[str], int, int]:
    """Returns (canonical_name, oid, category, crypto_functions, classical_sec, nist_sec)."""
    norm = raw_name.upper().replace("_", "-").strip()
    if key_size:
        promoted = _KEY_SIZE_VARIANTS.get(norm, {}).get(key_size)
        if promoted:
            norm = promoted.upper().replace("_", "-")
    if norm in CANONICAL_ALGORITHM_MAP:
        return CANONICAL_ALGORITHM_MAP[norm]
    # Fallback heuristic
    return (raw_name, None, "algorithm", ["encrypt", "decrypt"], 112, 0)


def infer_context_from_path(file_path: str, detected_primitive: str) -> tuple[str, str, str, float, float]:
    """
    Infers (business_criticality, data_classification, exposure, shelf_life_x, migration_effort_y).
    """
    path_lower = file_path.lower()
    clean_prim = detected_primitive.upper()

    # Classification & Shelf-Life (X)
    if any(k in path_lower for k in ["auth", "token", "session", "login"]):
        classification = "Authentication-Token"
        x = 2.0
        crit = "High"
    elif any(k in path_lower for k in ["pii", "user", "customer", "payment", "credit"]):
        classification = "Customer-PII"
        x = 15.0
        crit = "Critical"
    elif any(k in path_lower for k in ["firmware", "device", "boot", "rom"]):
        classification = "Firmware"
        x = 10.0
        crit = "Critical"
    elif any(k in path_lower for k in ["mtls", "internal", "service", "rpc"]):
        classification = "Internal-Operational"
        x = 3.0
        crit = "Medium"
    else:
        classification = "General"
        x = 5.0
        crit = "Medium"

    # Exposure
    if any(k in path_lower for k in ["auth", "api", "public", "gateway", "web", "external"]):
        exposure = "external-facing"
    else:
        exposure = "internal-only"

    # Migration Effort (Y)
    if any(k in clean_prim for k in ["RSA", "DH", "ECDH", "X25519"]):
        y = 1.5
    elif any(k in clean_prim for k in ["ECDSA", "ED25519", "DSA", "SIGN"]):
        y = 2.0
    elif any(k in clean_prim for k in ["SHA", "MD5"]):
        y = 0.25
    else:
        y = 0.5

    return crit, classification, exposure, x, y


def normalize_findings(
    findings: List[RawFinding],
    threat_timeline_z: float = 8.0,
    compliance_target: str = "NIST-general",
    weights: Optional[Dict[str, float]] = None,
    shelf_life_defaults: Optional[Dict[str, float]] = None,
    migration_effort_defaults: Optional[Dict[str, float]] = None,
) -> List[CanonicalCBOMAsset]:
    """
    Merges raw findings into deduplicated CanonicalCBOMAsset objects with ecdatEnrichment.
    """
    grouped_assets: Dict[str, Dict[str, Any]] = {}

    for f in findings:
        can_name, oid, prim_cat, funcs, class_sec, nist_sec = canonicalize_primitive(
            f.detectedPrimitive, f.keySizeBits
        )
        
        # Grouping key: by canonical algorithm and file path
        group_key = f"{can_name}::{f.filePath}"
        if f.misuseFacts:
            group_key += f"::{f.misuseFacts['identity']}"
        if f.networkFacts:
            group_key += f"::{f.networkFacts['endpoint']}::{f.networkFacts['identity']}"
        
        occ = Occurrence(location=f.filePath, line=f.lineNumber)

        if group_key not in grouped_assets:
            crit, classification, exposure, x, y = infer_context_from_path(f.filePath, can_name)

            if f.networkFacts:
                # Report paths and hostnames cannot establish business facts.
                crit, classification, exposure, x = "Medium", "Unknown", "unknown", 5.0

            x = (shelf_life_defaults or {}).get(classification, x)
            y = (migration_effort_defaults or {}).get(f.primitiveCategory, (migration_effort_defaults or {}).get(prim_cat, y))

            # Check if this finding is specifically firmware
            is_firmware = classification == "Firmware"

            # Evaluate Risk (M5)
            risk_eval = evaluate_risk(
                name=can_name,
                x=x,
                y=y,
                z=threat_timeline_z,
                business_criticality=crit,
                exposure=exposure,
                key_size=f.keySizeBits,
                weights=weights,
            )

            # Generate Recommendation (M6)
            rec = generate_recommendation(
                name=can_name,
                primitive_category=f.primitiveCategory or prim_cat,
                compliance_target=compliance_target,
                is_firmware=is_firmware,
                mode=f.mode,
            )

            # Context, classification, HNDL, readiness and the migration strategy
            # run alongside the legacy recommendation so existing fields stay stable.
            raw_category = f.primitiveCategory or prim_cat
            context = build_context(
                f.filePath, f.rawSignal, raw_category, f.detectedPrimitive, f.mode
            )
            usage_context = f.usageContext or context["usageContext"]
            artifact_type = f.artifactType or infer_artifact_type(raw_category, usage_context)

            assessment = classify(can_name, raw_category, f.keySizeBits, f.mode, exact=bool(f.networkFacts))
            quantum_status = assessment["quantumStatus"]
            if quantum_status == "unknown" and not f.networkFacts:
                q_score = risk_eval["quantumVulnerabilityScore"]
                quantum_status = "vulnerable" if q_score >= 1.0 else "weakened" if q_score > 0 else "resistant"
            classical_status = assessment["classicalStatus"]
            if quantum_status == "unknown" and f.networkFacts:
                risk_eval["escalationReason"] = (
                    "Algorithm-specific quantum status is unknown; numeric risk uses conservative scenario defaults."
                )
            if classical_status == "unknown" and risk_eval["autoEscalated"]:
                classical_status = "broken"

            readiness = assess_readiness(
                artifact_type=artifact_type,
                usage_context=usage_context,
                library=f.library,
                certificate_facts=f.certificateFacts,
                protocol=f.protocol,
            )
            hndl = assess_hndl(
                quantum_status=quantum_status,
                usage_context=usage_context,
                exposure=exposure,
                shelf_life_years=None if f.networkFacts else x,
                z_years=threat_timeline_z,
            )
            strategy = build_migration_strategy(
                name=can_name,
                primitive_category=raw_category,
                usage_context=usage_context,
                artifact_type=artifact_type,
                classical_status=classical_status,
                quantum_status=quantum_status,
                compliance_target=compliance_target,
                is_firmware=is_firmware,
                mode=f.mode,
                certificate_facts=f.certificateFacts,
                blockers=readiness["blockers"],
                mosca_tier=risk_eval["moscaRiskTier"],
                protocol=f.protocol,
            )

            if f.networkFacts:
                strategy["assumptions"].append(NETWORK_CONTEXT_ASSUMPTION)
                if f.protocol == "SSH" and strategy["action"] == "manual-review":
                    rec = {**rec, "recommendedReplacement": "Review required", "referenceStandard": "SSH deployment-specific review"}

            bom_ref = f"crypto-asset-{uuid.uuid4().hex[:6]}"

            enrichment = EcdatEnrichment(
                quantumVulnerable=risk_eval["quantumVulnerable"],
                vulnerabilityReason=risk_eval["escalationReason"],
                businessCriticality=crit,
                dataClassification=classification,
                exposure=exposure,
                estimatedShelfLifeYears=x,
                estimatedMigrationEffortYears=y,
                moscaX=x,
                moscaY=y,
                moscaZ=threat_timeline_z,
                moscaR=risk_eval["r"],
                moscaRiskTier=risk_eval["moscaRiskTier"],
                recommendedReplacement=rec["recommendedReplacement"],
                referenceStandard=rec["referenceStandard"],
                riskScore=risk_eval["riskScore"],
                autoEscalated=risk_eval["autoEscalated"],
                escalationReason=risk_eval["escalationReason"] if risk_eval["autoEscalated"] else None,
                recommendationMode=rec.get("mode"),
                migrationComplexity=rec.get("complexity"),
                relativeSizeDelta=rec.get("relativeSizeDelta"),
                usageContext=usage_context,
                contextConfidence=0.95 if f.networkFacts else context["contextConfidence"],
                artifactType=artifact_type,
                classicalStatus=classical_status,
                quantumStatus=quantum_status,
                standardsMaturity=assessment["standardsMaturity"],
                migrationAction=strategy["action"],
                migrationPhase=strategy["phase"],
                complianceTarget=compliance_target,
                hndlApplicable=hndl["applicable"],
                hndlTier=hndl["tier"],
                hndlScore=hndl["score"],
                hndlExplanation=hndl["explanation"],
                readinessScore=readiness["score"],
                readinessTier=readiness["tier"],
                readinessComponents=readiness["components"],
                blockers=strategy["blockers"],
                assumptions=strategy["assumptions"],
                candidates=strategy["candidates"],
                playbook=strategy["playbook"],
                strategyRationale=strategy["rationale"],
                certificateFacts=f.certificateFacts,
                evidence={
                    "detectedPrimitive": f.detectedPrimitive,
                    "detectionTier": f.detectionTier,
                    "mode": f.mode,
                    "keySizeBits": f.keySizeBits,
                    "transitionInputs": [transition_input(can_name, usage_context, key_size_bits=f.keySizeBits,
                        certificate_facts=f.certificateFacts, artifact_type=artifact_type, raw_signal=f.rawSignal,
                        network=f.networkFacts, explicit_purpose=bool(f.usageContext))],
                    "protocol": f.protocol,
                    "sourceModule": f.sourceModule,
                    "referencedPaths": f.referencedPaths,
                    **({"network": f.networkFacts} if f.networkFacts else {}),
                    **({"misuse": f.misuseFacts} if f.misuseFacts else {}),
                },
            )

            crypto_props = CryptoProperties(
                assetType=("certificate" if f.primitiveCategory in {"cert", "certificate"} else "protocol" if f.primitiveCategory == "protocol" else "algorithm"),
                algorithmProperties=AlgorithmProperties(
                    primitive=prim_cat,
                    parameterSetIdentifier=can_name,
                    executionEnvironment="software-plain-ram",
                    implementationPlatform="generic",
                    cryptoFunctions=funcs,
                    classicalSecurityLevel=class_sec,
                    nistQuantumSecurityLevel=nist_sec,
                ),
                oid=oid,
            )
            if f.misuseFacts and f.misuseFacts["ruleId"] in MATERIAL_RULES:
                crypto_props = CryptoProperties(assetType="related-crypto-material",
                    relatedCryptoMaterialProperties={
                        "type": f.misuseFacts.get("materialType", "key"),
                        "id": f.misuseFacts["identity"],
                        **({"size": f.misuseFacts["byteLength"] * 8} if f.misuseFacts.get("byteLength") else {}),
                    })
            elif f.misuseFacts and f.detectedPrimitive == "Cipher IV configuration":
                crypto_props = CryptoProperties(assetType="algorithm")

            grouped_assets[group_key] = {
                "bom_ref": bom_ref,
                "name": can_name,
                "cryptoProperties": crypto_props,
                "occurrences": [occ],
                "ecdatEnrichment": enrichment,
            }
        else:
            evidence = grouped_assets[group_key]["ecdatEnrichment"].evidence
            item = transition_input(can_name, f.usageContext or "unknown", key_size_bits=f.keySizeBits,
                certificate_facts=f.certificateFacts, artifact_type=f.artifactType or infer_artifact_type(f.primitiveCategory, f.usageContext or "unknown"), raw_signal=f.rawSignal,
                network=f.networkFacts, explicit_purpose=bool(f.usageContext))
            if item not in evidence["transitionInputs"]:
                evidence["transitionInputs"].append(item)
            # Deduplicate occurrence
            existing_locs = {(o.location, o.line) for o in grouped_assets[group_key]["occurrences"]}
            if (occ.location, occ.line) not in existing_locs:
                grouped_assets[group_key]["occurrences"].append(occ)

    for data in grouped_assets.values():
        enriched = data["ecdatEnrichment"]
        enriched.transitionPosture = assess_transition_inputs(enriched.evidence["transitionInputs"], compliance_target=enriched.complianceTarget)
        data["ecdatEnrichment"] = EcdatEnrichment.model_validate(apply_misuse_assessment(enriched.model_dump()))

    # Build canonical assets list
    canonical_list = [
        CanonicalCBOMAsset(
            bom_ref=data["bom_ref"],
            name=data["name"],
            cryptoProperties=data["cryptoProperties"],
            occurrences=data["occurrences"],
            ecdatEnrichment=data["ecdatEnrichment"],
        )
        for data in grouped_assets.values()
    ]
    _link_referenced_certificates(canonical_list)
    return canonical_list


def _link_referenced_certificates(assets: List[CanonicalCBOMAsset]) -> None:
    """Join config directives such as `ssl_certificate certs/x.pem` to the
    certificate assets discovered in the same scan (matched by file name)."""
    cert_by_name = {}
    for asset in assets:
        if asset.ecdatEnrichment and asset.ecdatEnrichment.artifactType == "certificate" and asset.occurrences:
            cert_by_name[asset.occurrences[0].location.replace("\\", "/").rsplit("/", 1)[-1]] = asset
    for asset in assets:
        evidence = (asset.ecdatEnrichment.evidence or {}) if asset.ecdatEnrichment else {}
        for ref in evidence.get("referencedPaths") or []:
            name = str(ref).replace("\\", "/").rsplit("/", 1)[-1]
            target = cert_by_name.get(name)
            if not target or target.bom_ref == asset.bom_ref:
                continue
            for src, dst in ((asset, target), (target, asset)):
                if dst.bom_ref not in src.ecdatEnrichment.relatedAssetRefs:
                    src.ecdatEnrichment.relatedAssetRefs.append(dst.bom_ref)


def build_cyclonedx_document(scan_id: str, assets: List[CanonicalCBOMAsset]) -> CycloneDXDocument:
    """Wraps canonical assets into a schema-valid CycloneDX 1.6 CBOM document.

    The CycloneDX component schema forbids unknown properties, so the
    internal `ecdatEnrichment` bag and `occurrences` list are carried in
    standard `properties` name/value pairs under the `ecdat:` namespace, and
    internal primitive/function vocabulary is mapped to the official enums.
    """
    return CycloneDXDocument(
        bomFormat="CycloneDX",
        specVersion="1.6",
        serialNumber=f"urn:uuid:{uuid.uuid4()}",
        version=1,
        components=[to_schema_component(asset) for asset in assets],
    )


# Internal primitive category -> official CycloneDX primitive enum.
_PRIMITIVE_MAP = {
    "asymmetric_kem": "kem",
    "asymmetric_sig": "signature",
    "symmetric": "block-cipher",
    "hash": "hash",
    "mac": "mac",
    "kdf": "kdf",
    "protocol": "unknown",
    "cert": "unknown",
    "algorithm": "unknown",
}

# Internal crypto-function vocabulary -> official CycloneDX function enum.
_FUNCTION_MAP = {
    "digest": "digest",
    "encrypt": "encrypt",
    "decrypt": "decrypt",
    "sign": "sign",
    "signature": "sign",
    "verify": "verify",
    "authenticate": "tag",
    "key-derivation": "keyderive",
    "key-exchange": "other",
    "transport": "other",
}


def _flatten_properties(prefix: str, value: Any) -> list[dict]:
    """Flatten an enrichment value into standard name/value properties.

    Scalars keep their key; lists and objects are embedded as JSON strings
    because CycloneDX properties carry string values only.
    """
    if isinstance(value, (str, int, float, bool)) or value is None:
        return [{"name": f"ecdat:{prefix}", "value": "" if value is None else str(value)}]
    return [{"name": f"ecdat:{prefix}", "value": json.dumps(value)}]


def to_schema_component(asset: CanonicalCBOMAsset) -> Dict[str, Any]:
    """Render a canonical asset as a schema-valid CycloneDX component."""
    crypto = asset.cryptoProperties
    properties: list[dict] = [
        {
            "name": "ecdat:occurrence",
            "value": f"{occurrence.location}:{occurrence.line}" if occurrence.line else occurrence.location,
        }
        for occurrence in asset.occurrences
    ]
    enrichment = asset.ecdatEnrichment.model_dump(by_alias=True, exclude_none=True)
    for key, value in sorted(enrichment.items()):
        properties.extend(_flatten_properties(key, value))

    component: Dict[str, Any] = {
        "type": asset.type,
        "bom-ref": asset.bom_ref,
        "name": asset.name,
        "properties": properties,
    }

    if crypto.assetType == "algorithm" and crypto.algorithmProperties is not None:
        algorithm = crypto.algorithmProperties
        component["cryptoProperties"] = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": _PRIMITIVE_MAP.get(algorithm.primitive, "unknown"),
                "parameterSetIdentifier": algorithm.parameterSetIdentifier,
                "executionEnvironment": algorithm.executionEnvironment,
                "implementationPlatform": algorithm.implementationPlatform,
                "cryptoFunctions": [
                    _FUNCTION_MAP.get(function, "other")
                    for function in (algorithm.cryptoFunctions or [])
                ],
                "classicalSecurityLevel": algorithm.classicalSecurityLevel,
                "nistQuantumSecurityLevel": algorithm.nistQuantumSecurityLevel,
            },
            **({"oid": crypto.oid} if crypto.oid else {}),
        }
    elif crypto.assetType == "related-crypto-material":
        component["cryptoProperties"] = {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": crypto.relatedCryptoMaterialProperties,
        }
    else:
        component["cryptoProperties"] = {"assetType": crypto.assetType}
    return component
