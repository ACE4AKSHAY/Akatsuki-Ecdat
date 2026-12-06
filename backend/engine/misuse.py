"""Keep current source misuse risk independent of algorithm/PQC classification."""
from copy import deepcopy

RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
MATERIAL_RULES = {"hardcoded-key", "hardcoded-secret", "weak-random"}


def effective_misuse_tier(enrichment: dict, base_tier: str) -> str:
    facts = (enrichment.get("evidence") or {}).get("misuse")
    if not facts:
        return base_tier
    floor = "Medium" if facts["certainty"] == "potential" else "High"
    if facts["ruleId"] in MATERIAL_RULES or (enrichment.get("evidence") or {}).get("detectedPrimitive") == "Cipher IV configuration":
        # X/Y/Z remain scenario inputs; material alone establishes no algorithm
        # or quantum exposure. Do not apply an invented Shor/Mosca assessment.
        return floor
    return max((base_tier, floor), key=RANK.__getitem__)


def apply_misuse_assessment(enrichment: dict) -> dict:
    facts = (enrichment.get("evidence") or {}).get("misuse")
    if not facts:
        return enrichment
    result = deepcopy(enrichment)
    material = facts["ruleId"] in MATERIAL_RULES
    potential = facts["certainty"] == "potential"
    action = "manual-review" if potential else "rotate" if facts["ruleId"] == "hardcoded-key" else "reconfigure"
    phase = "monitor" if potential else "immediate"
    result.update(
        moscaRiskTier=effective_misuse_tier(result, result["moscaRiskTier"]),
        migrationAction=action, migrationPhase=phase,
        recommendedReplacement=facts["remediation"], referenceStandard=facts["cwe"],
        recommendationMode="source-remediation", migrationComplexity="Medium",
        relativeSizeDelta=None,
        vulnerabilityReason=f'{facts["title"]}. {facts["limitation"]}',
        strategyRationale=f'{facts["explanation"]} {facts["limitation"]}',
        candidates=[],
        playbook=[dict(order=1, phase=phase, action=facts["remediation"], ownerRole="Application owner",
            evidence="Review the redacted source location and verify the fix with a rescan and application tests.",
            rollback="Use a controlled key/configuration rollback; do not restore exposed secrets.")],
    )
    if facts["limitation"] not in result["assumptions"]:
        result["assumptions"].append(facts["limitation"])
    if material or (result.get("evidence") or {}).get("detectedPrimitive") == "Cipher IV configuration":
        result.update(quantumVulnerable=False, quantumStatus="unknown", classicalStatus="unknown",
            standardsMaturity="not-applicable", hndlApplicable=False, hndlTier="Not applicable",
            hndlScore=None, hndlExplanation="No algorithm or confidentiality lifetime is established by this source material alone.",
            autoEscalated=False, escalationReason=None, transitionPosture=None,
            riskScore=0.5 if potential else 0.75)
        if material:
            result["artifactType"] = "related-crypto-material"
    return result
