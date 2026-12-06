"""Dated, source-backed reference horizons; not a compliance/approval engine."""
from datetime import date, datetime, timezone
from functools import lru_cache
import re
from urllib.parse import urlsplit


SCOPE = "NIST standards and guidelines; organizational applicability and parameter approval require review."


def validate_transition_registry(registry: dict, *, for_release: bool = True) -> list[str]:
    problems, source_by_id, seen = [], {}, set()
    sources, rules = registry.get("transitionSources", []), registry.get("transitionPolicies", [])
    if not isinstance(sources, list) or not sources or not isinstance(rules, list) or not rules:
        return ["transitionSources and transitionPolicies must be nonempty lists"]
    for source in sources:
        if not isinstance(source, dict):
            problems.append("transition source must be an object")
            continue
        sid = source.get("id")
        if not isinstance(sid, str) or not sid or sid in source_by_id:
            problems.append("missing or duplicate transition source id")
            continue
        source_by_id[sid] = source
        for key in ("title", "url", "status", "publishedOn", "reviewedOn"):
            if not isinstance(source.get(key), str) or not source[key]:
                problems.append(f"{sid}: missing transition source {key}")
        if not isinstance(source.get("status"), str) or source["status"] not in {"draft", "final", "withdrawn", "superseded"}:
            problems.append(f"{sid}: invalid source status")
        try:
            url = urlsplit(source.get("url", ""))
            host = (url.hostname or "").encode("idna").decode("ascii")
            if (url.scheme != "https" or not host or url.username or url.password
                    or any(c.isspace() for c in source["url"])
                    or not re.fullmatch(r"[A-Za-z0-9.-]+", host) or url.port == 0):
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            problems.append(f"{sid}: source URL must be HTTPS without credentials")
        dates = {}
        for key in ("publishedOn", "reviewedOn"):
            try:
                value = source.get(key)
                if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    raise ValueError
                dates[key] = date.fromisoformat(value)
            except ValueError:
                problems.append(f"{sid}: invalid {key} date")
        if len(dates) == 2 and dates["publishedOn"] > dates["reviewedOn"]:
            problems.append(f"{sid}: publication follows review date")
    entry_ids = {e.get("id") for e in registry.get("entries", []) if isinstance(e, dict)}
    pairs = set()
    for rule in rules:
        if not isinstance(rule, dict):
            problems.append("transition policy must be an object")
            continue
        rid = rule.get("id")
        if not isinstance(rid, str) or not rid or rid in seen:
            problems.append("missing or duplicate transition policy id")
        else:
            seen.add(rid)
        entry_id, role = rule.get("entryId"), rule.get("usageContext")
        if not isinstance(entry_id, str) or entry_id not in entry_ids:
            problems.append(f"{rid}: unknown transition entry")
        if not isinstance(role, str) or role not in {"signing", "key-establishment"}:
            problems.append(f"{rid}: invalid transition usage context")
        if isinstance(entry_id, str) and isinstance(role, str):
            pair = (entry_id, role)
            if pair in pairs:
                problems.append(f"{rid}: ambiguous duplicate family/role policy")
            pairs.add(pair)
        source = source_by_id.get(rule.get("sourceId")) if isinstance(rule.get("sourceId"), str) else None
        if not source or not isinstance(source.get("status"), str) or (for_release and source["status"] != "final"):
            problems.append(f"{rid}: missing or non-current source")
        if rule.get("profile") != "NIST-general":
            problems.append(f"{rid}: missing or unsupported transition profile")
        if not isinstance(rule.get("section"), str) or not rule["section"]:
            problems.append(f"{rid}: missing source section")
        years = [rule.get(key) for key in ("deprecationAfterYear", "disallowedAfterYear")]
        if any(isinstance(y, bool) or not isinstance(y, int) or not 1 <= y < 9999 for y in years):
            problems.append(f"{rid}: invalid transition years")
        elif years[0] >= years[1]:
            problems.append(f"{rid}: disallowance must follow deprecation")
        bits = rule.get("minimumKeySizeBits")
        if isinstance(bits, bool) or not isinstance(bits, int) or bits <= 0:
            problems.append(f"{rid}: invalid minimum key size")
    return problems


@lru_cache(maxsize=1)
def _validated_registry() -> dict:
    from backend.engine.standards import get_registry
    registry = get_registry()
    problems = validate_transition_registry(registry)
    if problems:
        raise ValueError("Invalid transition registry: " + "; ".join(problems))
    return registry


def transition_purpose(usage_context: str) -> str:
    return "signing" if usage_context in {"signing", "token-signing", "firmware-signing"} else usage_context


def assess_transition(name: str, usage_context: str, *, key_size_bits: int | None = None,
                      compliance_target: str = "NIST-general", as_of: date | None = None,
                      registry: dict | None = None) -> dict:
    if registry is None:
        registry = _validated_registry()
    else:
        problems = validate_transition_registry(registry, for_release=False)
        if problems:
            raise ValueError("Invalid transition registry: " + "; ".join(problems))
    usage_context = transition_purpose(usage_context)
    day = as_of or datetime.now(timezone.utc).date()
    result = {"status": "not-covered", "referenceOnly": True, "profile": compliance_target,
              "scope": SCOPE, "assessedOn": day.isoformat(), "registryVersion": registry["registryVersion"],
              "policyId": None, "sourceUrl": None, "sourceStatus": None,
              "deprecationOn": None, "disallowedOn": None, "parameterStatus": "unknown",
              "note": "No reviewed IR 8547 horizon is mapped to this algorithm/use. Existing classical constraints still apply."}
    if compliance_target != "NIST-general":
        result.update(status="profile-not-covered", note="This increment covers NIST-general references; CNSA or organization-specific deadlines require their own policy.")
        return result
    clean = name.upper().replace("_", "-").strip()
    entry = next((e for e in registry["entries"] if clean in {
        str(alias).upper().replace("_", "-") for alias in [e["id"], *e.get("aliases", [])]
    }), None)
    if not entry:
        return result
    family_rules = [r for r in registry.get("transitionPolicies", []) if r["entryId"] == entry["id"]]
    if not family_rules:
        return result
    rule = next((r for r in family_rules if r["usageContext"] == usage_context), None)
    if not rule:
        result.update(status="needs-context", note="Confirm signing or key-establishment purpose before applying the family horizon; a certificate key alone does not establish its use.")
        return result
    source = next(s for s in registry["transitionSources"] if s["id"] == rule["sourceId"])
    result.update(policyId=rule["id"], sourceUrl=source["url"], sourceTitle=source["title"],
                  sourceStatus=source["status"], sourcePublishedOn=source["publishedOn"],
                  sourceReviewedOn=source["reviewedOn"], sourceSection=rule["section"])
    if source["status"] != "final":
        result.update(status="draft-reference" if source["status"] == "draft" else "source-not-current",
                      note="The source is not current final policy; no operative transition dates are assessed.")
        return result
    explicit_rsa_size = re.fullmatch(r"RSA-(\d+)", clean)
    if explicit_rsa_size and key_size_bits is not None and key_size_bits != int(explicit_rsa_size.group(1)):
        result.update(status="needs-context", parameterStatus="conflicting-evidence", note="Named and reported key sizes disagree; resolve the evidence before applying a horizon.")
        return result
    if key_size_bits is None and explicit_rsa_size:
        key_size_bits = int(explicit_rsa_size.group(1))
    if key_size_bits is not None:
        if isinstance(key_size_bits, bool) or not isinstance(key_size_bits, int) or key_size_bits < rule["minimumKeySizeBits"]:
            result.update(status="needs-context", parameterStatus="below-size-minimum",
                          note="Parameters do not meet this table's size minimum. Do not treat the future horizon as a grace period; review current constraints now.")
            return result
        result["parameterStatus"] = "meets-size-minimum"
    deprecation = date(rule["deprecationAfterYear"] + 1, 1, 1)
    disallowance = date(rule["disallowedAfterYear"] + 1, 1, 1)
    status = "past-disallowance" if day >= disallowance else "deprecation-window" if day >= deprecation else "scheduled"
    result.update(status=status, deprecationOn=deprecation.isoformat(), disallowedOn=disallowance.isoformat(),
                  deprecationAfterYear=rule["deprecationAfterYear"], disallowedAfterYear=rule["disallowedAfterYear"],
                  note="Family reference only; parameter approval and organizational applicability are not established. Earlier federal or organization-specific requirements may apply."
                  + (" Key parameters are unknown." if key_size_bits is None else ""))
    return result
