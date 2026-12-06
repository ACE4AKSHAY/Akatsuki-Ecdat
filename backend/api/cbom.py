"""
CBOM Export API route: GET /cbom/{scanId}
Exports CycloneDX 1.6 Cryptographic Bill of Materials JSON document.
GET /cbom/{scanId}/diff compares two scans' asset populations for drift.
"""
from typing import Any, Dict
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session
from backend.database import get_db
from backend.models.db_models import Asset, Scan

router = APIRouter(prefix="/cbom", tags=["CBOM"])

# Identity of an asset across scans: same canonical algorithm means the same
# asset; these view keys decide whether it drifted.
_CHANGE_KEYS = ("riskTier", "migrationAction", "usageContext", "artifactType")


def _asset_view(asset: Asset) -> Dict[str, Any]:
    return {
        "name": asset.name,
        "bomRef": asset.bom_ref,
        "riskTier": asset.risk_tier,
        "migrationAction": asset.migration_action,
        "usageContext": asset.usage_context,
        "artifactType": asset.artifact_type,
        "filePath": asset.file_path,
    }


def _fingerprint(view: Dict[str, Any]) -> tuple:
    posture = view.get("transitionPosture")
    semantic_posture = {k: v for k, v in posture.items() if k not in {"assessedOn", "registryVersion", "sourceReviewedOn"}} if posture else None
    return tuple(view[key] for key in _CHANGE_KEYS) + (json.dumps(view.get("networkEvidence"), sort_keys=True), json.dumps(semantic_posture, sort_keys=True), json.dumps(view.get("sourceMisuse"), sort_keys=True))


def _collect(db: Session, scan_id: str) -> Dict[tuple, Dict[str, Any]]:
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    if scan.status != "completed":
        raise HTTPException(
            status_code=400,
            detail=f"Scan '{scan_id}' is '{scan.status}'. Drift comparison needs a completed scan.",
        )
    rows = db.query(Asset).filter(Asset.scan_id == scan_id).all()
    collected = {}
    for row in rows:
        try:
            enrichment = json.loads(row.asset_json).get("ecdatEnrichment", {})
            network = enrichment.get("evidence", {}).get("network") or {}
        except (TypeError, ValueError):
            network, enrichment = {}, {}
        misuse = enrichment.get("evidence", {}).get("misuse") or {}
        identity = (row.name, row.file_path, network.get("identity", ""), misuse.get("identity", ""))
        view = _asset_view(row)
        view["transitionPosture"] = enrichment.get("transitionPosture")
        if misuse:
            view["sourceMisuse"] = misuse
        if network:
            view["networkEndpoint"] = network.get("endpoint")
            view["resolvedAddress"] = network.get("resolvedAddress")
            view["sni"] = network.get("sni")
            view["observationIdentity"] = network.get("identity")
            view["networkEvidence"] = {"testedProtocols": network.get("testedProtocols"), "configuration": network.get("configuration")}
        collected[identity] = view
    return collected


@router.get("/{scan_id}/diff")
def diff_cbom(
    scan_id: str,
    against: str = Query(..., description="Scan id to compare with (the older scan)"),
    db: Session = Depends(get_db),
):
    """Compare two completed scans of the same estate and report crypto drift."""
    current = _collect(db, scan_id)
    baseline = _collect(db, against)

    added = [view for name, view in current.items() if name not in baseline]
    removed = [view for name, view in baseline.items() if name not in current]
    changed = []
    for name, view in current.items():
        baseline_view = baseline.get(name)
        if baseline_view and _fingerprint(view) != _fingerprint(baseline_view):
            changed_keys = _CHANGE_KEYS + ("transitionPosture",) + (("networkEvidence",) if "networkEvidence" in view else ()) + (("sourceMisuse",) if "sourceMisuse" in view or "sourceMisuse" in baseline_view else ())
            changed.append({
                "name": view["name"],
                "filePath": view["filePath"],
                **({key: view[key] for key in ("networkEndpoint", "resolvedAddress", "sni", "observationIdentity")} if "networkEvidence" in view else {}),
                "before": {key: baseline_view.get(key) for key in changed_keys},
                "after": {key: view.get(key) for key in changed_keys},
            })

    return {
        "scanId": scan_id,
        "against": against,
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(set(current) & set(baseline)) - len(changed),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }


@router.get("/{scan_id}")
def download_cbom_json(scan_id: str, db: Session = Depends(get_db)):
    """
    Returns the standardized CycloneDX 1.6 CBOM document for the specified scan ID.
    Delivered with Content-Disposition: attachment.
    """
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    if scan.status != "completed":
        raise HTTPException(
            status_code=400,
            detail=f"Scan '{scan_id}' is currently in state '{scan.status}'. CBOM is only available once completed."
        )

    content = scan.raw_cbom_json or "{}"
    filename = f"cyclonedx-cbom-{scan_id}.json"

    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f"attachment; filename=\"{filename}\"",
            "X-CycloneDX-Spec": "1.6",
        },
    )
