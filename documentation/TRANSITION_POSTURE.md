# Standards transition posture: design and implementation

Release 1.5.0 implements Qoder roadmap item 7. It adds a dated, source-backed NIST transition reference to the existing assessment. It does not replace classical security, quantum status, Mosca urgency, readiness or the migration phase.

## Policy interpretation

The reviewed source is [final NIST IR 8547, October 2026](https://csrc.nist.gov/pubs/ir/8547/final), specifically Tables 2 and 4 in the [report](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). Its public-key horizons end in 2030 and 2035. ECDAT represents the following calendar boundaries as **2031-01-01** and **2036-01-01**, respectively. Source publication/review dates and table citations accompany each mapped assessment.

Six reviewed rules cover RSA/ECDSA/EdDSA signing and RSA/ECDH/finite-field DH key establishment. Rules record size minima, and the missing finite-field DH registry entry is now explicit. A size check is only a size check: approved groups, implementation validation and organizational applicability remain unverified. Unknown parameters are labelled unknown; known undersized keys receive no future grace period.

Purpose is required. A certificate's public key or generic key generation alone does not establish use. Observed signature/exchange APIs, scanner-declared purpose, audited SSH wire names and operator-confirmed signing subroles can establish the reference purpose; broad category/path guesses cannot. Matching uses exact registry aliases and original SSH identifiers, so a hybrid, MAC, hash, TLS version or unknown wrapper cannot inherit a public-key horizon from a substring or lossy sensor label. Fixed SSH groups retain their known sizes. Unmapped algorithms receive no invented date; existing classical restrictions still apply.

This is the **NIST-general reference** profile. It is not a compliance verdict. CNSA and accelerated federal-system schedules require their own applicability data and policies; general NIST dates are not substituted for those requirements. Earlier obligations may apply. Draft or withdrawn source records cannot produce operative dates. No source is fetched during scanning.

## Modules and three-developer ownership

| Developer | Existing modules | Changes and handoff |
| --- | --- | --- |
| A: evidence | M1–M3 and M10 input boundary | Verify algorithm identity, role and reported key size; preserve `evidence.keySizeBits` for subsequent operator reassessment. Supply representative source/network/weak-key fixtures and verify primary policy references. |
| B: assessment | M4–M6 | Own `standards_registry.json`, `engine/transitions.py`, registry validation and optional enrichment `transitionPosture`. Keep policy independent of risk, reject unsafe mappings and test date boundaries. |
| C: application | M7–M9 | Persist and display the snapshot, audit reassessment, keep CBOM consistent, expose catalog/roadmap fields and spreadsheet columns, regenerate OpenAPI, and verify client/build behavior. |

Data flow: scanner evidence → normalizer + pure transition assessor → saved enrichment → asset detail / roadmap / exports. Existing database columns and original contracts remain intact.

## Registry and engine

`transitionSources` contains document identity, URL, draft/final/current status and publication/review dates. `transitionPolicies` contains one reviewed family/role mapping with its explicit profile, source section, size minimum and source years. The release gate requires final sources and checks dates, ordering, references, types, URL hosts/ports and duplicates. The assessor validates supplied registries before using dates; its default registry is validated once and cached. Draft/non-current previews are nonoperative and do not bypass the release gate. Restart the backend after changing reviewed registry data.

`assess_transition(name, usage_context, *, key_size_bits=None, compliance_target='NIST-general', as_of=None, registry=None)` is deterministic when `as_of` and registry are supplied. Live normalization uses the UTC assessment date. Exact RSA parameter labels can supply their explicit size when the scanner did not provide a separate value.

`engine/transition_evidence.py` resolves observations once for scanning and context saves. Saved `evidence.transitionInputs` retains grouped purposes and sizes. Weak occurrences, zero values and relevant certificate-size fallback survive grouping and reassessment; conflicting named/reported sizes or purposes withhold dates. An explicit operator purpose can resolve role ambiguity but cannot erase weak parameters or turn an unrecognized wire algorithm into a recognized family.

| State | Meaning |
| --- | --- |
| `scheduled` | A mapped final-source horizon is still in the future. |
| `deprecation-window` | The reference's deprecation boundary has started. |
| `past-disallowance` | The reference's disallowance boundary has started. |
| `needs-context` | Role is ambiguous or parameters fall below the mapped minimum; no date is asserted. |
| `not-covered` | No reviewed rule maps this algorithm/use; this does not imply approval. |
| `profile-not-covered` | The selected profile needs a separate policy, such as CNSA2.0. |
| `draft-reference` / `source-not-current` | Source state prevents operative dates from being assessed. |

All evaluated results carry `referenceOnly: true`, scope, profile, UTC assessment date and registry version. Mapped results also carry source metadata, policy ID, parameter status and calendar dates. Numeric urgency and migration phases keep their existing calculation.

## Persistence, API and interchange

`ecdatEnrichment.transitionPosture` is optional. A new scan saves its assessment snapshot. Old scans remain unassessed; reads do not silently recalculate old results with a newer registry or date. Rescan to refresh the entire inventory, or use the existing context editor to reassess a particular asset.

`PATCH /assets/{id}/context` recomputes the reference using the saved observations and requested role/profile. Its audit event includes old/new posture. Same-scan edits serialize before reading mutable state: SQLite reserves its writer transaction, and PostgreSQL uses a scan-row lock. The exported CBOM rebuild shares that transaction, preserves its serial number and increments its document version.

- `/standards` and `/standards/{id}` expose explicitly scoped rules and source metadata. A CNSA catalog request does not receive NIST-general transition policies, including in its per-entry lists.
- Asset detail and `/roadmap/{scan_id}` expose the saved posture; the UI shows dates, state, assessment date, policy version, source status/link and scope.
- CycloneDX 1.6 carries the snapshot in `ecdat:transitionPosture` without adding nonstandard component fields.
- CSV/XLSX add transition reference status, NIST deprecation/disallowance start dates, assessment date, source URL/status, scope and registry version.
- CBOM drift compares policy outcomes and meaningful reference data; assessment date, registry version and review timestamp alone do not mark an asset changed.

## Run and verify

```powershell
python scripts/scan_cli.py --target demo/workspace --output work/transition-demo
python scripts/validate_cbom.py work/transition-demo/cbom.json
python scripts/validate_registry.py
python scripts/scan_cli.py --source-type network --target demo/network --output work/transition-network-demo
python -m pytest -q backend/tests/test_transitions.py tests/test_transitions_api.py
```

Open **Migration roadmap** or an asset's detail after a fresh scan. The synthetic network fixture includes a mapped Ed25519 signature reference; the source fixture includes ambiguous key generation requiring context. Do not assign a role merely to obtain a date. Run the complete backend suite and the frontend `npm test` / `npm run build` checks before integration. No new database migration, dependency or external probe is introduced.

This increment covers the reviewed public-key transition tables. It does not implement a general regulatory rules engine, organization-specific applicability, effective deployment approval, future source scraping or automatic policy updates.

Concurrency verification uses two real concurrent API edits against SQLite and verifies that PostgreSQL lock statements compile with `FOR UPDATE`. No live PostgreSQL server integration or browser visual inspection was performed for this increment; component rendering, client mapping and production compilation are tested separately.
