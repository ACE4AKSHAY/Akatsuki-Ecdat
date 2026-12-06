# Network report discovery implementation plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task by task. Track verification below.

**Goal:** Continue Qoder's Phase 2 by importing existing testssl.sh, SSLyze, and ssh-audit JSON evidence into the current inventory and comparing TLS evidence with explicitly bound local configuration.

**Architecture:** Add an offline M10 sensor adapter at the existing raw-finding boundary. Preserve endpoint, sensor, report provenance, observation type, and tested protocol coverage. Reuse the existing normalization, assessment, persistence, exports, and detail screen. An optional `ecdat-network.json` manifest explicitly binds a report and endpoint to an Nginx configuration in the same workspace; no endpoint is guessed from a filename.

**Tech Stack:** Existing Python 3.10+, Pydantic, FastAPI, SQLite, React/TypeScript and pytest/Vitest. No network-scanning dependency is added.

**Spec:** `documentation/COMPETITIVE_LANDSCAPE_AND_ROADMAP.md`, Phase 2 items 5 and 6. Qoder handoff: release 1.3.0 and runtime fix `1ca08c8`.

## Global constraints

- Work and commits stay on `akshay`, in `C:\Users\aksha\Desktop\ecdat`.
- Preserve the legacy `ecdat/` subtree and existing scan history.
- Import reports only; do not launch external probes or execute report content.
- Keep imported exposure, business lifetime, and client compatibility unknown unless supported by evidence; an endpoint being present does not prove internet exposure.
- Use existing inventory/upload limits and additional explicit record-count/depth checks for imported JSON.
- Do not infer TLS key exchange from TLS 1.3 cipher suites or route SSH recommendations to TLS settings.
- Complete partial/negative/failed sensor handling before exposing the input in the dashboard.
- Publish no new claims about standard deadlines or commercial competitors in this increment.

## Design decisions

Native sensor JSON is accepted as a `network` input from a local path or upload. A network directory is snapshotted using existing exclusions. Ordinary path/ZIP scans import only recognized JSON reports; unrelated JSON remains irrelevant to discovery. Invalid explicit network input fails visibly.

`networkFacts` on raw findings records sensor, endpoint, report, protocol, original algorithm/suite, observation kind, and tested protocol outcomes. It is persisted inside the existing enrichment `evidence` object and exported through namespaced CBOM properties. Normalization includes endpoint and observation identity in its grouping key so two endpoints in one file cannot merge.

Testssl.sh accepts native flat and structured reports. SSLyze accepts completed cipher-suite attempts and certificate PEM chains; errors or unrun commands never count as negative evidence. SSH-audit accepts modern algorithm objects and older string arrays; client-audit and connection-error documents cannot become a server inventory. Cipher suites/SSH proposals are labelled supported/advertised rather than claimed as a selected live session.

An optional `ecdat-network.json` file contains `format: "ecdat-network-v1"` and `bindings`, with `report`, `endpoint`, and `config` relative paths. Bindings cannot leave the snapshot, use links, or select a different report endpoint. TLS protocols observed supported but absent from `ssl_protocols` are drift. Configured protocols are called rejected only if the sensor explicitly completed that test negatively. Missing/partial tests remain unknown. Multiple Nginx protocol scopes are treated as ambiguous rather than merged into an invented service policy.

## Review focus

1. Multi-endpoint native reports must retain distinct assets and metadata.
2. Failed/not-run scans and negative support results must not appear as supported protocols.
3. Manifest traversal, links, oversized data, nested JSON, and invalid ports fail safely.
4. Partial protocol coverage cannot establish that a configured protocol is disabled on the wire.
5. SSH guidance cannot recommend a TLS version/group; a TLS 1.3 cipher suite cannot establish PQC key-exchange support.

## Task 1 sensor adapters and reconciliation

Files: create `backend/scanners/network/{__init__,scanner,adapters,reconcile}.py`, `backend/tests/test_network.py`; extend `backend/scanners/_finding.py` and `shared/schemas/raw_finding.schema.json` additively.

Interface: `parse_report(data: object, report_path: str, scan_id: str) -> list[RawFinding]`; `scan_network_path(path: Path, scan_id: str, *, strict: bool = True) -> list[RawFinding]`.

- [x] Write failing native-format tests for all three sensors, positive/negative/failed results, endpoint separation, and bounded input.
- [x] Run the tests and verify the missing adapter fails.
- [x] Implement adapters and explicit configuration bindings, including tests for partial coverage and unsafe paths.
- [x] Run adapter tests green (35 tests); commit with the integrated contract below.

## Task 2 pipeline and API integration

Files: `backend/{ingestion.py,models/schemas.py,scanners/runner.py,engine/normalizer.py,engine/strategy.py,api/scans.py,api/assets.py}`, `scripts/scan_cli.py`, `tests/test_network_api.py`, `openapi.json`.

Interfaces: `ScanCreate.sourceType` and upload `sourceType` accept `network`; `RawFinding.networkFacts` is optional; enrichment carries `evidence.network`. Existing input kinds remain valid.

- [x] Write failing API/pipeline tests for native report upload, multi-endpoint persistence, invalid input, configuration drift, SSH-safe planning, and official-schema CBOM export.
- [x] Extend the existing boundary and propagate metadata; preserve original file locations and endpoint identity.
- [x] Regenerate OpenAPI in the same commit as API changes to avoid Qoder's intermediate contract failures.
- [x] Run the API and existing migration/contract/report tests green (full suite below).

## Task 3 dashboard and delivery

Files: `frontend/src/{App.tsx,api.ts,api.test.ts,types.ts,pages/AssetDetailPage.tsx}`, `demo/network/`, `documentation/NETWORK_DISCOVERY.md`, `README.md`, `CHANGELOG.md`.

- [x] Add failing client tests for network upload and mapped observation evidence.
- [x] Add a network JSON input and a detail panel for endpoint/sensor/support evidence and configuration drift.
- [x] Include a self-contained demo report/configuration manifest, upstream-format references, and clear freshness/coverage limitations.
- [x] Run the full backend suite, frontend suite, production build, registry gate, real demo CLI scan, and official CBOM validation.
- [x] Review the final diff, verify `akshay` and clean commit boundaries, then report exact results.

## Execution record

- Qoder context recovered from the local JSONL history through November 25, 2026.
- The original `akshay` branch was missing the completed release. Merged `origin/feature/enterprise-crypto-migration` locally into `akshay`, preserving both histories. Main and the source branch are untouched.
- Ruling: resume the existing approved Phase 2 roadmap directly under the user's instruction to continue Qoder's work; implement an offline sensor-import increment before adding active scanning.
- Baseline verification: 200 passed, one skipped. The sandbox stalled Windows TestClient's socket-pair setup; the isolated suite passed with local loopback access outside the sandbox.
- Task 1: complete — adapter tests observed RED before implementation, then GREEN; subsequent native timestamp, malformed certificate/name, metadata and conflicting-protocol regressions observed RED then GREEN. Final adapter suite: 35 passed.
- Task 2: complete — API/normalization/export/diff/SSH regression tests observed RED then GREEN. Unknown SSH hybrid classification now uses exact registry matching. OpenAPI regenerated alongside the API change.
- Task 3: complete — client and evidence tests observed RED then GREEN; frontend suite 31 passed; TypeScript and Vite production build passed.
- Integrated verification: `python -m pytest -q` — 246 passed, one skipped, four existing dependency deprecation warnings in 73.60 seconds. `validate_registry.py` passed for 41 entries. Network demo CLI emitted 11 assets; `validate_cbom.py work/network-demo/cbom.json` passed the official CycloneDX 1.6 schema.
- Ruling: ship the three coupled tasks as one atomic feature commit, including the version and generated OpenAPI, to keep the contract gate valid — selective reversion is less granular if this grouping is wrong.
- Final review: one fresh read-only reviewer evaluated `1ac6901..6b1c2e5`; all critical/important findings entered one TDD fix pass. No re-review was dispatched. No merge to main is authorized.
- Final: fixed Windows ZIP segments and containment — `test_zip_rejects_windows_special_segments_before_writes` RED→GREEN, suite 268 passed / one skipped.
- Final: fixed backend address/SNI identity — `test_same_host_different_resolved_addresses_remain_distinct`, `test_flat_testssl_checks_do_not_conflict_across_backend_addresses`, `test_sslyze_sni_is_part_of_the_observation_identity` RED→GREEN.
- Final: fixed native SSH batches/IPv6 — `test_native_ssh_batch_and_unbracketed_ipv6_target` RED→GREEN.
- Final: fixed certificate export parity — `test_certificate_exports_consistently_for_both_import_routes` failed for network and passed for path before the fix; both GREEN afterward.
- Final: fixed positive cipher records, weak suites and protocol identity — `test_testssl_native_cipher_lists_keep_weak_suites_and_protocols` RED→GREEN.
- Final: fixed failed STARTTLS negative evidence — `test_starttls_diagnostic_invalidates_the_paired_negative_result` RED→GREEN.
- Final: fixed SSH context/readiness/protocol immutability and retained scenario assumptions — `test_ssh_context_save_keeps_sensor_protocol_and_network_assumptions` RED→GREEN.
- Final: fixed quoted Nginx pseudo-directives — `test_nginx_quoted_text_cannot_supply_protocol_policy` RED→GREEN; the real-directive quote/comment/escape control also passed.
- Final: fixed batch limits, named manifest validation and pre-decode JSON allocation bounds — the three corresponding `test_network_review.py` regressions RED→GREEN.
- Final: fixed changed configuration coverage and diff identifiers — `test_cbom_diff_identifies_changed_network_configuration` RED→GREEN.
- Final: observation-time export omission regraded Important because timestamp provenance is an explicit feature contract; CSV/XLSX timestamp regressions RED→GREEN. No deferred minor findings remain.
- Final: backend full suite 268 passed, one skipped, four dependency warnings in 96.66 seconds; frontend 31 passed; production build, registry gate, real network CLI and official CBOM validation passed. Browser preview timed out and is not claimed as verified.
- Final: Ruling: active probing and transition-deadline policies remain outside this increment — the restored roadmap sequences them separately; live-service and deadline-compliance conclusions cannot be drawn from this release.
- Final: Ruling: effective Nginx deployment resolution remains outside this increment — only an explicitly bound literal excerpt is compared; deployment-wide consistency remains unproven.
- Branch finishing follows the user's existing choice: preserve `akshay` and the checkout for later integration; no main merge, PR or branch deletion.
- Post-push CI caught a dependency-version difference: FastAPI 0.165.2 on Python 3.12 adds `format: binary` to upload content while 0.141.1 on Python 3.10 omitted it. All other tests passed in the failing jobs. Added the explicit File schema annotation and regenerated OpenAPI; `test_openapi_upload_declares_binary_file_content` observed RED→GREEN without relaxing the contract-equality gate or pinning older dependencies.
- Verification after the CI fix: full local suite 269 passed, one skipped, four dependency warnings in 86.78 seconds; both OpenAPI tests pass. Frontend/registry/CBOM checks remain valid because this follow-up only makes the upload schema explicit.
