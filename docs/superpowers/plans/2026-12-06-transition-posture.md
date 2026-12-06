# Standards transition posture implementation plan

> Execute with superpowers:executing-plans. Continue the already requested Qoder roadmap directly; preserve the user's chosen native implementation workflow and final independent review.

**Goal:** Complete roadmap item 7 by adding sourced NIST transition horizons to the standards registry, saved assessments, migration roadmap and exports.

**Architecture:** A pure transition assessor consumes reviewed registry rules and an explicit assessment date. Save the resulting reference posture in the existing enrichment bag; old scans remain unassessed rather than being silently reclassified. Existing risk scores and phases retain their meaning. The dashboard shows source, dates, scope and assessment freshness.

**Stack:** Existing Python/FastAPI/Pydantic and React/TypeScript. No new dependencies or database columns.

**Spec:** Qoder roadmap item 7 in `documentation/COMPETITIVE_LANDSCAPE_AND_ROADMAP.md`; final NIST IR 8547 (October 2026), Tables 2 and 4. Primary sources checked on 2026-12-06: https://csrc.nist.gov/pubs/ir/8547/final and https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf.

## Design and constraints

- Work only in `C:\Users\aksha\Desktop\ecdat` on `akshay`; fetched origin and confirmed identical clean heads at `a0b4ea0`. No main integration.
- Add versioned source metadata and six family/role rules: RSA/ECDSA/EdDSA signatures; RSA/ECDH/finite-field DH key establishment. Add the missing explicit DH registry family entry. Keep exact aliases for policy matching; no substring inheritance by hybrids, MACs or hashes.
- Interpret the source's end-of-year boundaries as deprecation starting 2031-01-01 and disallowance starting 2036-01-01. Preserve the source years 2030/2035 and cite the table. These are NIST reference horizons, not an assertion of asset approval or organizational compliance.
- Record minimum parameter sizes and unknown/below-minimum parameter evidence. Weak parameters do not receive an apparent grace period. Missing/ambiguous usage remains needs-context; AES, hashes, TLS versions and unknown algorithms receive no invented public-key deadline.
- `NIST-general` is the supported reference profile. CNSA2.0 and prioritized-federal-system deadlines are not inferred from hostnames, business labels or general NIST dates. Explain that earlier requirements may apply.
- Save `transitionPosture` with assessment date, registry version, source status and scope. Legacy scans show unassessed. Context overrides recompute the posture and audit before/after snapshots.
- Final sources may yield scheduled/deprecation-window/past-disallowance states. Draft sources stay draft-reference. Do not override Mosca scores, classical status or migration phases with this independent axis.
- Expose posture in `/standards`, asset detail, roadmap, CBOM namespace, CSV/XLSX; compare meaningful posture changes in CBOM drift without treating a new assessment date alone as drift.

## Review focus

1. Year-end boundaries must not move the 2035 horizon a year early; test 2030-12-31, 2031-01-01, 2035-12-31 and 2036-01-01.
2. Unknown roles, weak/unknown key sizes, certificate public-key purpose and hybrid names must not become an approval/compliance verdict.
3. Draft/invalid/superseded source metadata and malformed dates/references must not pass the registry gate or become enforceable dates.
4. Historical scans and context overrides must preserve assessment provenance; rescans should detect changed policy outcomes without daily false drift.
5. UI and exports must show actual dates, scope, source status and assessment date, including empty/not-covered states and older assets.

## Task 1: Registry and pure assessment

Files: `backend/knowledge/standards_registry.json`, new `backend/engine/transitions.py`, `backend/engine/standards.py`, new `backend/tests/test_transitions.py`.

Interface: `assess_transition(name, usage_context, *, key_size_bits=None, compliance_target='NIST-general', as_of=None, registry=None) -> dict`; `validate_transition_registry(registry) -> list[str]`.

- [x] Write failing tests for exact family/role selection, all calendar boundaries, weak/unknown parameters, draft sources, profile separation and invalid registry structures.
- [x] Implement registry source/rules, validation and pure assessment; run focused tests green.

## Task 2: Saved assessment, API and exports

Files: normalizer, asset API/context audit, roadmap API, standards API, enrichment model, CBOM diff, spreadsheet/API reports, OpenAPI, version; new integration tests.

- [x] Write failing tests for saved posture, legacy scans, context re-planning/audit, roadmap dates, official-schema CBOM and CSV/XLSX, and meaningful posture drift.
- [x] Add optional enrichment field and propagate snapshots consistently; regenerate OpenAPI alongside version 1.5.0.
- [x] Run focused API/contract/report regressions green.

## Task 3: Dashboard and delivery

Files: client mapping/types, pure transition component/test, roadmap and asset detail, docs/README/changelog/roadmap status.

- [x] Observe client/component tests RED then GREEN for sources, dates, boundaries and old scans.
- [x] Document source interpretation and three-developer ownership; mark roadmap items 5/6's delivered scope and item 7 status accurately.
- [x] Full pytest, frontend tests/build, registry validation and real CLI/CBOM validation.
- [ ] Commit atomically with OpenAPI/version, obtain one fresh read-only review, fix significant findings with regression tests, push only akshay and verify both CI workflows.

## Execution record

- Ruling: resume the existing numbered roadmap under the user's explicit continue instruction, without reopening design approval. Use reviewed general NIST reference horizons; organization-specific federal/CNSA applicability remains explicit rather than guessed.
- Ruling: persist assessment snapshots rather than silently changing historical scans on reads; the cost is that refreshing dates/policy requires a rescan or a recorded context reassessment.
- Research: final publication and full table text verified, including finite-field DH continuing across PDF pages 23–24. General public-key transition horizons remain distinct from accelerated federal schedules and current classical prohibitions.
- Task 1: missing assessor import observed RED, then focused tests GREEN; weak explicit RSA names, malformed list types and missing rule sections received additional RED→GREEN regressions.
- Task 2: seven API/persistence/export/drift regressions observed RED then GREEN, including context/audit/CBOM consistency and legacy scans.
- Task 3: missing component and dropped client metadata observed RED; 36 frontend tests and TypeScript/Vite production build GREEN.
- Integrated check: 313 backend tests passed, one skipped, four existing dependency warnings in 97.22 seconds. Registry gate passed with 42 entries. Real CLI demo emitted nine assets/three Critical findings and validated against the official CycloneDX 1.6 schema.
- Final independent review completed once for `a0b4ea0..fe3501f`; six Important findings and one combined Minor finding were evaluated. No re-review was dispatched.
- Final: fixed original SSH identity/fixed group sizes, observed/confirmed purpose, signing subroles, relevant certificate fallback, zero/conflicting parameters and order-independent grouped evidence. Fifteen initial review regressions and the additional grouped-certificate regression observed RED→GREEN.
- Final: fixed invalid source dates/URLs/references and draft release gating; validated default registry is cached, explicit previews validate before evaluation. Relevant pure regressions observed RED→GREEN.
- Final: fixed concurrent same-scan edits using SQLite writer reservation and PostgreSQL scan-row locking before mutable reads. Concurrent API edits preserve both changes; the emitted lock statement compiles with FOR UPDATE. A live PostgreSQL instance was not tested.
- Final: catalog profile ambiguity and lost CBOM revision identity regraded Important because they affect policy selection and snapshot provenance. Profile filtering/labels and serial-preserving version increments observed RED→GREEN. No deferred minors remain.
- Final: routine-save zero preservation, catalog scope, serial/version and concurrent-edit API regressions observed RED→GREEN. Complete backend suite 333 passed, one skipped, four dependency warnings in 87.17 seconds. Frontend 36 tests/build remain valid; no frontend code changed in the review fixes.
- Branch finishing preserves the user's existing decision: akshay only, no main merge or PR. Push and both CI workflow results pending.
