# Roadmap item 8: source-code misuse analysis

Branch: `akshay`. Baseline: `c60bf9b` (1.5.0). Binding scope: item 8 of
`documentation/COMPETITIVE_LANDSCAPE_AND_ROADMAP.md` and the user's branch constraint.

## Design and boundaries

Add M1 Tier 3 without executing scanned code. Recognize literal keys/secrets,
weak random sources in security contexts, ECB, and constant IV/nonce arguments.
Trace bounded, straight-line local assignments and aliases using tree-sitter in
Python, Java, JavaScript, TypeScript and Go. Unknown expressions, control-flow
joins, mutations and interprocedural flows must not become invented constants.
An observed source pattern is not proof of execution, exploitability or validity
of a credential. Naming/entropy candidates require review.

Keep literal values in scanner memory only. Redact source literal contents from
M1's legacy raw signals as well as new findings. Persist safe rule metadata,
locations, certainty and remediation. Export hardcoded material as CycloneDX 1.6
`related-crypto-material`, with no `value` or value-derived fingerprint.
Keep misuse risk separate from algorithm quantum strength and NIST horizons.
Context overrides must preserve immutable source misuse evidence and guidance.

## Task 1: scanner and contract

- Write failing cross-language tests for key/alias tracing, weak PRNG security
  sinks, ECB, constant IV, standalone entropy candidates and safe counterexamples.
- Add optional strict misuse evidence to scanner/API/shared contracts and the
  `ast-dataflow` detection tier; preserve all existing fields.
- Implement a bounded AST walker with import identity, lexical scope and
  conservative invalidation. Apply Tier 3 to every candidate file, including
  single-file scans, and redact legacy signals before leaving M1.
- Verify focused scanner tests, then existing M1/contract tests.

## Task 2: assessment and exports

- First test key material identity, schema-valid CBOM without secrets, independent
  misuse occurrences and appropriate risk/actions without spurious PQC advice.
- Add normalization and related material export, immutable misuse assessment,
  context-update preservation, meaningful SARIF rules and semantic drift identity.
- Verify engine/export/API/CLI integration and context update behavior.

## Task 3: product and documentation

- First test mapping and rendered static misuse evidence, then add the detail
  card and correct material type/risk handling in the frontend.
- Document supported APIs, rules, certainty, limitations, redaction, three-dev
  module ownership and manual demo; update roadmap and version/OpenAPI together.
- Run the full backend and frontend suites, production build, registry and
  schema checks using isolated test storage.

## Task 4: final review and delivery

- Obtain one fresh read-only branch review, fix important findings with failing
  regression tests, and rerun relevant/full checks as warranted.
- Commit and push only `akshay`; verify both GitHub workflows and a clean branch.
- Do not merge into `main` or implement roadmap items 9/10.

## Interface preflight and rulings

- Task 1 -> Task 2: `misuseFacts` is additive, JSON-safe, strict and secret-free.
- Task 2 -> Task 3: evidence travels in enrichment; no database migration needed.
- Ruling: use the existing clean `akshay` checkout rather than another worktree,
  honoring the explicit branch requirement and preserving the other checkout.
- Ruling: Windows-native ledger lives in ignored `work/source-misuse/`; avoid
  depending on Unix-only skill scripts. No approval checkpoint is necessary for
  the already requested roadmap implementation and branch delivery.

## Execution evidence

- Scanner and integration tests observed failing before implementation. Additional
  failures caught receiver mutation, weak fill tracking, UTF-8 bounds, raw evidence
  leaks and drift identity; all were resolved with regression tests.
- Full backend: 380 passed, one skipped, four pre-existing dependency warnings
  (85.87 seconds). Frontend: 39 passed; TypeScript and Vite production build pass.
- Standards registry validation passes with 42 entries; integration tests validate
  emitted material assets against the vendored official CycloneDX 1.6 schema.
- Ruling: redact all literal/comment text from public source signals, including
  algorithm-looking literals, because a key may have that value. API names and
  structured algorithm fields preserve inference. Cost: inspect exact code using
  its file/line location instead of the exported signal.
- Fresh final branch review and remote CI pending.
