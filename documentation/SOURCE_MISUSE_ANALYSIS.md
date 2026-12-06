# Source-code misuse analysis — design and technical guide

Roadmap item 8 ships in ECDAT 1.6.0 on `akshay`. M1 now complements its
regex/AST inventory with bounded local value tracing. It reads source; it never
imports or executes the target project. A source pattern is evidence for review,
not proof that a credential is valid, a branch executes or an attack succeeds.

## Module ownership for three developers

| Developer | Modules | Implementation and handoff |
| --- | --- | --- |
| A | M1 source, M2 dependencies/binaries, M3 infrastructure | Own `scanners/source/tier3.py`, parser adapters and source regressions. Emit `RawFinding` with optional validated `misuseFacts`; never emit values. M2/M3 behavior remains compatible. |
| B | M4 normalization, M5 risk, M6 guidance | Own `models/misuse.py`, `engine/misuse.py`, normalization and the machine-readable contract. Keep material identity and misuse sites separate, preserve algorithm classification and produce source remediation. |
| C | M7 API/queue, M8 dashboard, M9 reporting | Carry evidence through persistence, context edits, CBOM drift, SARIF, spreadsheets and the detail card. Verify single-file, directory, ZIP and CLI paths. |

No database migration is needed: existing canonical asset JSON stores the
optional evidence. Pull the contract, backend and frontend together. Earlier
scans retain their historical assessments; rescan to obtain Tier-3 findings.

## Pipeline and interfaces

```mermaid
flowchart LR
  A[Source files] --> B[Tier 1 regex and Tier 2 AST inventory]
  A --> C[Tier 3 bounded AST value tracing]
  B --> D[Redact literals and comments]
  C --> D
  D --> E[RawFinding and optional misuseFacts]
  E --> F[M4 separate material and misuse identities]
  F --> G[M5 independent misuse risk floor]
  G --> H[M6 source remediation]
  H --> I[M7 saved assets and context audit]
  I --> J[M8 evidence card and M9 exports]
```

`scan_repository(path, scan_target_id)` handles every supported source file,
including files without Tier-1 signals. `scan_source_file` serves the runner's
single-file route. Both combine Tier 1/2 with `scan_misuse` and redact legacy
evidence before returning it. Low-level Tier-1/2 helpers are internal analysis
APIs; use the public scanner entrypoints for exportable findings.

The additive contract is `misuseFacts` plus detection tier `ast-dataflow` in both
Pydantic raw models and `shared/schemas/raw_finding.schema.json`.

| Evidence field | Meaning |
| --- | --- |
| `ruleId`, `cwe` | Stable rule key and weakness reference; not a CVE claim |
| `identity` | Hash of source location and rule/material kind, never of the value |
| `certainty` | `observed` static pattern, or `potential` naming/entropy candidate |
| `sourceLine`, `sinkLine`, `traceDepth` | Definition/use location and local alias depth |
| `materialType` | Secret key, credential, token, private key, IV or nonce when supported |
| `byteLength`, `entropyBitsPerByte` | Bounded literal statistics, not proof of key strength |
| `title`, `explanation`, `remediation`, `limitation` | Fixed secret-free rule guidance |

Unknown properties are rejected in `misuseFacts`. No source lines, literal
contents, decoded bytes or value fingerprints are accepted as extra evidence.
Algorithm fields are populated before the public signal is built. Public signals
use closed, parser-selected API/purpose labels with arguments omitted; they
contain no source snippets. Mode values use a closed vocabulary, including
supported numeric PyCryptodome constants. Import confirmation does not copy a whole source line into `library`.
This change does not erase source files, uploaded inputs, Git history or reports
created by earlier versions; it protects newly emitted M1 findings and their
downstream representations.

## Rules and assessment

| Rule | Trigger | Certainty and response |
| --- | --- | --- |
| `hardcoded-key` / CWE-321 | A resolvable literal reaches a recognized key parameter | Observed source pattern; High floor, immediate key rotation guidance |
| `hardcoded-secret` / CWE-798 | Security-related name, at least 16 literal bytes and at least 3 Shannon bits/byte; private PEM markers also create a candidate | Potential, Medium priority and manual review; entropy alone never confirms a secret |
| `weak-random` / CWE-338 | A recognized weak generator reaches a security-named assignment or recognized key/IV sink | Observed source pattern, High floor; replace the generator and review deployed material |
| `ecb-mode` / CWE-327 | A recognized cipher API receives an explicit locally resolved ECB mode | Observed configuration, High floor; reconfigure with suitable authenticated encryption |
| `constant-iv` / CWE-329 or CWE-1204 | Literal/zero buffer reaches a supported IV/nonce parameter | Observed source pattern, High floor; CBC requires unpredictability, GCM/CTR require per-key uniqueness; runtime reuse is not inferred |

Existing Critical algorithm risk stays Critical. Numeric X/Y/Z/r remain scenario
inputs; a longer quantum timeline cannot remove the current misuse floor.
Related material alone supplies no algorithm identity, so quantum status stays
`unknown`, HNDL is not applicable and no public-key deadline or ML-KEM replacement
is invented. Generic IV/mode objects also keep their cipher identity unknown.
Algorithm misuse does not turn AES into a Shor-vulnerable algorithm. Context
edits retain source evidence and remediation; changing observed material into a
different artifact type is rejected. Rescan to change the source finding.

## Supported syntax and APIs

All five existing M1 languages participate. TypeScript and TSX have their own
tree-sitter grammars. Import aliases and simple local aliases are supported.

| Language | Recognized core paths |
| --- | --- |
| Python | `Crypto`/`Cryptodome.Cipher.AES.new`; cryptography `algorithms.AES` and `modes.ECB/CBC/GCM/CTR/CFB/OFB`; selected standard `random`, `Random`, `SystemRandom`, `secrets`, `os.urandom` calls |
| JavaScript/TypeScript | `crypto`/`node:crypto` imports and `require`, including destructured named bindings; `createCipheriv`, `randomBytes`, `randomFillSync`; `Math.random`; `Buffer.from`, zero `Buffer.alloc` |
| Java | Explicit/qualified JCE `Cipher.getInstance`, `SecretKeySpec`, `IvParameterSpec`, `GCMParameterSpec`; imported/qualified `java.util.Random` and `java.security.SecureRandom`, including byte fills |
| Go | Aliased `crypto/aes.NewCipher`, `crypto/cipher.NewCBCEncrypter/NewCTR`; selected `math/rand` generators/Read and `crypto/rand.Read`; `[]byte` string conversion and zero `make([]byte, n)` |

The value domain covers literals, simple concatenation/repetition, aliases,
selected value-preserving string/byte wrappers, Node hex/base64 decoding, known
zero allocations and secure/weak random markers. Unknown expressions remain
unknown. Ordinary simulation randomness is not flagged solely for using a PRNG.
Known full secure fills replace zero-buffer evidence; zero-length fills preserve
it and partial/unknown fill ranges remain unknown; unknown calls/index writes
invalidate affected values and aliases. Local parameters and shadowing do not
inherit outer values. Block scopes preserve outer bindings and branch joins
conservatively discard value certainty. Function expressions/callbacks get
their own local analysis scopes.
No function-return, object-field, heap, cross-file or interprocedural dataflow
is claimed.

Tracing is bounded to 32 local alias/evaluation steps, 8 KiB literal payloads and
2 MiB per source file in Tier 3. Unsupported/oversized expressions do not acquire
invented constant values. Parsing errors and unsupported syntax reduce coverage;
existing line-level inventory remains where Tier 1/2 supports it. No findings
does not prove absence of misuse. Wildcard Java imports, custom crypto wrappers,
arbitrary encodings/decoders, complex collections/destructuring and nonlinear
flows require manual review or future analyzer extensions.

## Identity, persistence and exports

M4 adds misuse identity to the algorithm/file grouping key, retaining separate
misuse sites within a file. A literal promoted from a naming candidate to a
recognized key use becomes one material asset with all observed use occurrences. Identity uses the definition's
source position and file identity, not its value. Moving source positions may
appear as added/removed findings; a same-position value change is not reliable
proof of rotation. ECDAT intentionally stores no value digest for that comparison.

Key/secret assets export with CycloneDX 1.6 `assetType: related-crypto-material`
and `relatedCryptoMaterialProperties` containing type, location identity and size
where known. The optional `value` field is absent. Algorithm properties are
absent for material assets. Safe evidence uses the existing `ecdat:evidence`
property; this does not require a 1.7 export option.

SARIF uses `ECDAT/misuse/<ruleId>` with CWE links, certainty, source location,
remediation and limits. CSV/XLSX add Source Misuse Rule/Certainty/CWE/Limitation.
PDF uses saved risk/action and source remediation. CBOM drift includes misuse
identity and evidence rather than collapsing same-file issues. The dashboard
shows an evidence card, a Key material label and the same priority floor as the
API when Z changes.

## Verification and demo

Tests use synthetic canaries and real parsers, normalization, isolated
persistence, context edits, report generation, schema validation,
single-file/ZIP/CLI ingestion, drift identity, negative/shadowing/mutation cases,
secure fills and payload limits. Frontend tests cover mapped evidence, timeline
priority and server-rendered detail text; the production build type checks
components. No rendered-browser or target-code execution is claimed.

From the repository root:

```powershell
python -m pytest backend/tests/test_source_misuse.py backend/tests/test_misuse_integration.py -q
python scripts/scan_cli.py --target demo/workspace --output work/misuse-demo
python scripts/validate_cbom.py work/misuse-demo/cbom.json
```

The existing demo gains an embedded key material asset and an ECB source finding.
In the dashboard, scan `demo/workspace`, select the material or misuse item,
inspect its evidence, change Z, and confirm current source remediation remains
in effect. Export SARIF and CBOM to inspect secret-free rule metadata.

Rule references checked: [CWE-321](https://cwe.mitre.org/data/definitions/321.html),
[CWE-338](https://cwe.mitre.org/data/definitions/338.html),
[CWE-329](https://cwe.mitre.org/data/definitions/329.html).
CVE/OSV correlation (item 9) and a CycloneDX 1.7 option (item 10) remain pending.
