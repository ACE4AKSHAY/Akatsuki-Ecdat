# Network discovery design and technical guide

Release 1.4.0 continues the network-discovery increment in the Phase 2 roadmap. ECDAT imports existing testssl.sh, SSLyze and server ssh-audit JSON, assesses the observed cryptography, and optionally compares TLS support with explicitly supplied Nginx protocol configuration. ECDAT does not run these tools or connect to the reported endpoints.

## Run the demonstration

From the repository root, with the existing Python dependencies installed:

```powershell
python scripts/scan_cli.py --source-type network --target demo/network --output work/network-demo
python scripts/validate_cbom.py work/network-demo/cbom.json
```

In the dashboard choose **Network report**, enter `demo/network`, and start a scan. For an upload, select a native JSON report, or a ZIP containing the reports, binding manifest and configuration. A local directory or ZIP permits multiple reports. A single uploaded JSON cannot include sibling files.

The supplied data is **synthetic**, not a live scan. It describes three fictional endpoints and produces 11 network assets, including one configuration-drift asset. It intentionally shows TLSv1 supported although absent from the bound configuration and TLSv1.2 explicitly rejected although configured. Open an asset to see the endpoint, report, sensor/version, available observation time, completed protocol checks, and configuration comparison. The headless command writes CBOM and SARIF artifacts to `work/network-demo` using a throwaway database.

## Modules and developer ownership

The existing M1–M9 responsibilities remain intact. M10 adds a sensor boundary; the work can be split among the same three developers.

| Developer | Modules and files | Responsibility and handoff |
| --- | --- | --- |
| A: discovery | M10 `backend/scanners/network/`; M1–M3 integration in `scanners/runner.py`; ingestion | Validate native reports, retain endpoints and completed checks, bind configuration safely, and emit the existing `RawFinding` shape with optional `networkFacts`. Own native-format fixtures and input-limit tests. |
| B: assessment | M4 normalizer, M5 risk, M6 strategy; raw-finding schema | Keep endpoint/observation identity distinct, persist `evidence.network`, preserve unknown business context, and route SSH to protocol-specific manual review. Keep CBOM schema validation and existing source assessment compatible. |
| C: application | M7 scan/API/CBOM diff, M8 dashboard, M9 reports; CLI, OpenAPI and docs | Expose `network` input, display provenance and tested coverage, export endpoint columns, preserve endpoint identity in comparisons, and verify API/client/build behavior. |

Integration order: A's raw-finding contract, then B's normalization/assessment, then C's API/dashboard/export flow. The optional fields are additive; source/dependency/infrastructure inputs still use the same pipeline.

```mermaid
flowchart LR
    JSON[Native reports and optional manifest] --> M10[M10 validation and adapters]
    Config[Explicitly bound Nginx configuration] --> M10
    M10 --> Raw[RawFinding plus networkFacts]
    Raw --> Assess[M4 normalization and M5/M6 assessment]
    Assess --> DB[Saved assets and CBOM]
    DB --> UI[M7/M8 API and evidence panel]
    DB --> Export[M9 exports and CBOM comparison]
```

## Input and adapter behavior

`POST /scans` accepts `sourceType: "network"` with a local JSON, directory or ZIP target. `POST /scans/upload` accepts `sourceType=network` with JSON or ZIP. The headless CLI accepts `--source-type network`. Ordinary path/Git/ZIP scans also import recognized reports alongside static discovery; unrelated JSON does not become network evidence.

| Sensor | Accepted native structure | Evidence imported |
| --- | --- | --- |
| testssl.sh | Structured `scanResult` or flat finding array with `id`, `ip`, `port`, `finding` | Explicit `offered`/`not offered` protocol outcomes and positive native cipher lists/table rows, including weak OpenSSL suites. Preserve the protocol version encoded in cipher records. ERROR/FATAL rows do not establish support; protocol warnings or STARTTLS/handshake diagnostics make the corresponding outcome inconclusive. Structured `version` and epoch `startTime` supply provenance; `scanTime` is duration, not observation time. Interrupted structured reports fail. |
| SSLyze | `server_scan_results`, completed connectivity and scan status | Completed cipher-suite commands with boolean `is_tls_version_supported`; supported suites and completed certificate chains. Extract X.509 key/validity/signature facts and SHA-256 fingerprint; raw PEM is not persisted as asset evidence. |
| ssh-audit | Server object or native multi-target array with `target`, `banner`, and `kex`/`key`/`enc`/`mac` | Modern algorithm objects and older strings, preserving advertised capability and its key-establishment/signing/encryption/integrity role. Accept native unbracketed IPv6 host/port output. Client and error-only reports fail; failed targets in a mixed server batch contribute no assets. |

Failed or unrun checks never mean a protocol was rejected. Negative completed checks travel in the coverage map on emitted assets and do not create supported-protocol assets. A negative-only completed report therefore produces zero assets, without a separate persisted endpoint-coverage record. A report with no completed checks fails visibly. In mixed SSLyze/SSH reports, incomplete or failed servers are skipped; coverage is limited to the completed endpoints represented by assets. This increment does not produce a separate all-target coverage report.

Native format references: [testssl.sh JSON documentation](https://github.com/testssl/testssl.sh/blob/3.3dev/doc/testssl.1.md#json-and-csv-results), [testssl.sh JSON writer](https://github.com/testssl/testssl.sh/blob/3.3dev/testssl.sh), [SSLyze root schema](https://github.com/nabla-c0d3/sslyze/blob/release/sslyze/json/json_output.py), [SSLyze cipher output](https://github.com/nabla-c0d3/sslyze/blob/release/sslyze/plugins/openssl_cipher_suites/json_output.py), [SSLyze certificate output](https://github.com/nabla-c0d3/sslyze/blob/release/sslyze/plugins/certificate_info/json_output.py), and [ssh-audit JSON writer](https://github.com/jtesta/ssh-audit/blob/master/src/ssh_audit/ssh_audit.py). These adapters deliberately cover those discovery fields, rather than every sensor diagnostic or historical schema.

## Explicit configuration reconciliation

Place an `ecdat-network.json` manifest beside the report/configuration files:

```json
{
  "format": "ecdat-network-v1",
  "bindings": [{
    "report": "testssl.json",
    "endpoint": "edge.demo.example:443",
    "config": "nginx.conf"
  }]
}
```

Paths are relative to the manifest directory, use `/`, and must stay inside that directory. Absolute paths, traversal and symbolic links are rejected. The endpoint must match exactly one endpoint in that report. No hostname or deployment relationship is guessed from a configuration filename.

Resolved addresses and explicit SSLyze TLS server names (SNI) are retained and distinguish multiple backends behind one hostname. A hostname-only binding that matches multiple backends remains ambiguous and fails; supply a report excerpt for the intended backend before comparing configuration.

The bound file must contain one literal `ssl_protocols` directive, such as `ssl_protocols TLSv1.2 TLSv1.3;`. The tokenizer respects comments, quoted values and escapes; text inside another directive cannot establish protocol policy. Multiple scopes, absent directives, dynamic values and SSH bindings fail as ambiguous or unsupported. The parser does not resolve Nginx includes, inheritance, virtual-host selection or effective deployment state; supply a configuration excerpt for the specific endpoint.

- **Supported but not configured:** positive report evidence for a protocol absent from the supplied directive.
- **Configured but explicitly rejected:** the sensor completed that protocol test negatively.
- **Configured but untested:** no completed positive/negative result; this remains unknown.

The first two produce `status: "drift"` and a separate drift asset. Otherwise the comparison says `consistent-tested-subset`, which does not establish full equivalence between deployed and local configuration.

## Data, assessment and exports

`RawFinding.networkFacts` includes `sensor`, optional `sensorVersion`/`observedAt`, `endpoint`, optional `resolvedAddress`/`sni`, relative `report`, `observationKind`, stable observation `identity`, `testedProtocols`, original `algorithm`/`cipherSuite`, and optional `configuration`. Normalization persists it as `ecdatEnrichment.evidence.network`. Identity includes endpoint/address/SNI, protocol, category, original algorithm and observation kind, preventing two services, backends or suites from collapsing into one asset.

Cipher-suite and SSH proposal records describe supported/advertised capability, not a selected user session. TLS 1.3 suites do not establish classical or post-quantum key exchange. Hybrid SSH identifiers retain their full name; unknown identifiers remain review items. SSH assessment uses manual review rather than recommending TLS groups or versions.

A hostname does not establish internet exposure. Imported network findings use unknown exposure, unknown data classification and unknown data shelf life. The existing Mosca calculation still uses an explicit scenario fallback, while HNDL assessment reports insufficient business context. Review the assumptions before prioritizing a deployment.

The existing internal `/assets` shape remains compatible. The official-schema CycloneDX 1.6 export carries evidence through `ecdat:evidence` properties; imported certificates export as certificate components. CSV/XLSX add **Network Endpoint**, **Network Sensor**, **Network Observation**, **Configuration Comparison**, **Observed At**, **Resolved Address** and **TLS SNI**. CBOM comparison includes report location and observation identity, compares stable protocol coverage/configuration outcomes, and identifies changed network findings by endpoint, address/SNI and identity. Observation timestamps alone do not create assessment drift.

Context edits retain the immutable reported protocol and the network scenario assumption. A conflicting protocol override is rejected; SSH readiness and planning continue to require SSH peer compatibility rather than TLS settings.

## Limits and verification

Existing snapshot/ZIP/upload limits apply. ZIP extraction rejects Windows drive-qualified/special path segments on every platform and checks resolved destination containment before writes. A report is limited by `ECDAT_MAX_INVENTORY_MIB` (128 MiB default); uploads also respect the smaller upload limit. Before decoding JSON objects, a token/depth preflight rejects more than 100,000 values (including object keys) or nesting beyond 48 levels. Bindings are limited to 1,000 per workspace and configuration files to 1 MiB. Invalid unrelated JSON is skipped during directory discovery, but oversized explicit network inputs, malformed recognized reports, invalid named manifests and explicitly bound files fail the scan. A network directory with no recognized reports fails. In ordinary source scans, unrelated JSON is ignored.

Focused checks:

```powershell
python -m pytest -q backend/tests/test_network.py tests/test_network_api.py backend/tests/test_cbom_drift.py
python scripts/validate_registry.py
```

Run `npm test` and `npm run build` from `frontend`, and the full `python -m pytest -q` from the repository root. API/CBOM tests verify persisted provenance, multiple endpoints, configuration drift, malformed uploads, schema-valid interchange and SSH-safe plans. The frontend tests verify upload mapping and the evidence panel. No real endpoint probing is part of these checks.

Active sensor execution, scheduled freshness/coverage reporting, broader configuration formats and effective Nginx configuration resolution remain separate roadmap work. Standards-transition reference horizons were added in 1.5.0; see [transition posture](TRANSITION_POSTURE.md).
