# ECDAT Cryptographic Asset Discovery

ECDAT is a local React dashboard and FastAPI pipeline for discovering cryptographic assets in source code, dependency manifests, binary evidence, infrastructure configuration, certificates and container package inventories. It normalizes findings into a CycloneDX-aligned CBOM model, estimates migration urgency with Mosca's inequality, recommends review actions and exports reports.

Current release: **1.6.0**. See the [changelog](CHANGELOG.md) for what changed and
the [architecture reference](documentation/ARCHITECTURE.md) for how the modules
fit together, and the [competitive landscape note](documentation/COMPETITIVE_LANDSCAPE_AND_ROADMAP.md)
for the upgrade roadmap.

## Start on Windows

Use the updated source package or a checkout containing `ecdat.bat`. Install **Python 3.10+ (3.12 recommended)**, **Node.js 22.12+ with npm**, and **Git 2.30+**. Extract the source into a writable folder, then double-click `ecdat.bat`:

1. Choose **2** to set up dependencies and build the frontend.
2. Choose **3** to run both services and open the dashboard.
3. Keep the window open; press Ctrl+C to stop the services.

For Command Prompt, from the repository root:

```bat
ecdat.bat setup
ecdat.bat check
ecdat.bat dev
```

In PowerShell use `.\ecdat.bat` instead. The menu also supports a built frontend preview, individual services, tests and manual command output. **[Full setup and run guide](documentation/SETUP_AND_RUN.md)** covers installation commands, versions, permissions, tokens, alternate ports and troubleshooting. No administrator session or PowerShell execution-policy change is required to run the project.

Default URLs are **http://127.0.0.1:3001/** for the dashboard and **http://127.0.0.1:8000/health** for API health. Vite now uses a fixed port and reports conflicts instead of silently moving to another port.

## Share on the local network

Choose **9** in `ecdat.bat` or run `ecdat.bat lan`. Open the printed `http://HOST_IPV4:3001/` link from another device on the same trusted network. Paste the printed token under **Workspace access token** and click **Connect**. LAN mode generates a token unless `ECDAT_API_TOKEN` is already configured. The API stays on loopback; only the dashboard port needs a Windows Private-profile firewall rule. See the [LAN setup and connection checks](documentation/SETUP_AND_RUN.md#share-with-other-devices-on-the-local-network).

## macOS and Linux

Use a supported Python interpreter; replace `python3.12` if your installed Python 3.10+ command differs:

```sh
python3.12 scripts/launcher.py setup
python3.12 scripts/launcher.py dev
```

Manual startup after setup, in separate terminals from the repository root:

```sh
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

```sh
cd frontend
npm run dev
```

On Windows the backend equivalent is `.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`; use `npm.cmd run dev` for the frontend. Do not copy a virtual environment or `node_modules` between computers.

## Current capability

- Scan a bounded snapshot of a local file/directory or a public HTTPS Git repository.
- Upload one source file or a ZIP workspace up to 512 MiB (configurable).
- Read a CycloneDX or Trivy JSON package inventory; live image input additionally requires Trivy.
- Import testssl.sh, SSLyze and server ssh-audit JSON, retaining endpoint evidence and comparing explicitly bound TLS configuration.
- Run source, dependency/binary, infrastructure and certificate discovery through one pipeline.
- Review hardcoded key/secret candidates, weak randomness, ECB and constant IV/nonce source patterns with bounded local tracing and redacted evidence. See the [module-wise design and technical guide](documentation/SOURCE_MISUSE_ANALYSIS.md).
- Search and filter inventory, inspect asset evidence and review migration recommendations.
- Review dated NIST transition reference horizons, source/scope and unknown applicability in asset detail and the migration roadmap.
- Explore a temporary quantum threat timeline with years shown to at most two decimals and an explanation of X, Y and Z.
- Review a compact heatmap of counts by business criticality and risk tier; select a cell to inspect every grouped asset.
- Export PDF, CSV, XLSX and CycloneDX-aligned JSON using the saved assessment.
- Reopen history, delete the selected finished scan or delete all history after confirmation.
- Recover queued or interrupted jobs with a persisted single-worker queue and a cross-platform process lock.

Scanned project code is read statically and is not executed. Missing targets produce errors; completed empty scans contain zero assets.

## What ECDAT decides for you

A finding is not the end of the analysis. Each asset is assessed on four
independent axes — classical security, quantum exposure, standards maturity
and usage context — and each assessment ends in a plan an engineer can
execute.

| Assessment | What it tells you |
| --- | --- |
| Classical status | Whether the primitive is safe today: strong, acceptable, deprecated or broken |
| Quantum status | Whether it is vulnerable, weakened or resistant to a quantum attacker |
| Standards maturity | How mature the governing standard is |
| Usage context | Whether the artefact signs, transports, derives keys or stores passwords |
| Readiness tier | How ready the asset is to migrate, with a component breakdown |
| HNDL tier | Harvest-now-decrypt-later exposure for long-lived sensitive data |
| Migration strategy | Action, phase, ranked candidates, blockers, assumptions and a numbered playbook |

The strategy follows the artefact rather than a fixed lookup table. Password
storage is routed to Argon2id or bcrypt candidates with a rehash path; ECB
usage is treated as a reconfiguration to an AEAD mode because key length does
not fix the leak; a quantum-vulnerable key exchange is bridged with a hybrid
construction during the transition window and pointed at a committed end
state.

Policy lives in a versioned, human-reviewed registry
(`backend/knowledge/standards_registry.json`) rather than in code, so changing
a recommendation is a reviewed data change with a version trail. The registry
is validated in CI.

The [migration playbook](documentation/MIGRATION_PLAYBOOK.md) explains how to
read an asset, what each action means, how to confirm a wrong usage context
and how to sequence the work.

## Demonstration

Choose **Local path** and scan `demo/workspace`. The supplied fixture produces **11 assets and 3 Critical findings** with the default assessment, including key material and an ECB source finding. `demo/image-inventory.json` is an offline container package example with **2 findings**. Relative paths resolve from the backend repository root.

Choose **Network report** and scan `demo/network` for a synthetic three-endpoint example with an explicit TLS configuration mismatch. The [network discovery guide](documentation/NETWORK_DISCOVERY.md) includes the technical design, developer ownership, upload format and headless commands.

With the API running:

```sh
.venv/bin/python scripts/demo_smoke.py --output work/demo-results
```

On Windows use `.venv\Scripts\python.exe scripts\demo_smoke.py --output work\demo-results`. Add `--git` to also scan this public repository. Git result counts depend on the current repository content.

History deletion removes saved scans, findings, recommendations, queued-job options and stored report data. Source files, uploaded input copies under `.ecdat/uploads` and reports already downloaded to disk are kept. Deletion cannot be undone. Queued/running scans cannot be deleted; deleting all is rejected while any scan is active.

## Configuration

| Setting | Purpose and default |
| --- | --- |
| `DATABASE_URL` | Database connection; defaults to `sqlite:///./ecdat.db` |
| `ECDAT_STATE_DIR` | Uploads, ingestion state and worker lock; defaults to `.ecdat` |
| `ECDAT_API_TOKEN` | Optional shared bearer token on every endpoint except the health probes |
| `ECDAT_CORS_ORIGINS` | Comma-separated allowed browser origins |
| `ECDAT_GIT_HOSTS` | HTTPS Git host allowlist; GitHub, GitLab and Bitbucket by default |
| `ECDAT_LOG_LEVEL` | Log level; `INFO` by default |
| `ECDAT_LOG_FORMAT` | Log format; `json` by default, `text` for human-readable output |
| `ECDAT_BUILD_COMMIT`, `ECDAT_BUILD_DATE` | Build metadata reported by the readiness probe and metrics |
| `ECDAT_RATE_LIMIT_REQUESTS_PER_MINUTE` | Sustained request rate per client IP; `0` disables limiting (default) |
| `ECDAT_RATE_LIMIT_BURST` | Allowed burst above the sustained rate; defaults to the rate |
| `ECDAT_SCAN_RETENTION_DAYS` | Delete completed scans older than this many days; `0` keeps history forever (default) |
| `API_PROXY_TARGET` | Vite API target; defaults to `http://127.0.0.1:8000` |
| `ECDAT_MAX_UPLOAD_MIB` | Upload file size; 512 MiB |
| `ECDAT_MAX_WORKSPACE_MIB` | Local file, local/Git snapshot or expanded ZIP size; 2048 MiB (2 GiB) |
| `ECDAT_MAX_FILES` | Local/Git snapshot files or ZIP entries; 100,000 |
| `ECDAT_MAX_INVENTORY_MIB` | Image inventory or native network JSON size; 128 MiB |
| `ECDAT_GIT_TIMEOUT_SECONDS` | Git clone deadline; 600 seconds |
| `ECDAT_IMAGE_TIMEOUT_SECONDS` | Trivy inventory deadline; 600 seconds plus 10 seconds for process cleanup |

Size/count/time settings require positive integers. Set them before starting the backend and restart it after changes. `ecdat.bat check` prints the effective limits. See [large repository settings and Windows examples](documentation/SETUP_AND_RUN.md#scan-large-repositories).

The launcher accepts `--api-port` and `--ui-port`, configures the proxy, checks readiness and writes logs to `.ecdat/logs`. Example: `ecdat.bat dev --api-port 8010 --ui-port 3010`. Default modes bind to loopback. `lan` shares the built dashboard on all IPv4 interfaces while the API remains behind its loopback proxy. Local preview is for reviewing a built bundle, not a production hosting system.

API documentation is at http://127.0.0.1:8000/docs. Frontend `/api/*` requests are proxied to FastAPI with the `/api` prefix removed. Production hosting needs equivalent proxy behavior. Token protection also applies to API documentation and deletion endpoints.

## Operational endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Liveness: the process is up, with the service version |
| `GET /health/ready` | Readiness: database, standards registry, detection signals and scan worker, plus registry and build metadata |
| `GET /metrics` | Prometheus-format metrics: request counters and latency by route, scan outcomes, stored scans and assets, build info |
| `GET /standards`, `GET /standards/{id}` | The policy registry and its migration paths |
| `GET /roadmap/{scan_id}` | The scan's assets grouped into act-now, plan-and-stage, reach-target and monitor phases |
| `PATCH /assets/{id}/context` | Operator override of the usage context; re-plans the asset and writes an audit event |

Both health probes stay reachable without the bearer token so an
orchestrator can poll them; `/metrics` and every other data route require the
token. Every request carries a request id — generated per request, or taken
from an inbound `X-Request-ID` — which appears in the response headers, in
the structured logs and in the error envelope. Scan completion, failure,
deletion and retention pruning are recorded in the `audit_events` trail, so
the history of what happened to each scan is queryable, not just asset
overrides. The [operations guide](documentation/OPERATIONS.md) covers the
deployment model, metrics, rate limiting, retention, the security posture and
the registry maintenance procedure.

## Validation

```bat
ecdat.bat test
```

Or run `.venv/bin/python scripts/launcher.py test` on macOS/Linux. The individual checks are `.venv/bin/pytest -q`, `npm test` and `npm run build` (the npm commands run in `frontend`). Pytest uses a temporary database and worker state directory. An optional `ECDAT_TEST_DATABASE_URL` must point only to dedicated test data.

Local verification for 1.6.0 passes **403 backend tests (one skipped) and 40 frontend tests**, plus a production build, on Windows with Python 3.10 and Node 22. Capacity tests complete a 101 MiB workspace with 10,002 files, a 101 MiB ZIP upload and a 21 MiB image inventory. They also check configurable limits, cleanup and timeout handling. A contract test keeps the committed [openapi.json](openapi.json) in lockstep with the generated schema, and the emitted CBOM is validated against the official CycloneDX 1.6 JSON schema (vendored in the repository) in tests and CI. The [CI workflow](.github/workflows/ci.yml) runs the backend suite on Windows and Linux across Python 3.10 and 3.12, the frontend unit tests, the production build, the registry policy check and the CBOM validation. The [compatibility workflow](.github/workflows/compatibility.yml) checks Windows batch setup, tests, build, a 21 MiB upload through the LAN proxy and shutdown. Check the Actions result for your revision. A second device on your network must still verify firewall/router reachability.

For CI pipelines outside this repository, the composite GitHub Action ([action.yml](action.yml)) runs a headless discovery scan and uploads `cbom.json` plus `results.sarif`:

```yaml
- uses: ACE4AKSHAY/Akatsuki-Ecdat@main
  with:
    target: .
    fail-on-critical: true
```

The same run is available locally: `python scripts/scan_cli.py --target demo/workspace --output work/ecdat-ci-results --fail-on-critical`. The headless scan uses a throwaway database and never touches the operator's scan history.

The standards registry has its own gate: `python scripts/validate_registry.py` reports missing fields, unknown families, duplicate ids, colliding aliases and dangling migration candidates.

The [test and sample-data map](documentation/TEST_DATA.md) identifies automated tests, demonstration inputs and all four self-signed certificate fixtures. Certificate fixtures are scanner inputs; do not install them as trusted roots or use them for dashboard HTTPS.

## Documentation

- [Architecture reference](documentation/ARCHITECTURE.md): module ownership, data flow, extension points and the request lifecycle.
- [Network discovery design and technical guide](documentation/NETWORK_DISCOVERY.md): native report import, configuration reconciliation, three-developer ownership, demo and limitations.
- [Transition posture design and technical guide](documentation/TRANSITION_POSTURE.md): reviewed policy dates, family/role mapping, saved assessment/audit behavior and three-developer ownership.
- [Competitive landscape and roadmap](documentation/COMPETITIVE_LANDSCAPE_AND_ROADMAP.md): how ECDAT compares with CBOMkit, cdxgen, cryptobom-forge and the commercial field, and the phased upgrade plan.
- [Migration playbook](documentation/MIGRATION_PLAYBOOK.md): how to read an asset, what each action means, context overrides and how to sequence the work.
- [Operations guide](documentation/OPERATIONS.md): configuration, health probes, logging, security posture, database maintenance and registry upkeep.
- [Changelog](CHANGELOG.md): release history.
- [Test code and sample inputs](documentation/TEST_DATA.md): test suites, demonstration files and certificate properties.
- [Setup and run guide](documentation/SETUP_AND_RUN.md): Windows commands, launcher menu, requirements, permissions, usage and troubleshooting.
- [Technical reference](documentation/ECDAT_Technical_Reference.docx): objective, architecture, modules, stack, implementation boundaries and future scope.
- [Usage and demo guide](documentation/ECDAT_Usage_and_Demo_Guide.docx): installation, operation, sample data and demonstration steps.

## Boundaries and remaining limitations

Default local/Git snapshots are limited to 2 GiB and 100,000 files after dependency/output exclusions. Single local files have the same size limit. Uploads allow 512 MiB; ZIP expanded content allows 2 GiB and 100,000 entries, including directory entries. ZIP entries are counted before scanner exclusions. Uploaded image JSON uses the smaller of the upload and 128 MiB inventory limits. Symbolic links are not followed. HTTPS Git inputs are allowlisted, shallow and noninteractive, with a 600-second clone limit. These limits are configurable; they are acceptance limits, not throughput guarantees. Scanning still uses one worker, and parsers/findings consume memory. Git download size is not bounded by the snapshot limit; keep room for the clone plus its snapshot. See the setup guide for disk, memory and slower-network considerations.

Source AST scanning currently targets Python, Java, JavaScript, TypeScript and Go. Binary inspection uses strings and optional symbols, with a pure-Python strings fallback when native tools are absent. Rules, package registries and the standards registry are curated, and all findings and migration recommendations require human review.

Live image scanning requires an external Trivy installation and registry access; the offline JSON route is verified, but live Trivy scans remain unverified here. The exporter uses CycloneDX 1.6 vocabulary; formal interoperability needs dedicated validation. SQLite, a single worker and an optional shared token support local review. The shared token has no roles and no per-tenant isolation, so it is a control for a trusted network rather than an identity system. Distributed workers, enterprise identity, tenant isolation, managed deployment and stronger operational controls remain future work.
