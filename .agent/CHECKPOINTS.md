# HARFlow Checkpoints

## CP-001 — Phase 0 (Foundation)

- **Timestamp:** 2026-11-18T02:18:47+02:00
- **Task IDs:** `P0-01`, `P0-02`, `P0-03`, `P0-04`, `P0-05`, `P0-06`, `P0-07`, `P0-08`, `P0-09`, `P0-10`
- **Baseline Commit SHA:** `4462b5908ee523d07d3695089a6a6c2c37e23405` (`4462b59`)
- **Changed Modules:**
  - Governance & docs: `AGENTS.md`, `LICENSE`, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/specifications/SRS.md`, `docs/architecture/ARCHITECTURE.md`, `docs/decisions/ADR-0001-foundation-architecture.md`, `docs/{algorithms,security,benchmarks,user-guide}/README.md`, `.agent/*`, `.github/*`
  - Schemas & fixtures: `schemas/{api-model,project,graph,analysis-report}.schema.json`, `fixtures/*` (9 synthetic captures/outputs)
  - Rust workspace: `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, 18 crates under `crates/harflow-*`
  - Frontend & shared packages: `pnpm-workspace.yaml`, `pnpm-lock.yaml`, `package.json`, `eslint.config.mjs`, `packages/{config,shared-types,ui,sdk-templates}`, `apps/web`, `apps/desktop`
- **Verified Functionality:**
  - Bounded HAR 1.2 parsing, secret redaction before persistence, query/header normalization, 13-category classification, conservative endpoint discovery, `C = 0.30V + 0.20T + 0.20U + 0.20R + 0.10S` confidence scoring with temporal gate, cycle detection, atomic project persistence with user override preservation, CLI (`doctor`, `import`, `analyze`, `endpoints`, `graph`, `generate`, `export`, `validate`, `report` with exit codes `0`/`2`/`3`/`7`), Web Studio (Dashboard, Traffic Explorer, Dependency Confirm/Reject, Dark/Light theme, EN/RU locale).
- **Tests & Checks Executed:**
  - `cargo fmt --all -- --check` -> exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings` -> exit `0` (0 warnings)
  - `cargo test --workspace` -> exit `0` (`28/28` tests passed across 18 crates, `cli_smoke`, `repo_secret_scan`, `redaction_fixture`)
  - `cargo build -p harflow-cli --release` -> exit `0`
  - `.\target\release\harflow.exe doctor --json` (5 runs) -> `34.44 ms`, `30.82 ms`, `23.57 ms`, `23.07 ms`, `22.12 ms` (`p50 = 23.57 ms`)
  - `pnpm install` -> exit `0` (`pnpm-lock.yaml` generated)
  - `pnpm lint` (`eslint .`) -> exit `0`
  - `pnpm typecheck` (`shared-types`, `ui`, `desktop`, `web`) -> exit `0`
  - `pnpm test` -> exit `0` (`5/5` Vitest tests passed across 4 test files)
  - `pnpm build` -> exit `0` (`shared-types`, `ui`, `web` Vite bundle built cleanly)
- **Known Limitations:**
  - Host Windows machine uses `stable-x86_64-pc-windows-gnu` + WinLibs MinGW-w64 UCRT (`dlltool`/`as`) rather than MSVC; native Tauri 2 desktop binary compilation and OS installers are deferred to Phase 7 per `ADR-0001`.
  - Phase 0 uses file-based atomic JSON storage (`project.json`, `api-model.json`, `sessions.json`); SQLite project indexing and streaming large-HAR parsing begin in Phase 1.
- **Recommended Next Task:** `P1-01` — Streaming HAR 1.2 Parser & Bounded Validator (`crates/harflow-har`).

## CP-002 — Phase 1 (Import & Normalization)

- **Timestamp:** 2026-11-18T03:08:30+02:00
- **Task IDs:** `P1-01`, `P1-02`, `P1-03`, `P1-04`, `P1-05`, `P1-06`
- **Baseline Commit SHA:** `b18e6cfeac1271ea12815c089d139920044d8350` (`b18e6cf`)
- **Changed Modules:**
  - `Cargo.toml`, `Cargo.lock`: added pure-Rust `flate2`, `base64`, and bundled `rusqlite`.
  - `crates/harflow-har`: streaming `stream_har_reader`, `BoundedReader` size & nesting limits, `.har.gz` decompression-bomb guard, `_initiator`, partial-entry recovery (`SkippedEntryWarning`).
  - `crates/harflow-security`: JWT / `Basic` / `Digest` detection, `application/x-www-form-urlencoded` sanitization, fingerprint-correlated `Cookie` / `Set-Cookie` redaction, pagination-token allowlist.
  - `crates/harflow-normalizer`: streaming `normalize_har_reader`, `FieldPresence` (`Missing`/`Null`/`Value`), form parameters, base64 JSON response decoding/sanitization, separate `Content-Encoding` vs HAR encoding, 250-iteration property & fuzz-seed suite.
  - `crates/harflow-project`: `sqlite_store.rs` implementing all 11 SRS SQLite tables, `PRAGMA user_version` migrations with pre-migration backups (`harflow.sqlite.bak.v<N>`), `analysis_runs` recording, Phase 0 `sessions.json` backfill, and `phase1_bench` 1k/10k benchmark runner.
  - `crates/harflow-cli`: streaming multi-HAR & `.har.gz` import, `--config` limits validation, `--strict` enforcement on skipped entries.
  - Docs & tracking: `benchmarks/results/phase1-baseline.json`, `docs/benchmarks/README.md`, `CHANGELOG.md`, `.agent/{TASKS,PROJECT_STATE,SESSION_LOG}.md`.
- **Verified Functionality:**
  - End-to-end streaming import (`plain` + `.har.gz`), decompression-bomb rejection (exit `3`), zero raw secrets persisted in `harflow.sqlite` or JSON manifests, migration backup creation (`harflow.sqlite.bak.v1`), backward compatibility with Phase 0 `sessions.json`, multi-HAR CLI import, `--config` validation (exit `2`), and `--strict` partial-entry failure (exit `3`).
- **Tests & Checks Executed:**
  - `cargo fmt --all -- --check` -> exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings` -> exit `0` (0 warnings)
  - `cargo test --workspace` -> exit `0` (`38/38` Rust tests passed across all 18 crates, `cli_smoke`, `property_invariants`, `redaction_fixture`, `repo_secret_scan`)
  - `cargo run --release -p harflow-project --example phase1_bench -- --write`:
    - `1,000 requests` (5 runs): `p50 = 158.45 ms`, `p95 = 166.56 ms` (SRS budget `< 1,000 ms`)
    - `10,000 requests` (5 runs): `p50 = 1,328.04 ms`, `p95 = 1,431.39 ms` (SRS budget `< 5,000 ms`)
  - `pnpm lint`, `pnpm typecheck`, `pnpm test` (`5/5` Vitest tests), `pnpm build` -> all exit `0`
- **Known Limitations:**
  - 50,000-request stress benchmark and peak RSS telemetry profiling remain scheduled for Phase 2/8.
  - GitHub Actions cloud runners on `ProstoAndriuha/harflow` remain gated by an account billing lock on GitHub; all CI checks were verified locally.
- **Remote Sync Target:** `origin/main` (`https://github.com/ProstoAndriuha/harflow`).
- **Recommended Next Task:** `P2-01` — Smart Traffic Cleaner rules & logical exclude/restore (`crates/harflow-classifier`).

## CP-003 — Phase 2 (Traffic Intelligence)

- **Timestamp:** 2026-11-18T03:30:00+02:00
- **Task IDs:** `P2-01`, `P2-02`, `P2-03`, `P2-04`, `P2-05`
- **Baseline Commit SHA:** `52028051359500f104f50ab07a2554cc3b051da3` (`5202805`)
- **Changed Modules:**
  - `crates/harflow-classifier`, `crates/harflow-endpoints`, `crates/harflow-schema`, `crates/harflow-model`, `crates/harflow-openapi`, `crates/harflow-project`, `crates/harflow-cli`
  - `schemas/api-model.schema.json`, `packages/shared-types/src/api-model.ts`
  - `fixtures/har-valid/ecommerce-mixed-traffic.har.json`, `benchmarks/results/phase2-baseline.json`
  - `docs/algorithms/README.md`, `docs/benchmarks/README.md`, `CHANGELOG.md`, `.agent/TASKS.md`, `.agent/PROJECT_STATE.md`, `.agent/SESSION_LOG.md`
- **Verified Functionality:**
  - 13-category classifier + CORS preflight detection + logical filter/exclude/restore (`filter_sessions`, `preview_cleaning`, `exclude_domain`, `include_domain`, `exclude_request`, `restore_request`).
  - Two-pass endpoint clustering (`discover_endpoints_with_overrides`) with sibling slugs keyed by preceding segment, conservative static small-digit version preservation (`/v1/`, `/api/2/`), prefixed IDs, singularized params & priority pagination (`Cursor > PageNumber > OffsetLimit`).
  - Recursive multi-observation schema inference (`infer_schema_from_samples`, `infer_endpoint_schemas`, `diff_schemas`) distinguishing absent vs `null` (`nullable`) vs optional, empty array `unknown`, integer+number widening, conservative enums, unions, and nested objects.
  - OpenAPI 3.1 `parameters` emission, `harflow clean` & `harflow schemas` CLI subcommands, `AppCommand::{CleanerPreview, CleanerUpdate}`, and deterministic mixed-traffic golden suite (`ecommerce-mixed-traffic.har.json`).
- **Tests & Checks Executed:**
  - `cargo fmt --all -- --check` -> exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings` -> exit `0`
  - `cargo test --workspace` -> exit `0` (`44/44` Rust workspace tests passed across crates, `cli_smoke`, `property_invariants`, `redaction_fixture`, `phase2_intelligence_golden`, `repo_secret_scan`)
  - `cargo run --release -p harflow-project --example phase1_bench -- --out benchmarks/results/phase2-baseline.json`:
    - `1,000 requests` (5 runs): `p50 = 201.20 ms`, `p95 = 226.51 ms` (budget `< 1,000 ms`)
    - `10,000 requests` (5 runs): `p50 = 1,981.43 ms`, `p95 = 2,036.57 ms` (budget `< 5,000 ms`)
  - `pnpm lint` -> exit `0`
  - `pnpm typecheck` -> exit `0`
  - `pnpm test` -> exit `0` (`5/5` Vitest tests across 4 files)
  - `pnpm build` -> exit `0`
- **Known Limitations:**
  - 50,000-request stress suite & RSS profiling remain scheduled for Phase 3/8.
  - GitHub Actions cloud runners on `ProstoAndriuha/harflow` are blocked by a remote GitHub account billing lock; all CI checks were verified locally.
  - Native Tauri 2 desktop bundling remains deferred to Phase 7 per `ADR-0001`.
- **Remote Sync Target:** `origin/main` (`https://github.com/ProstoAndriuha/harflow`).
- **Recommended Next Task:** `P3-01` — Value/cookie/header/path/query/body/pagination candidate extractor & timeline builder (`crates/harflow-dependencies`).

## CP-004 — Phase 3 (Dependency Engine & Session Intelligence)

- **Timestamp:** 2026-11-18T04:28:00+02:00
- **Task IDs:** `P3-01`, `P3-02`, `P3-03`, `P3-04`, `P3-05`, `P3-06`
- **Baseline Commit SHA:** `8111785df60a1c3aa9665a77890e1ea34a9aaa78` (`8111785`)
- **Changed Modules:**
  - `crates/harflow-security`, `crates/harflow-dependencies`, `crates/harflow-graph`, `crates/harflow-sessions`, `crates/harflow-project`, `crates/harflow-cli`
  - `schemas/graph.schema.json`, `packages/shared-types/src/graph.ts`
  - `benchmarks/datasets/dependency-eval-primary.json`, `benchmarks/datasets/dependency-eval-holdout.json`, `benchmarks/results/phase3-dependency-eval.json`, `benchmarks/results/phase3-baseline.json`
  - `docs/algorithms/README.md`, `docs/benchmarks/README.md`, `CHANGELOG.md`, `.agent/{BUGS,TASKS,PROJECT_STATE,SESSION_LOG}.md`
- **Verified Functionality:**
  - Credential-payload redacted fingerprint correlation (`parse_redacted_marker`, `fingerprint_secret`) uniting JSON token producers (`access_token`) with `Authorization: Bearer ...` headers cleanly without secret exposure.
  - Strictly isolated chronological `SessionTimeline`, 8-location producer/consumer extractors, linear $O(N)$ forward hash index detector supporting `Identity`, `PrefixSuffix`, `UrlEncoding`, `Base64`, and `JsonExtract`, pre-existing client & weak-scalar exclusion filters (`BUG-001` fixed), and calibrated $C = 0.30V + 0.20T + 0.20U + 0.20R + 0.10S$ scoring with cross-session corroboration/contradiction adjustment.
  - All 5 `GraphViewModel` perspectives (`build_graph`) plus request-level contradiction peeling (`analyze_graph_cycles`) separating benign pagination loops from chronological cycles.
  - Session intelligence (`Bearer`, `CookieSession`, `Csrf`, `ApiKey`, `OauthLike`, custom signature hooks, token rotation tracking, expiration signals, strict `auto_refresh_eligible`) and Multi-HAR session comparison (`VariabilityKind`, corroborated dependencies, schema drift).
  - Workspace workflow synthesis, manual override retention across `analyze()`, and CLI subcommands `harflow dependencies`, `harflow sessions`, and `harflow graph --kind`.
- **Tests & Checks Executed:**
  - `cargo fmt --all -- --check` -> exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings` -> exit `0`
  - `cargo test --workspace` -> exit `0` (`54/54` Rust tests passed across all 18 crates, `cli_smoke`, `precision_recall_eval`, `property_invariants`, `redaction_fixture`, `phase2_intelligence_golden`, `repo_secret_scan`)
  - `cargo run --release -p harflow-dependencies --example eval_bench -- --out benchmarks/results/phase3-dependency-eval.json`:
    - Primary (`29` ground-truth edges): `confirmedPrecision = 1.0`, `directRecall = 1.0`, `f1 = 1.0`, `unEvidencedConfirmed = 0`
    - Holdout (`10` ground-truth edges): `confirmedPrecision = 1.0`, `directRecall = 1.0`, `f1 = 1.0`, `unEvidencedConfirmed = 0`
  - `cargo run --release -p harflow-project --example phase1_bench -- --out benchmarks/results/phase3-baseline.json`:
    - `1,000 requests` (5 runs): `p50 = 169.67 ms`, `p95 = 198.45 ms` (budget `< 1,000 ms`)
    - `10,000 requests` (5 runs): `p50 = 1,650.61 ms`, `p95 = 2,309.88 ms` (budget `< 5,000 ms`)
  - `pnpm lint`, `pnpm typecheck`, `pnpm test` (`5/5` Vitest tests across 4 files), `pnpm build` -> all exit `0`
- **Known Limitations:**
  - 50,000-request stress suite & peak RSS profiling remain scheduled for later hardening/Phase 8.
  - GitHub Actions cloud runners on `ProstoAndriuha/harflow` remain gated by a remote GitHub account billing lock; all CI checks were verified locally.
  - Native Tauri 2 desktop bundling remains deferred to Phase 7 per `ADR-0001`.
- **Remote Sync Target:** `origin/main` (`https://github.com/ProstoAndriuha/harflow`).
- **Recommended Next Task:** `P4-01` — Application state store, undo/redo history stack & `InMemoryApplicationAdapter` parity with Phase 2/3 cleaner, schemas, graph views & session intelligence (`apps/web`, `packages/shared-types`).

## CP-005 — Phase 4 (Professional UI)

- **Timestamp:** 2026-11-18T05:02:00+02:00
- **Task IDs:** `P4-01`, `P4-02`, `P4-03`, `P4-04`, `P4-05`, `P4-06`
- **Baseline Commit SHA:** `e4bf2f1a2fca4c4c02233375855fb11059c506a4` (`e4bf2f1`)
- **Changed Modules:**
  - `packages/shared-types/src/{intelligence,project,commands,index}.ts`, `packages/shared-types/src/__tests__/commands-parity.test.ts`
  - `packages/ui/src/{VirtualTable,DependencyGraphCanvas,index}.ts*`, `packages/ui/src/__tests__/VirtualTable.test.tsx`
  - `apps/web/src/features/{harImport,intelligenceEngine,graphBuilder}.ts`
  - `apps/web/src/stores/{historyStack,projectStore}.ts`, `apps/web/src/hooks/useHarflowStore.ts`, `apps/web/src/services/applicationAdapter.ts`
  - `apps/web/src/components/{SmartCleanerBar,RequestInspector,SchemaTreeView,CommandPalette,HarDropzone,TopBar}.tsx`
  - `apps/web/src/pages/{DashboardPage,TrafficExplorerPage,EndpointsSchemasPage,DependencyGraphPage,SessionsComparisonPage,SettingsPage}.tsx`
  - `apps/web/src/i18n/{en,ru}.ts`, `apps/web/src/styles/theme.css`, `apps/web/src/app/App.tsx`
  - `apps/web/src/__tests__/{storeAndAdapter.test.ts,TrafficExplorer.test.tsx,DependencyGraphStudio.test.tsx,EndpointsAndSessions.test.tsx,Phase4AccessibilityAndUx.test.tsx}`
  - Docs & tracking: `docs/user-guide/README.md`, `CHANGELOG.md`, `.agent/{TASKS,PROJECT_STATE,SESSION_LOG}.md`
- **Verified Functionality:**
  - Phase 2/3 client-side analytical parity in `InMemoryApplicationAdapter` (13-category Smart Cleaner with custom rules/preview/soft-exclude/restore, endpoint clustering, recursive schema inference, chronological dependency detection with override retention, session lifecycle & multi-HAR comparison, all 5 graph perspectives, SVG/JSON/OpenAPI export with secret-leakage guard) while preserving the exact 16-command Tauri desktop contract (`apps/desktop` bridge test passing).
  - Bounded Undo/Redo history stack wired to dependency confirm/reject/mapping edits, Smart Cleaner updates, and endpoint template overrides (toolbar buttons + `Ctrl+Z`/`Ctrl+Y`/`Ctrl+Shift+Z` outside text inputs).
  - Window-virtualized `VirtualTable` (`10,000` rows rendered with `< 40` DOM rows), multi-filter Traffic Explorer, Smart Cleaner bar, and accessible 8-tab `RequestInspector` (`Overview`, `Headers`, `Query`, `Cookies`, `Body`, `Response`, `Timing`, `Security`).
  - Interactive `DependencyGraphCanvas` + 3-pane `DependencyGraphPage` (5 perspectives, zoom/pan/fit/reset, path highlight, cycle indicator, non-color status badges, evidence/mapping inspector, SVG/JSON export).
  - `EndpointsSchemasPage` (template overrides, pagination/status distributions, recursive `SchemaTreeView` with `required`/`optional`/`nullable`/`enum`/`union` & TypeScript/Pydantic previews) and `SessionsComparisonPage` (M08 redacted token rotations & `401`/`403` expiration signals, M09 parameter variability & schema drift).
  - `CommandPalette` (`Ctrl+K` / `Cmd+K`), `Alt+1`..`Alt+6` shortcuts, multi-file `.har`/`.har.gz` `HarDropzone` via Web `DecompressionStream` with decompression-bomb byte cap, 100% recursive EN/RU dictionary parity, skip-to-content link, ARIA landmarks, and Dark/Light themes.
- **Tests & Checks Executed:**
  - `pnpm install --frozen-lockfile` -> exit `0`
  - `pnpm lint` (`eslint .`) -> exit `0`
  - `pnpm -r typecheck` (`shared-types`, `desktop`, `ui`, `web`) -> exit `0`
  - `pnpm -r test` -> exit `0` (`18/18` Vitest tests passed across `11` test files: `shared-types` `4/4`, `desktop` `1/1`, `ui` `2/2`, `web` `11/11`)
  - `pnpm build` -> exit `0` (`dist/index.html` `0.42 kB`, `index-Dp_dPJto.css` `3.89 kB`, `index-D4FW6gdq.js` `375.43 kB` / gzip `111.24 kB`)
  - `cargo fmt --all -- --check` -> exit `0`
  - `cargo clippy --workspace --all-targets -- -D warnings` -> exit `0`
  - `cargo test --workspace` -> exit `0` (`54/54` Rust workspace tests passed across all 18 crates, `cli_smoke`, `precision_recall_eval`, `phase2_intelligence_golden`, `property_invariants`, `redaction_fixture`, `repo_secret_scan`)
- **Known Limitations:**
  - Web SDK Studio & real Rust SDK ZIP generation (`harflow-generator`, `harflow-openapi`) remain scheduled for Phase 5 (`P5-01`..`P5-06`).
  - Native Tauri 2 desktop bundling (`apps/desktop`) remains deferred to Phase 7 per `ADR-0001`.
  - GitHub Actions cloud runners on `ProstoAndriuha/harflow` remain gated by a remote GitHub account billing lock; all CI gates were verified locally.
- **Remote Sync Target:** `origin/main` (`https://github.com/ProstoAndriuha/harflow`).
- **Recommended Next Task:** `P5-01` — OpenAPI 3.1 generator (`paths`, `parameters`, `requestBody`, `responses`, `$ref` schemas, `securitySchemes`, diagnostics) (`crates/harflow-openapi`).

## Issue #3 — Header redaction regression coverage

- Timestamp: 2026-12-06T22:22:10.708470+00:00
- Task: upstream issue #3; DONE after local verification.
- Changed module: harflow-normalizer integration tests; task/project tracking.
- Verified: four mixed-case sensitive headers on both request/response paths, no raw synthetic secrets in serialized output, header-derived cookies, preserved benign header/cookie attributes and memory/stream parity. Existing production sanitizer unchanged.
- Checks: cargo fmt --all -- --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace (60 passed); cargo test -p harflow-security --all-targets; pnpm lint; pnpm typecheck; pnpm test (19 passed); pnpm build.
- Mutation: deliberate X-API-Key sanitizer bypass failed the new test; restored normalizer suite passed. Independent review: no findings.
- Known limitation: hosted checks not yet run on the PR; no claim about upstream billing state.
- Commit/remote sync: pending fork push and upstream PR; no push to upstream main.
- Next task: maintainer review of issue #3 coverage; existing Phase 5 roadmap remains unchanged.


---

## Checkpoint `CP-006` — Phase 5: SDK & OpenAPI 3.1 Generators (`v0.2.0`)

- **Timestamp:** `2026-12-12T23:47:00+02:00`
- **Tasks Completed:** `P5-01`, `P5-02`, `P5-03`, `P5-04`, `P5-05`, `P5-06`
- **Changed Modules:** `crates/harflow-openapi`, `crates/harflow-generator`, `crates/harflow-report`, `crates/harflow-cli`, `packages/shared-types`, `apps/web`
- **Verified Functionality:**
  - OpenAPI 3.1.0 JSON & YAML generation with `$ref` schemas, `securitySchemes`, and diagnostics.
  - Python async SDK (`httpx` + Pydantic v2) verified with `ruff check .`, `mypy harflow_sdk`, and `pytest` (`3/3` passed).
  - TypeScript async SDK (`fetch` + `AbortSignal` + retries/timeout) verified with `tsc --noEmit`, `tsc`, and `node --experimental-strip-types --test` (`2/2` passed).
  - Export Manager pure-Rust Deflate ZIP bundler + HTML report + Graph SVG + mandatory final secret-leakage gate.
  - Web SDK & Export Studio (`SdkStudioPage`) with EN/RU i18n parity and Vitest coverage.
  - 100-endpoint Python + TypeScript SDK generation benchmark (`phase5_bench`) well under `< 2s` budget.
- **Recommended Next Task:** `P6-01` (Mock Replay server & Validation Center).

## Issue #2 — Malformed HAR entry handling

- Timestamp: 2027-01-01 UTC.
- Task: P1-01, upstream issue #2 (IN_REVIEW).
- Changed modules: `harflow-har` validation and regression fixtures; existing workspace chrono dependency; CLI user guide, changelog and scoped task records.
- Reproduction: the original CLI accepted a non-empty invalid timestamp with zero skips even under `--strict`. The fixed CLI reports one skipped entry and strict exit code 3. Empty arrays and supported partial entries remain importable.
- Local verification: two regression tests failed on the unfixed parser; 8/8 parser tests and 108/108 workspace tests passed after the fix. Rust format, clippy, CLI integration (14 tests), repository hygiene gate and release build passed with Rust 1.100.0. Node 22.24.0 and pnpm 11.8.0 frozen install, lint, typecheck, 20 tests and build passed.
- Release benchmark (five runs): 1,000 requests p95 33.16 ms, 10,000 requests p95 669.69 ms; doctor startup < 2 ms in five runs.
- Local limitations: Linux only; hosted CI, platform matrix and maintainer review remain pending. Build resource settings disable incremental compilation and debug symbols, without changing tests or features.
- Base: `7e63862b8999d7a60ec88ac5446ae6cb3e9275e6`; no remote sync or push to upstream.
- Next task: maintainer review of issue #2; existing roadmap unchanged.
