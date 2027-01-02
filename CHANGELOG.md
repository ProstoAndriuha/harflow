# Changelog

All notable changes to HARFlow are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Active Browser Auto-Explorer (`harflow capture <url> --explore`, issue #20), backed by a new std-only `harflow-capture` crate:
  - Attaches to a running Chrome via `--cdp-url http://127.0.0.1:9222` (preserving the user's login/cookies) or launches a local headless/headed Chromium (`--browser-path` / `$HARFLOW_BROWSER_PATH`).
  - BFS exploration of same-origin links (`--same-origin`, default true) plus in-page clicks on buttons, `[role=tab]`, `[role=menuitem]`, dropdowns and pagination controls, bounded by `--max-clicks` and `--max-depth`, with a denylist for destructive controls (logout/delete/buy/submit payment/...) unless `--allow-destructive` is passed.
  - Captures HTTP requests/responses and WebSocket frames into the project through the standard redacting import pipeline; WS payloads are redacted in the collector and again on normalization. Page settling uses a DOM+network quiet-window heuristic (`--quiet-window-ms`, `--settle-timeout-ms`) instead of `networkidle`, so streaming pages cannot hang capture.
  - HAR 1.2 `_webSocketMessages` entries (`harflow-har`) are preserved through normalization into project storage (`harflow-normalizer`).
  - Bare `token` keys are now treated as sensitive by `harflow-security` (allowlisted pagination tokens such as `page_token` remain preserved).

### Fixed

- HAR import now skips entries with non-empty invalid timestamps and reports them through the existing skipped-entry diagnostics (issue #2). Missing timestamps and empty response content remain supported.

## [0.2.0] - 2026-12-12

### Added

- Phase 5 (SDK & OpenAPI 3.1 Generators + Export Manager):
  - Full OpenAPI 3.1.0 generator (`harflow-openapi`) emitting `servers`, `tags`, `paths`, `parameters`, `$ref` `requestBody`/`responses`, recursive `components.schemas` (nullable type arrays, `anyOf`, `enum`, nested objects/arrays), `components.securitySchemes`, missing-info diagnostics, and deterministic JSON + YAML rendering with mandatory secret scanning.
  - Typed Python async SDK generator (`harflow-generator`, `SdkTarget::PythonHttpx`) emitting `pyproject.toml`, `README.md`, `harflow_sdk/{__init__,auth,errors,models,pagination,client}.py`, and `tests/test_client.py` (`httpx.AsyncClient` + Pydantic v2 + retries + cursor/page/offset pagination + runtime-only `AuthProvider`). Verified with `ruff`, `mypy`, and `pytest`.
  - Typed TypeScript async SDK generator (`harflow-generator`, `SdkTarget::TypeScriptFetch`) emitting `package.json`, `tsconfig.json`, `README.md`, `src/{index,auth,errors,models,client}.ts`, and `tests/client.test.ts` (zero runtime dependencies, native `fetch`, `AbortSignal`, configurable timeout & retries). Verified with `tsc --noEmit` and `node --test`.
  - Export Manager (`harflow-report` + `harflow-cli`) with pure-Rust Deflate PKZIP bundler, HTML report, standalone Graph SVG, OpenAPI YAML/JSON, SDK ZIPs, and full Project Bundle ZIP — all gated by a mandatory final secret-leakage scan (`ExitCode::SecurityViolation`).
  - Web SDK & Export Studio (`apps/web`, `SdkStudioPage.tsx`) wired into `sdk.preview`, `sdk.generate`, and `export.create` with live file tree preview, EN/RU localization, and `Alt+6` shortcut.
  - 100-endpoint Python + TypeScript SDK generation benchmark (`phase5_bench`) verifying `< 2s` budget.

### Fixed

- Real-world multi-site verification fixes (`DummyJSON`, `Hacker News`, `PokéAPI`):
  - `BUG-002`: Replaced unguarded UTF-8 `&str` byte-index slicing in `harflow-security::split_auth_scheme` and `harflow-dependencies::strip_auth_or_token_prefix` with char-boundary-safe `.get(..prefix.len())`.
  - `BUG-003`: Added `.json`/`.xml` format-suffix preservation and parameter extraction across `harflow-endpoints`, `harflow-dependencies`, and `apps/web`.
  - `BUG-004`: Added camelCase credential/OAuth key normalization (`accessToken`, `refreshToken`, etc.) in `harflow-security`, `harflow-sessions`, and `apps/web`, plus `skip` parameter recognition for `offset_limit` pagination.
  - `BUG-005`: Added guarded terminal resource slug clustering (`/api/v2/pokemon/{pokemon_id}`), `species`/`series` singularization preservation, and hypermedia `http(s)://` JSON URL trailing-segment extraction.

### Added

- Phase 4 (Professional UI):
  - Client-side Phase 2/3 analytical parity in `InMemoryApplicationAdapter` (`harImport`, `intelligenceEngine`, `graphBuilder`), bounded Undo/Redo history stack (`historyStack.ts`), and expanded typed `shared-types` preserving the 16-command Tauri desktop contract.
  - Windowed `VirtualTable` (`@harflow/ui`) handling 10k+ entries smoothly, paired with `TrafficExplorerPage`, `SmartCleanerBar` (13-category toggles, custom rules, preview diff, soft exclude/restore), and 8-tab `RequestInspector` (`Overview`, `Headers`, `Query`, `Cookies`, `Body`, `Response`, `Timing`, `Security`).
  - Interactive `DependencyGraphCanvas` (`@harflow/ui`) and 3-pane `DependencyGraphPage` supporting all 5 SRS M10 perspectives, zoom/pan/fit/reset, path highlighting, cycle indicators, non-color status badges, evidence/mapping editing with Undo/Redo, and SVG/JSON export.
  - `EndpointsSchemasPage` with recursive `SchemaTreeView` (`required`/`optional`, `nullable`, `union`, `enum`, TypeScript/Pydantic previews) & template overrides, plus `SessionsComparisonPage` (M08 token rotations & expiration signals, M09 parameter variability & schema drift).
  - Global `CommandPalette` (`Ctrl+K`), keyboard shortcuts (`Ctrl+Z`/`Ctrl+Y`/`Alt+1..6`), multi-file `.har`/`.har.gz` `HarDropzone` with local decompression-bomb limits, complete EN/RU localization, skip-to-content link, and Dark/Light accessibility polish.
- Phase 3 (Dependency Engine & Session Intelligence):
  - Credential-payload redacted fingerprint correlation (`parse_redacted_marker`, `fingerprint_secret` in `harflow-security`) matching JSON token fields (`access_token`) with `Authorization: Bearer ...` headers without persisting raw secrets.
  - Linear-time $O(N)$ Dependency Detection Engine (`harflow-dependencies`) with chronological per-session timelines, 8-location producer/consumer extraction, `Identity`/`PrefixSuffix`/`UrlEncoding`/`Base64`/`JsonExtract` matching, pre-existing client & weak-scalar exclusion filters, and calibrated $C = 0.30V + 0.20T + 0.20U + 0.20R + 0.10S$ confidence scoring.
  - Full 5-perspective `GraphViewModel` builder (`build_graph`) and cycle contradiction analyzer (`analyze_graph_cycles` in `harflow-graph`) distinguishing pagination self-loops from request-level contradictions, plus synced `schemas/graph.schema.json` and `@harflow/shared-types`.
  - Session Intelligence & Multi-HAR comparison (`harflow-sessions`) covering `Bearer`, `CookieSession`, `Csrf`, `ApiKey`, `OauthLike`, signature hooks, redacted token rotations, expiration signals, parameter variability (`Constant`/`SessionScoped`/`RequestVolatile`), and schema drift diffing.
  - Workspace workflow synthesis, manual override retention across re-analysis, CLI commands (`harflow dependencies`, `harflow sessions`, `harflow graph --kind`), curated primary & unseen holdout precision/recall/F1 suites (`confirmedPrecision = 1.0`, `directRecall = 1.0`, `f1 = 1.0`), and Phase 3 1k/10k release baseline (`benchmarks/results/phase3-baseline.json`).
- Phase 2 (Traffic Intelligence):
  - 13-category rule-based traffic classifier (`harflow-classifier`) with CORS `OPTIONS` preflight detection, `CleanerConfig` / `CustomCleanerRule` support, explainable rule reasons, logical session filtering (`filter_sessions`), and preview/exclusion/restore overrides.
  - Two-pass Endpoint Discovery engine (`harflow-endpoints`) with sibling-slug clustering keyed by preceding segment, static small-digit version preservation (`/v1/`, `/api/2/`), prefixed ID detection, singularized parameter naming, typed optional query inference, status distributions, and priority pagination detection (`Cursor > PageNumber > OffsetLimit`).
  - Recursive multi-observation JSON Schema inference (`harflow-schema`) distinguishing absent vs `null` vs optional fields, empty arrays (`unknown`), integer+number widening, conservative enums, union types, nested objects, and schema drift diffing (`diff_schemas`).
  - Workspace, OpenAPI 3.1, schema/shared-types, and CLI integration (`harflow clean`, `harflow schemas`, `CleanerPreview`, `CleanerUpdate`), plus synthetic mixed-traffic golden suite (`ecommerce-mixed-traffic.har.json`) and Phase 2 1k/10k release benchmark (`benchmarks/results/phase2-baseline.json`).
- Phase 1 (Import & Normalization):
  - Streaming HAR 1.2 and `.har.gz` parser (`harflow-har`) with `BoundedReader` size/nesting limits, gzip decompression-bomb protection, `_initiator` extraction, and partial-entry recovery.
  - Expanded credential sanitizer (`harflow-security`) covering `JWT`, `Basic`/`Digest`, `application/x-www-form-urlencoded`, and fingerprint-correlated `Cookie` / `Set-Cookie` redaction with non-secret pagination allowlists.
  - Full Traffic Normalizer (`harflow-normalizer`) tracking `FieldPresence` (`Missing`/`Null`/`Value`), request form parameters, base64-encoded JSON response decoding/sanitization, and separate `Content-Encoding` vs HAR encoding metadata.
  - Local SQLite 11-table project index (`harflow-project`) with `PRAGMA user_version` forward migrations, pre-migration backups (`harflow.sqlite.bak.v<N>`), `analysis_runs` history, and backward-compatible Phase 0 project backfill.
  - CLI (`harflow-cli`) streaming multi-HAR and `.har.gz` import, `--config` import limits, and `--strict` partial-entry rejection.
  - Deterministic property/fuzz-seed invariants (`harflow-normalizer`) and 1k/10k release benchmark suite (`phase1_bench`).
- Phase 0 (Foundation) monorepo scaffold, canonical specification (`SRS.md`), agent workflow governance (`AGENTS.md`, `.agent/*`), JSON Schemas (`schemas/*`), 18-crate pure-Rust workspace (`crates/*`), working `harflow` CLI, synthetic fixtures (`fixtures/*`), `packages/*`, working React + TypeScript web UI (`apps/web`), desktop scaffold (`apps/desktop`), and GitHub CI workflows.
