# ADR-0002: Active Browser Capture via a Std-Only CDP Client (`harflow-capture`)

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** HARFlow Engineering Team

## Context

Issue #20 asks for `harflow capture <url> --explore`: an opt-in mode that autonomously opens a site, clicks through links/tabs/buttons, and records all HTTP and WebSocket traffic into a sanitized project, optionally attaching to an already-running user browser over the Chrome DevTools Protocol (`--cdp-url http://127.0.0.1:9222`) so existing login state and cookies are reused.

Constraints from the SRS/architecture: the Rust core stays decoupled from UI/browser-automation frameworks, offline-by-default applies to analysis commands, and captured data must be secret-redacted before storage. The workspace currently has no async runtime, HTTP client, or WebSocket dependency.

## Decisions

1. **New `harflow-capture` crate, std-only transport**: CDP is spoken over a hand-rolled RFC 6455 WebSocket client and a minimal HTTP client on `std::net::TcpStream`. No tokio/reqwest/chromiumoxide dependency is added; the crate depends only on `harflow-core`, `harflow-har`, `harflow-security`, serde/serde_json, base64 and chrono (all already in the workspace lockfile).

2. **Two attachment modes**: `--cdp-url` resolves a page target from the DevTools HTTP endpoints (`/json/list`, falling back to `/json/new`) and attaches to the user's existing browser; otherwise a local Chromium binary (`--browser-path`, `$HARFLOW_BROWSER_PATH`, or PATH lookup) is launched headless by default (`--headed` to override) with a temporary profile and a free remote-debugging port. `wss://` CDP endpoints are rejected explicitly because the std-only transport has no TLS; the loopback HTTP endpoint is the supported path.

3. **Exploration is a pure, testable loop over a session trait**: `explore()` performs BFS over same-origin links (depth-bounded) and clicks non-link buttons, tabs, menuitems and pagination controls (total-budget-bounded), re-discovering the page after each click so controls revealed by tabs/dropdowns are reached. A token-based denylist (logout, delete, buy, checkout, purchase, submit/confirm payment, pay now, place/confirm order) skips destructive-looking controls unless `--allow-destructive` is passed. `--same-origin` defaults to true.

4. **Settle heuristic instead of `networkidle`**: after navigation or a click, polling compares a DOM fingerprint (`readyState`, document shape, body text length) with network activity; the page counts as settled once both have been quiet for `--quiet-window-ms`, and `--settle-timeout-ms` bounds the wait so streaming/long-polling pages cannot hang capture.

5. **Redaction before storage, in two layers**: WebSocket frame payloads are sanitized by the collector (structured JSON sanitization for text frames, fingerprinted marker for binary frames, query sanitization for WS URLs) and again by `harflow-normalizer` on ingest; HTTP entries flow through the existing `ProjectWorkspace::import_har_bytes` redaction pipeline. HAR 1.2 `_webSocketMessages` (new in `harflow-har`) survive normalization into SQLite project storage via a serde-defaulted `NormalizedEntry` field (backward compatible with existing projects). Bare `token` keys joined the `harflow-security` sensitive-key list (allowlisted pagination tokens remain preserved).

6. **`capture` is an explicit network opt-in**: unlike analysis commands, it contacts the target site by design (and ignores the `--offline` default), because the user supplied the URL.

## Consequences

- **Positive**: zero new heavyweight dependencies; the explorer logic is unit-tested against an in-memory fake site and end-to-end against a fake CDP server in `crates/harflow-cli/tests/capture.rs`; no browser needs to be installed to run the test suite.
- **Negative / Trade-off**: `wss://` CDP endpoints and browser-level (flatten-mode) targets are unsupported; the standalone launcher is Unix/Windows PATH-based and was verified against a fake CDP implementation, not a real Chromium binary in CI. Real-browser verification should be added where Chromium is available.
