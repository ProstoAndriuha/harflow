//! Opt-in active browser capture for HARFlow (`harflow capture <url> --explore`).
//!
//! Attaches to a Chromium browser over the Chrome DevTools Protocol (CDP) —
//! either launched locally (headless by default) or an already-running user
//! browser via `--cdp-url` (preserving the user's login/cookies) — then
//! walks same-origin links and clicks tabs/buttons within explicit budgets,
//! collecting HTTP traffic and WebSocket frames into a HAR 1.2 document.
//!
//! The CDP/WebSocket transport is implemented on `std::net` only: no async
//! runtime and no browser-automation dependency. Settling never waits for
//! `networkidle` (long-polling/streaming pages would hang forever); a page
//! is settled when the DOM fingerprint and network activity have both been
//! quiet for `quiet_window_ms`, bounded by `settle_timeout_ms`.
//!
//! WebSocket frame payloads are secret-redacted here, before any storage;
//! HTTP entries are redacted by the normal import pipeline (`harflow-project`).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use harflow_core::HarflowError;
use harflow_har::{
    HarContent, HarCookie, HarCreator, HarEntry, HarFile, HarLog, HarNameValue, HarPostData,
    HarRequest, HarResponse, HarWebSocketMessage,
};
use harflow_security::{
    sanitize_query_param, sanitize_ws_text_payload as redact_ws_text_payload, RedactedValue,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Budgets and guardrails for an exploration run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExploreConfig {
    /// Only follow/click same-origin links (default `true`).
    pub same_origin: bool,
    /// Total budget of link navigations plus button/tab clicks.
    pub max_clicks: usize,
    /// Maximum link-following depth from the start URL (0 = start page only).
    pub max_depth: usize,
    /// Allow clicking controls that look destructive (logout/delete/buy/...).
    pub allow_destructive: bool,
    /// Launch the standalone browser headless (ignored when `cdp_url` is set).
    pub headless: bool,
    /// Attach to an existing browser: `http://127.0.0.1:9222` or a `ws://` URL.
    pub cdp_url: Option<String>,
    /// Explicit Chromium binary (standalone mode; env `HARFLOW_BROWSER_PATH` otherwise).
    pub browser_path: Option<PathBuf>,
    /// Quiet window (ms) with no DOM/network activity that counts as settled.
    pub quiet_window_ms: u64,
    /// Hard cap (ms) on settle waiting per page; never hangs on `networkidle`.
    pub settle_timeout_ms: u64,
    /// BFS exploration (`--explore`) instead of a single page load.
    pub explore: bool,
}

impl Default for ExploreConfig {
    fn default() -> Self {
        Self {
            same_origin: true,
            max_clicks: 100,
            max_depth: 3,
            allow_destructive: false,
            headless: true,
            cdp_url: None,
            browser_path: None,
            quiet_window_ms: 750,
            settle_timeout_ms: 10_000,
            explore: true,
        }
    }
}

impl ExploreConfig {
    /// Validates budgets and that `start_url` is an http(s) URL.
    pub fn validate(&self, start_url: &str) -> Result<(), HarflowError> {
        if self.max_clicks == 0 {
            return Err(HarflowError::InvalidArgs(
                "max-clicks must be greater than zero".to_string(),
            ));
        }
        if self.max_depth > 10 {
            return Err(HarflowError::InvalidArgs(format!(
                "max-depth ({}) must be <= 10",
                self.max_depth
            )));
        }
        if self.quiet_window_ms == 0 {
            return Err(HarflowError::InvalidArgs(
                "quiet-window-ms must be greater than zero".to_string(),
            ));
        }
        if self.settle_timeout_ms == 0 {
            return Err(HarflowError::InvalidArgs(
                "settle-timeout-ms must be greater than zero".to_string(),
            ));
        }
        match parse_url(start_url) {
            Some(parsed) if parsed.scheme == "http" || parsed.scheme == "https" => Ok(()),
            _ => Err(HarflowError::InvalidArgs(format!(
                "capture URL '{start_url}' must be an http:// or https:// URL"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// URL handling (no `url` crate in this workspace; small deterministic parser)
// ---------------------------------------------------------------------------

/// Minimal parsed URL parts used for origin checks and href resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
}

impl ParsedUrl {
    /// Port with scheme defaults applied (http/ws 80, https/wss 443).
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(match self.scheme.as_str() {
            "https" | "wss" => 443,
            _ => 80,
        })
    }

    /// `scheme://host[:port]` for the URL.
    #[must_use]
    pub fn origin(&self) -> String {
        match self.port {
            Some(port) => format!("{}://{}:{port}", self.scheme, self.host),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }
}

/// Parses `scheme://host[:port][/path][?query][#fragment]`. Returns `None`
/// for relative references, missing hosts, or non-hierarchical schemes.
#[must_use]
pub fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    let without_fragment = rest.split('#').next().unwrap_or(rest);
    let (authority_path, query) = match without_fragment.split_once('?') {
        Some((before, q)) => (before, Some(q.to_string())),
        None => (without_fragment, None),
    };
    let (raw_authority, path) = match authority_path.find('/') {
        Some(idx) => (&authority_path[..idx], &authority_path[idx..]),
        None => (authority_path, "/"),
    };
    // Strip any userinfo from the authority only, never from the path.
    let authority = raw_authority
        .rsplit_once('@')
        .map_or(raw_authority, |(_, after)| after);
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal.
        let (v6, remainder) = stripped.split_once(']')?;
        let port = remainder
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        (format!("[{v6}]"), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port_num) => (h.to_string(), Some(port_num)),
                Err(_) => (authority.to_string(), None),
            },
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path: if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
        query,
    })
}

/// Removes the `#fragment` from a URL (page identity for BFS visited checks).
#[must_use]
pub fn strip_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or(url).trim().to_string()
}

/// True when both URLs share scheme, host, and effective port.
#[must_use]
pub fn is_same_origin(a: &str, b: &str) -> bool {
    match (parse_url(a), parse_url(b)) {
        (Some(x), Some(y)) => {
            x.scheme == y.scheme
                && x.host.eq_ignore_ascii_case(&y.host)
                && x.effective_port() == y.effective_port()
        }
        _ => false,
    }
}

fn normalize_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut normalized = format!("/{}", out.join("/"));
    if path.ends_with('/') && !normalized.ends_with('/') {
        normalized.push('/');
    }
    normalized
}

/// Resolves an `href` against `base`. Returns `None` for fragment-only,
/// `javascript:`/`mailto:`/`tel:`/`data:`/`blob:` and other non-navigable
/// references. Fragments are stripped from the result.
#[must_use]
pub fn resolve_url(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let lower = href.to_ascii_lowercase();
    for blocked in ["javascript:", "mailto:", "tel:", "data:", "blob:", "about:"] {
        if lower.starts_with(blocked) {
            return None;
        }
    }
    let href_clean = strip_fragment(href);
    let base_parsed = parse_url(base)?;
    if href_clean.contains("://") {
        let parsed = parse_url(&href_clean)?;
        if !matches!(parsed.scheme.as_str(), "http" | "https" | "ws" | "wss") {
            return None;
        }
        return Some(href_clean);
    }
    if let Some(rest) = href_clean.strip_prefix("//") {
        return Some(format!("{}://{rest}", base_parsed.scheme));
    }
    if let Some(query) = href_clean.strip_prefix('?') {
        return Some(format!(
            "{}{base_path}?{query}",
            base_parsed.origin(),
            base_path = base_parsed.path
        ));
    }
    if href_clean.starts_with('/') {
        return Some(format!("{}{href_clean}", base_parsed.origin()));
    }
    // Relative to the base directory.
    let dir = base_parsed
        .path
        .rsplit_once('/')
        .map_or("/", |(head, _)| head);
    let joined = if dir.is_empty() {
        format!("/{href_clean}")
    } else {
        format!("{dir}/{href_clean}")
    };
    Some(format!(
        "{}{}",
        base_parsed.origin(),
        normalize_path(&joined)
    ))
}

// ---------------------------------------------------------------------------
// Destructive-action denylist
// ---------------------------------------------------------------------------

const DESTRUCTIVE_TERMS: &[&str] = &[
    "logout",
    "log out",
    "sign out",
    "signout",
    "delete",
    "buy",
    "checkout",
    "purchase",
    "place order",
    "confirm order",
    "submit payment",
    "confirm payment",
    "pay now",
];

fn contains_token(haystack: &str, token: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let before_ok = idx == 0 || !haystack.as_bytes()[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + token.len();
        let after_ok =
            after_idx >= haystack.len() || !haystack.as_bytes()[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Returns the matched denylist term when a control label or target URL looks
/// destructive (logout/delete/buy/submit payment/...). Matching is
/// token-based so benign words like "buyer" do not match "buy".
#[must_use]
pub fn destructive_reason(label: &str, href: &str) -> Option<&'static str> {
    let haystack = format!("{label} {href}").to_ascii_lowercase();
    DESTRUCTIVE_TERMS
        .iter()
        .find(|term| contains_token(&haystack, term))
        .copied()
}

// ---------------------------------------------------------------------------
// DOM discovery model + classification
// ---------------------------------------------------------------------------

/// One interactive element reported by the in-page discovery script
/// (or by the static HTML extractor used as a fallback/test double).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredElement {
    /// Index among discovered candidates on the page (click target key).
    #[serde(default)]
    pub index: usize,
    /// `link` | `button` | `tab` | `menuitem` | `pagination` | `interactive`.
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub href: Option<String>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub aria_label: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub visible: bool,
}

impl DiscoveredElement {
    /// Human label used for denylist matching and click signatures.
    #[must_use]
    pub fn label(&self) -> String {
        let text = self.text.trim();
        if !text.is_empty() {
            return text.to_string();
        }
        self.aria_label.trim().to_string()
    }
}

/// Whether a classified action navigates (link) or clicks in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClickActionKind {
    Link,
    Click,
}

/// A single safe action the explorer may perform on a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClickAction {
    pub kind: ClickActionKind,
    /// Resolved target URL for `Link` actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    pub text: String,
    /// Discovery index of the source element on its page.
    pub element_index: usize,
}

impl ClickAction {
    /// Stable per-page signature used to avoid clicking the same control twice.
    #[must_use]
    pub fn signature(&self) -> String {
        match self.kind {
            ClickActionKind::Link => format!("link:{}", self.href.clone().unwrap_or_default()),
            ClickActionKind::Click => {
                format!("click:{}", self.text.trim().to_ascii_lowercase())
            }
        }
    }
}

fn is_click_kind(el: &DiscoveredElement) -> bool {
    let kind = el.kind.to_ascii_lowercase();
    let role = el.role.to_ascii_lowercase();
    matches!(
        kind.as_str(),
        "button" | "tab" | "menuitem" | "pagination" | "interactive"
    ) || el.tag.eq_ignore_ascii_case("button")
        || matches!(role.as_str(), "tab" | "menuitem" | "button")
}

/// Classifies discovered elements into safe actions for `page_url`:
/// same-origin (when configured) links plus non-link buttons/tabs/menuitems/
/// pagination controls, minus disabled/invisible elements and destructive
/// controls (unless `allow_destructive`). Links are de-duplicated.
#[must_use]
pub fn classify_actions(
    page_url: &str,
    elements: &[DiscoveredElement],
    config: &ExploreConfig,
) -> Vec<ClickAction> {
    let mut actions = Vec::new();
    let mut seen_links: BTreeSet<String> = BTreeSet::new();
    for el in elements {
        if el.disabled || !el.visible {
            continue;
        }
        let label = el.label();
        let is_anchor = el.tag.eq_ignore_ascii_case("a");
        if is_anchor {
            let Some(raw_href) = el.href.as_deref() else {
                continue;
            };
            let Some(resolved) = resolve_url(page_url, raw_href) else {
                continue;
            };
            if config.same_origin && !is_same_origin(page_url, &resolved) {
                continue;
            }
            if !config.allow_destructive && element_destructive_reason(el, &resolved).is_some() {
                continue;
            }
            if !seen_links.insert(resolved.clone()) {
                continue;
            }
            actions.push(ClickAction {
                kind: ClickActionKind::Link,
                href: Some(resolved),
                text: label,
                element_index: el.index,
            });
        } else if is_click_kind(el) {
            if !config.allow_destructive && element_destructive_reason(el, "").is_some() {
                continue;
            }
            actions.push(ClickAction {
                kind: ClickActionKind::Click,
                href: None,
                text: label,
                element_index: el.index,
            });
        }
    }
    actions
}

/// Checks the destructive denylist against both visible text and `aria_label`
/// (plus the resolved target URL when present) so controls like
/// `<button aria-label="Delete">×</button>` cannot bypass the guard.
fn element_destructive_reason(el: &DiscoveredElement, href: &str) -> Option<&'static str> {
    destructive_reason(&el.text, href).or_else(|| destructive_reason(&el.aria_label, ""))
}

/// Counts visible, enabled controls skipped purely because of the denylist.
#[must_use]
pub fn count_destructive_skipped(elements: &[DiscoveredElement], config: &ExploreConfig) -> usize {
    if config.allow_destructive {
        return 0;
    }
    elements
        .iter()
        .filter(|el| !el.disabled && el.visible)
        .filter(|el| element_destructive_reason(el, el.href.as_deref().unwrap_or("")).is_some())
        .count()
}

// ---------------------------------------------------------------------------
// Static HTML extraction (fallback + unit-testable discovery logic)
// ---------------------------------------------------------------------------

fn parse_attrs(attr_text: &str) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    let bytes = attr_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = attr_text[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = attr_text[value_start..i].to_string();
                i += 1;
            } else {
                let value_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = attr_text[value_start..i].to_string();
            }
        }
        if !name.is_empty() {
            attrs.insert(name, value);
        }
    }
    attrs
}

fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extracts interactive elements from raw HTML without a browser: anchors,
/// buttons, `role=tab`/`menuitem` controls, and pagination hints
/// (`rel=next`, aria-labels mentioning next/previous/page). This mirrors the
/// in-page CDP discovery script and is used as a fallback and for tests.
#[must_use]
pub fn extract_elements_from_html(html: &str) -> Vec<DiscoveredElement> {
    let mut elements = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let tag_start = i + 1;
        if tag_start >= bytes.len() || !bytes[tag_start].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let mut j = tag_start;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
            j += 1;
        }
        let tag = html[tag_start..j].to_ascii_lowercase();
        // Find end of the opening tag, respecting quoted attribute values.
        let mut k = j;
        let mut quote: Option<u8> = None;
        while k < bytes.len() {
            match quote {
                Some(q) if bytes[k] == q => quote = None,
                Some(_) => {}
                None if bytes[k] == b'"' || bytes[k] == b'\'' => quote = Some(bytes[k]),
                None if bytes[k] == b'>' => break,
                None => {}
            }
            k += 1;
        }
        if k >= bytes.len() {
            break;
        }
        let attrs = parse_attrs(&html[j..k]);
        let role = attrs.get("role").cloned().unwrap_or_default();
        let aria_label = attrs.get("aria-label").cloned().unwrap_or_default();
        let rel = attrs.get("rel").cloned().unwrap_or_default();
        let class = attrs.get("class").cloned().unwrap_or_default();
        let label_lower = aria_label.to_ascii_lowercase();
        let is_pagination = rel.to_ascii_lowercase().contains("next")
            || label_lower.contains("next")
            || label_lower.contains("previous")
            || class.to_ascii_lowercase().contains("pagination");
        let kind = if tag == "a" && attrs.contains_key("href") {
            if is_pagination {
                "pagination"
            } else {
                "link"
            }
        } else if tag == "button" {
            "button"
        } else if role == "tab" {
            "tab"
        } else if role == "menuitem" {
            "menuitem"
        } else if is_pagination {
            "pagination"
        } else {
            i = k + 1;
            continue;
        };
        // Inner text up to the matching close tag (best effort).
        let inner_start = k + 1;
        let close_pat = format!("</{tag}");
        let inner_end = html[inner_start..]
            .to_ascii_lowercase()
            .find(&close_pat)
            .map_or(html.len(), |rel_idx| inner_start + rel_idx);
        let text: String = strip_tags(&html[inner_start..inner_end])
            .chars()
            .take(120)
            .collect();
        let index = elements.len();
        elements.push(DiscoveredElement {
            index,
            kind: kind.to_string(),
            tag: tag.clone(),
            href: attrs.get("href").cloned(),
            text,
            aria_label,
            role,
            disabled: attrs.contains_key("disabled")
                || attrs.get("aria-disabled").is_some_and(|v| v == "true"),
            visible: true,
        });
        i = k + 1;
    }
    elements
}

// ---------------------------------------------------------------------------
// DOM-settle + quiet-window heuristic (never waits for `networkidle`)
// ---------------------------------------------------------------------------

/// Tracks DOM/network activity and reports when both have been quiet for the
/// configured window — or when the overall settle timeout elapses, in which
/// case the caller proceeds instead of hanging on streaming pages.
#[derive(Debug, Clone)]
pub struct SettleTracker {
    quiet_window_ms: u64,
    timeout_ms: u64,
    started_ms: u64,
    last_activity_ms: u64,
    last_fingerprint: Option<String>,
    saw_ready: bool,
    activity_seen: bool,
}

impl SettleTracker {
    /// Creates a tracker whose clock starts at `now_ms` (monotonic, own unit).
    #[must_use]
    pub fn new(quiet_window_ms: u64, timeout_ms: u64, now_ms: u64) -> Self {
        Self {
            quiet_window_ms,
            timeout_ms,
            started_ms: now_ms,
            last_activity_ms: now_ms,
            last_fingerprint: None,
            saw_ready: false,
            activity_seen: false,
        }
    }

    /// Records one poll sample. A changed DOM fingerprint or any network
    /// activity resets the quiet window.
    pub fn observe(&mut self, now_ms: u64, fingerprint: &str, ready: bool, network_active: bool) {
        if ready {
            self.saw_ready = true;
        }
        let changed = self.last_fingerprint.as_deref() != Some(fingerprint);
        if changed || network_active {
            self.last_activity_ms = now_ms;
            self.activity_seen = true;
        }
        self.last_fingerprint = Some(fingerprint.to_string());
    }

    /// True once the document reported ready and DOM+network stayed quiet
    /// for the full quiet window.
    #[must_use]
    pub fn is_settled(&self, now_ms: u64) -> bool {
        self.saw_ready && now_ms.saturating_sub(self.last_activity_ms) >= self.quiet_window_ms
    }

    /// True when the hard settle cap elapsed without settling.
    #[must_use]
    pub fn is_timed_out(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.started_ms) >= self.timeout_ms
    }

    /// Whether any DOM/network activity was ever observed.
    #[must_use]
    pub const fn activity_seen(&self) -> bool {
        self.activity_seen
    }
}

/// Outcome of one settle wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleOutcome {
    pub settled: bool,
    pub timed_out: bool,
    pub waited_ms: u64,
}

/// Polls `poll` (returns `(fingerprint, ready, network_active)`) until the
/// quiet-window heuristic settles or the settle timeout elapses.
pub fn wait_for_settle<F>(
    config: &ExploreConfig,
    mut poll: F,
) -> Result<SettleOutcome, HarflowError>
where
    F: FnMut() -> Result<(String, bool, bool), HarflowError>,
{
    let start = Instant::now();
    let mut tracker = SettleTracker::new(config.quiet_window_ms, config.settle_timeout_ms, 0);
    loop {
        let (fingerprint, ready, network_active) = poll()?;
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracker.observe(now_ms, &fingerprint, ready, network_active);
        if tracker.is_settled(now_ms) {
            return Ok(SettleOutcome {
                settled: true,
                timed_out: false,
                waited_ms: now_ms,
            });
        }
        if tracker.is_timed_out(now_ms) {
            return Ok(SettleOutcome {
                settled: false,
                timed_out: true,
                waited_ms: now_ms,
            });
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// Explorer (BFS over links + in-page clicks, budget-bounded)
// ---------------------------------------------------------------------------

/// Browser operations the explorer needs. Implemented by the CDP session and
/// by test doubles simulating a small site.
pub trait ExploreSession {
    /// Navigates the top-level page to `url`.
    fn navigate(&mut self, url: &str) -> Result<(), HarflowError>;
    /// Returns the interactive elements currently on the page.
    fn discover(&mut self) -> Result<Vec<DiscoveredElement>, HarflowError>;
    /// Performs `action`. Returns the resulting page URL when it navigated.
    fn click_element(&mut self, action: &ClickAction) -> Result<Option<String>, HarflowError>;
    /// Current page URL.
    fn current_url(&mut self) -> Result<String, HarflowError>;
    /// `(dom_fingerprint, document_ready, network_active_since_last_poll)`.
    fn poll_settle(&mut self) -> Result<(String, bool, bool), HarflowError>;
}

/// Summary of an exploration run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ExploreReport {
    pub pages_visited: Vec<String>,
    pub clicks_used: usize,
    pub destructive_skipped: usize,
    pub settle_timeouts: usize,
    pub links_enqueued: usize,
}

fn settle_session<S: ExploreSession>(
    session: &mut S,
    config: &ExploreConfig,
    report: &mut ExploreReport,
) -> Result<(), HarflowError> {
    let outcome = wait_for_settle(config, || session.poll_settle())?;
    if outcome.timed_out && !outcome.settled {
        report.settle_timeouts += 1;
    }
    Ok(())
}

/// BFS exploration: navigates same-origin links up to `max_depth`, clicks
/// non-link buttons/tabs/menuitems/pagination controls, and keeps total
/// clicks within `max_clicks`. Destructive-looking controls are skipped
/// unless explicitly allowed. Button clicks re-discover the page so controls
/// revealed by tabs/menus/dropdowns are reached within the same budget.
pub fn explore<S: ExploreSession>(
    session: &mut S,
    start_url: &str,
    config: &ExploreConfig,
) -> Result<ExploreReport, HarflowError> {
    config.validate(start_url)?;
    let start = strip_fragment(start_url);
    let mut report = ExploreReport::default();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    visited.insert(start.clone());
    queue.push_back((start.clone(), 0));

    while let Some((page_url, depth)) = queue.pop_front() {
        // Charge link navigations when actually performed rather than on
        // enqueue so queued links are never charged and then discarded.
        if depth > 0 {
            if report.clicks_used >= config.max_clicks {
                break;
            }
            report.clicks_used += 1;
        }
        session.navigate(&page_url)?;
        settle_session(session, config, &mut report)?;
        let settled_url = session
            .current_url()
            .ok()
            .map(|u| strip_fragment(&u))
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| page_url.clone());

        report.pages_visited.push(sanitize_url(&page_url));

        if config.same_origin && !is_same_origin(&start, &settled_url) {
            continue;
        }

        let mut clicked_signatures: BTreeSet<String> = BTreeSet::new();
        let mut elements = session.discover()?;
        report.destructive_skipped += count_destructive_skipped(&elements, config);
        let mut actions = classify_actions(&settled_url, &elements, config);

        loop {
            if report.clicks_used >= config.max_clicks {
                break;
            }
            let Some(action) = actions
                .iter()
                .find(|a| !clicked_signatures.contains(&a.signature()))
                .cloned()
            else {
                break;
            };
            clicked_signatures.insert(action.signature());
            match action.kind {
                ClickActionKind::Link => {
                    let Some(target) = action.href.clone() else {
                        continue;
                    };
                    if depth < config.max_depth && !visited.contains(&target) {
                        visited.insert(target.clone());
                        queue.push_back((target, depth + 1));
                        report.links_enqueued += 1;
                    }
                }
                ClickActionKind::Click => {
                    report.clicks_used += 1;
                    let navigated = session.click_element(&action)?;
                    settle_session(session, config, &mut report)?;

                    let nav_url = navigated
                        .as_deref()
                        .map(strip_fragment)
                        .filter(|u| !u.is_empty());
                    let cur_url = session
                        .current_url()
                        .ok()
                        .map(|u| strip_fragment(&u))
                        .filter(|u| !u.is_empty());

                    // Re-check same-origin against the settled URL before
                    // enqueueing or discovering controls on the destination.
                    if config.same_origin
                        && (cur_url
                            .as_deref()
                            .is_some_and(|u| !is_same_origin(&start, u))
                            || nav_url
                                .as_deref()
                                .is_some_and(|u| !is_same_origin(&start, u)))
                    {
                        break;
                    }

                    let settled_after_click = match (cur_url, nav_url) {
                        (Some(cur), Some(nav)) if cur == page_url && nav != page_url => Some(nav),
                        (Some(cur), _) => Some(cur),
                        (None, Some(nav)) => Some(nav),
                        (None, None) => None,
                    };

                    if let Some(ref dest_url) = settled_after_click {
                        if dest_url != &page_url && !visited.contains(dest_url) {
                            visited.insert(dest_url.clone());
                            if depth < config.max_depth {
                                queue.push_back((dest_url.clone(), depth + 1));
                                report.links_enqueued += 1;
                            }
                        }
                    }

                    // The click may have revealed new controls (tab panels,
                    // dropdowns, ...): rediscover within the same budget.
                    let discover_base = settled_after_click.as_deref().unwrap_or(&settled_url);
                    elements = session.discover()?;
                    actions = classify_actions(discover_base, &elements, config);
                }
            }
        }
    }
    Ok(report)
}

/// Single-page capture without exploration: navigate, settle, done.
pub fn capture_single_page<S: ExploreSession>(
    session: &mut S,
    start_url: &str,
    config: &ExploreConfig,
) -> Result<ExploreReport, HarflowError> {
    config.validate(start_url)?;
    let mut report = ExploreReport::default();
    session.navigate(&strip_fragment(start_url))?;
    settle_session(session, config, &mut report)?;
    let visited = session
        .current_url()
        .unwrap_or_else(|_| start_url.to_string());
    report.pages_visited.push(sanitize_url(&visited));
    Ok(report)
}

// ---------------------------------------------------------------------------
// CDP event collector -> HAR entries (WebSocket payloads redacted here)
// ---------------------------------------------------------------------------

fn headers_from_object(value: Option<&Value>) -> Vec<HarNameValue> {
    let mut headers: Vec<HarNameValue> = match value {
        Some(Value::Object(map)) => map
            .iter()
            .filter_map(|(name, val)| {
                val.as_str().map(|v| HarNameValue {
                    name: name.clone(),
                    value: v.to_string(),
                })
            })
            .collect(),
        _ => Vec::new(),
    };
    headers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.value.cmp(&b.value)));
    headers
}

fn query_pairs(url: &str) -> Vec<HarNameValue> {
    let Some(query) = parse_url(url).and_then(|p| p.query) else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => HarNameValue {
                name: k.to_string(),
                value: v.to_string(),
            },
            None => HarNameValue {
                name: pair.to_string(),
                value: String::new(),
            },
        })
        .collect()
}

/// Redacts a WebSocket text payload before storage: whole-payload JSON,
/// envelope-prefixed JSON (e.g. Socket.IO `42["auth",{"token":"..."}]`), and
/// secret-shaped text.
fn sanitize_ws_text_payload(payload: &str) -> String {
    redact_ws_text_payload(payload).0
}

fn sanitize_query_string(query: &str) -> Vec<String> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let (clean, _changed) = sanitize_query_param(name, value);
            if clean.is_empty() && !pair.contains('=') {
                name.to_string()
            } else {
                format!("{name}={clean}")
            }
        })
        .collect()
}

/// Redacts credentials from a URL for safe storage or CLI display: removes
/// userinfo (`user:pass@`), strips `#fragment`, and redacts sensitive query
/// parameters (including percent-encoded parameter names such as `to%6ben`).
#[must_use]
pub fn sanitize_url(url: &str) -> String {
    if let Some(parsed) = parse_url(url) {
        let base = format!("{}{}", parsed.origin(), parsed.path);
        let Some(query) = &parsed.query else {
            return base;
        };
        let pairs = sanitize_query_string(query);
        return if pairs.is_empty() {
            base
        } else {
            format!("{base}?{}", pairs.join("&"))
        };
    }

    let without_fragment = strip_fragment(url);
    let (base, query) = match without_fragment.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_fragment.as_str(), None),
    };
    let clean_base = if let Some((scheme, rest)) = base.split_once("://") {
        let (raw_authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let authority = raw_authority
            .rsplit_once('@')
            .map_or(raw_authority, |(_, after)| after);
        format!("{scheme}://{authority}{path}")
    } else {
        base.to_string()
    };
    let Some(query) = query else {
        return clean_base;
    };
    let pairs = sanitize_query_string(query);
    if pairs.is_empty() {
        clean_base
    } else {
        format!("{clean_base}?{}", pairs.join("&"))
    }
}

fn sanitize_ws_url(url: &str) -> String {
    sanitize_url(url)
}

fn epoch_to_rfc3339(epoch_seconds: f64) -> String {
    if !epoch_seconds.is_finite() {
        return String::new();
    }
    let secs = epoch_seconds.floor();
    let nanos = ((epoch_seconds - secs) * 1_000_000_000.0) as u32;
    match chrono::DateTime::from_timestamp(secs as i64, nanos) {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => String::new(),
    }
}

/// Accumulates CDP `Network.*` events into ordered HAR entries.
#[derive(Debug, Default)]
pub struct CaptureCollector {
    entries: Vec<HarEntry>,
    index_by_request: HashMap<String, usize>,
    monotonic_start: HashMap<String, f64>,
    finished_at: HashMap<String, f64>,
    bodies_fetched: HashSet<String>,
}

impl CaptureCollector {
    /// Creates an empty collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of HAR entries collected so far.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Total WebSocket frames collected across all entries.
    #[must_use]
    pub fn web_socket_message_count(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| entry.web_socket_messages.len())
            .sum()
    }

    fn entry_index(&mut self, request_id: &str, create: impl FnOnce() -> HarEntry) -> usize {
        if let Some(&idx) = self.index_by_request.get(request_id) {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push(create());
        self.index_by_request.insert(request_id.to_string(), idx);
        idx
    }

    /// Handles one CDP event (`method` + `params`). Unknown events are ignored.
    pub fn handle_event(&mut self, method: &str, params: &Value) {
        match method {
            "Network.requestWillBeSent" => self.on_request_will_be_sent(params),
            "Network.responseReceived" => self.on_response_received(params),
            "Network.loadingFinished" => {
                if let Some(request_id) = params.get("requestId").and_then(Value::as_str) {
                    if let Some(timestamp) = params.get("timestamp").and_then(Value::as_f64) {
                        self.finished_at.insert(request_id.to_string(), timestamp);
                    }
                }
            }
            "Network.webSocketCreated" => self.on_web_socket_created(params),
            "Network.webSocketFrameReceived" => self.on_web_socket_frame(params, "receive"),
            "Network.webSocketFrameSent" => self.on_web_socket_frame(params, "send"),
            _ => {}
        }
    }

    fn apply_response_fields(entry: &mut HarEntry, response: &Value) {
        entry.response.status = response.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
        entry.response.status_text = response
            .get("statusText")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        entry.response.headers = headers_from_object(response.get("headers"));
        entry.response.content.mime_type = response
            .get("mimeType")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
    }

    fn on_request_will_be_sent(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let request = params.get("request").cloned().unwrap_or(Value::Null);
        let url = request
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let method_name = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_string();
        let wall_time = params
            .get("wallTime")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let timestamp = params
            .get("timestamp")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let headers = headers_from_object(request.get("headers"));
        let post_data = request.get("postData").and_then(Value::as_str).map(|text| {
            let mime_type = headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .map_or_else(String::new, |h| h.value.clone());
            HarPostData {
                mime_type,
                text: Some(text.to_string()),
            }
        });
        let new_entry = HarEntry {
            started_date_time: epoch_to_rfc3339(wall_time),
            time: 0.0,
            request: HarRequest {
                method: method_name,
                url: url.clone(),
                http_version: Some("HTTP/1.1".to_string()),
                headers,
                query_string: query_pairs(&url),
                cookies: Vec::new(),
                post_data,
                body_size: None,
            },
            response: HarResponse::default(),
            pageref: None,
            initiator: None,
            web_socket_messages: Vec::new(),
        };

        // Chrome reuses `requestId` across redirect hops and attaches the
        // previous hop's response as `redirectResponse`. Finalize the previous
        // entry with that response and record the destination as a new entry.
        if let Some(redirect_response) = params
            .get("redirectResponse")
            .filter(|value| !value.is_null())
        {
            let prev_idx = self.entry_index(request_id, || {
                let prev_url = redirect_response
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                HarEntry {
                    started_date_time: epoch_to_rfc3339(wall_time),
                    time: 0.0,
                    request: HarRequest {
                        method: "GET".to_string(),
                        url: prev_url.clone(),
                        http_version: Some("HTTP/1.1".to_string()),
                        headers: Vec::new(),
                        query_string: query_pairs(&prev_url),
                        cookies: Vec::new(),
                        post_data: None,
                        body_size: None,
                    },
                    response: HarResponse::default(),
                    pageref: None,
                    initiator: None,
                    web_socket_messages: Vec::new(),
                }
            });
            Self::apply_response_fields(&mut self.entries[prev_idx], redirect_response);
            if let Some(&prev_start) = self.monotonic_start.get(request_id) {
                self.entries[prev_idx].time = ((timestamp - prev_start) * 1000.0).max(0.0);
            }
            let next_idx = self.entries.len();
            self.entries.push(new_entry);
            self.index_by_request
                .insert(request_id.to_string(), next_idx);
        } else {
            let _idx = self.entry_index(request_id, || new_entry);
        }
        self.monotonic_start
            .insert(request_id.to_string(), timestamp);
    }

    fn on_response_received(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let response = params.get("response").cloned().unwrap_or(Value::Null);
        let idx = self.entry_index(request_id, || {
            let url = response
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            HarEntry {
                started_date_time: params
                    .get("wallTime")
                    .and_then(Value::as_f64)
                    .map_or_else(String::new, epoch_to_rfc3339),
                time: 0.0,
                request: HarRequest {
                    method: "GET".to_string(),
                    url: url.clone(),
                    http_version: Some("HTTP/1.1".to_string()),
                    headers: Vec::new(),
                    query_string: query_pairs(&url),
                    cookies: Vec::new(),
                    post_data: None,
                    body_size: None,
                },
                response: HarResponse::default(),
                pageref: None,
                initiator: None,
                web_socket_messages: Vec::new(),
            }
        });
        Self::apply_response_fields(&mut self.entries[idx], &response);
    }

    fn on_web_socket_created(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let url = sanitize_ws_url(
            params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let _idx = self.entry_index(request_id, || HarEntry {
            started_date_time: params
                .get("wallTime")
                .and_then(Value::as_f64)
                .map_or_else(String::new, epoch_to_rfc3339),
            time: 0.0,
            request: HarRequest {
                method: "GET".to_string(),
                url: url.clone(),
                http_version: None,
                headers: Vec::new(),
                query_string: query_pairs(&url),
                cookies: Vec::new(),
                post_data: None,
                body_size: None,
            },
            response: HarResponse {
                status: 101,
                status_text: "Switching Protocols".to_string(),
                headers: Vec::new(),
                cookies: Vec::<HarCookie>::new(),
                content: HarContent::default(),
                body_size: None,
            },
            pageref: None,
            initiator: None,
            web_socket_messages: Vec::new(),
        });
    }

    fn on_web_socket_frame(&mut self, params: &Value, direction: &str) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let response = params.get("response").cloned().unwrap_or(Value::Null);
        let opcode = response.get("opcode").and_then(Value::as_u64).unwrap_or(1) as u8;
        let raw_payload = response
            .get("payloadData")
            .and_then(Value::as_str)
            .unwrap_or_default();
        // Redact before storage: text payloads structurally, binary payloads
        // (base64 from CDP) replaced by a fingerprinted marker.
        let payload = if opcode == 2 {
            RedactedValue::from_secret("ws_binary", raw_payload).marker()
        } else {
            sanitize_ws_text_payload(raw_payload)
        };
        if !self.index_by_request.contains_key(request_id) {
            self.on_web_socket_created(&json!({
                "requestId": request_id,
                "url": params
                    .get("response")
                    .and_then(|r| r.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            }));
        }
        if let Some(&idx) = self.index_by_request.get(request_id) {
            self.entries[idx]
                .web_socket_messages
                .push(HarWebSocketMessage {
                    message_type: direction.to_string(),
                    opcode,
                    payload,
                    time: None,
                });
        }
    }

    /// Request IDs finished loading whose response body has not been fetched yet.
    #[must_use]
    pub fn finished_without_body(&self) -> Vec<String> {
        self.finished_at
            .keys()
            .filter(|id| !self.bodies_fetched.contains(*id))
            .cloned()
            .collect()
    }

    /// Stores a `Network.getResponseBody` result on its entry.
    pub fn set_response_body(&mut self, request_id: &str, body: &str, base64_encoded: bool) {
        self.bodies_fetched.insert(request_id.to_string());
        if let Some(&idx) = self.index_by_request.get(request_id) {
            let entry = &mut self.entries[idx];
            entry.response.content.text = Some(body.to_string());
            entry.response.content.size = Some(body.len() as i64);
            entry.response.content.encoding = base64_encoded.then(|| "base64".to_string());
            if let (Some(start), Some(finish)) = (
                self.monotonic_start.get(request_id),
                self.finished_at.get(request_id),
            ) {
                entry.time = ((finish - start) * 1000.0).max(0.0);
            }
        }
    }

    /// Finalizes the collected HAR 1.2 document in request order.
    #[must_use]
    pub fn into_har_file(self) -> HarFile {
        HarFile {
            log: HarLog {
                version: "1.2".to_string(),
                creator: Some(HarCreator {
                    name: "harflow-capture".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }),
                entries: self.entries,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal WebSocket client (RFC 6455) over std TcpStream
// ---------------------------------------------------------------------------

const WS_TEXT: u8 = 0x1;
const WS_BINARY: u8 = 0x2;
const WS_CLOSE: u8 = 0x8;
const WS_PING: u8 = 0x9;
const WS_PONG: u8 = 0xA;
const WS_CONTINUATION: u8 = 0x0;

/// Encodes one WebSocket frame. Client frames must be masked (`Some(key)`).
#[must_use]
pub fn encode_ws_frame(opcode: u8, fin: bool, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        frame.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(key) = mask {
        frame.extend_from_slice(&key);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, byte)| byte ^ key[i % 4]),
        );
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}

/// Parses one complete frame from `buf`. Returns
/// `(fin, opcode, unmasked_payload, consumed_bytes)` or `None` when `buf`
/// does not yet hold the full frame.
#[must_use]
pub fn parse_ws_frame(buf: &[u8]) -> Option<(bool, u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let len_indicator = buf[1] & 0x7F;
    let mut offset = 2usize;
    let payload_len: usize = match len_indicator {
        126 => {
            if buf.len() < offset + 2 {
                return None;
            }
            let len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
            offset += 2;
            len
        }
        127 => {
            if buf.len() < offset + 8 {
                return None;
            }
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&buf[offset..offset + 8]);
            offset += 8;
            usize::try_from(u64::from_be_bytes(bytes)).ok()?
        }
        other => other as usize,
    };
    let mask_key = if masked {
        if buf.len() < offset + 4 {
            return None;
        }
        let key = [
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ];
        offset += 4;
        Some(key)
    } else {
        None
    };
    if buf.len() < offset + payload_len {
        return None;
    }
    let mut payload = buf[offset..offset + payload_len].to_vec();
    if let Some(key) = mask_key {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[i % 4];
        }
    }
    Some((fin, opcode, payload, offset + payload_len))
}

fn ws_mask_key(counter: u64) -> [u8; 4] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos() as u64);
    let mixed = nanos ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed as u32).to_be_bytes()
}

/// Blocking minimal WebSocket client used for the CDP transport.
pub struct WsConnection {
    stream: TcpStream,
    buffer: Vec<u8>,
    closed: bool,
    mask_counter: u64,
}

impl WsConnection {
    /// Connects to a `ws://host:port/path` URL and completes the handshake.
    pub fn connect(ws_url: &str) -> Result<Self, HarflowError> {
        let parsed = parse_url(ws_url).ok_or_else(|| {
            HarflowError::InvalidArgs(format!("invalid CDP websocket URL '{ws_url}'"))
        })?;
        if parsed.scheme == "wss" {
            return Err(HarflowError::InvalidArgs(
                "wss:// CDP endpoints are not supported by the std-only transport; \
                 use the loopback http://127.0.0.1:9222 HTTP endpoint instead"
                    .to_string(),
            ));
        }
        if parsed.scheme != "ws" {
            return Err(HarflowError::InvalidArgs(format!(
                "CDP websocket URL must use ws:// (got {}://); pass the http:// \
                 DevTools endpoint and it will be resolved automatically",
                parsed.scheme
            )));
        }
        let host_header = match parsed.port {
            Some(port) => format!("{}:{port}", parsed.host),
            None => parsed.host.clone(),
        };
        let connect_host = parsed
            .host
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let addr = (connect_host.as_str(), parsed.effective_port())
            .to_socket_addrs()
            .map_err(|err| {
                HarflowError::Storage(format!("cannot resolve CDP host '{ws_url}': {err}"))
            })?
            .next()
            .ok_or_else(|| HarflowError::Storage(format!("cannot resolve CDP host '{ws_url}'")))?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|err| {
            HarflowError::Storage(format!("cannot connect to CDP endpoint '{ws_url}': {err}"))
        })?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|err| HarflowError::Storage(format!("cannot configure CDP socket: {err}")))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|err| HarflowError::Storage(format!("cannot configure CDP socket: {err}")))?;
        let mut conn = Self {
            stream,
            buffer: Vec::new(),
            closed: false,
            mask_counter: 0,
        };
        let path = match &parsed.query {
            Some(query) => format!("{}?{query}", parsed.path),
            None => parsed.path.clone(),
        };
        let key = BASE64.encode(ws_mask_key(1));
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        conn.stream
            .write_all(request.as_bytes())
            .map_err(|err| HarflowError::Storage(format!("CDP handshake write failed: {err}")))?;
        // Read until the header terminator; leftovers belong to the frame stream.
        let mut header_buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if header_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if header_buf.len() > 16 * 1024 {
                return Err(HarflowError::Storage(
                    "CDP websocket handshake response too large".to_string(),
                ));
            }
            let n = conn.stream.read(&mut chunk).map_err(|err| {
                HarflowError::Storage(format!("CDP handshake read failed: {err}"))
            })?;
            if n == 0 {
                return Err(HarflowError::Storage(
                    "CDP websocket handshake closed early".to_string(),
                ));
            }
            header_buf.extend_from_slice(&chunk[..n]);
        }
        let header_end = header_buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(header_buf.len());
        let status_line = String::from_utf8_lossy(&header_buf[..header_end]).to_string();
        let first_line = status_line.lines().next().unwrap_or_default();
        if !first_line.contains("101") {
            return Err(HarflowError::Storage(format!(
                "CDP websocket upgrade refused: {first_line}"
            )));
        }
        conn.buffer.extend_from_slice(&header_buf[header_end + 4..]);
        Ok(conn)
    }

    /// Sets the socket read timeout (used for short event-drain polls).
    pub fn set_read_timeout(&self, timeout: Duration) -> Result<(), HarflowError> {
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| HarflowError::Storage(format!("cannot configure CDP socket: {err}")))
    }

    fn fill_more(&mut self) -> Result<bool, HarflowError> {
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk) {
            Ok(0) => {
                self.closed = true;
                Ok(false)
            }
            Ok(n) => {
                self.buffer.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                Err(HarflowError::Storage(
                    "timed out waiting for CDP message".to_string(),
                ))
            }
            Err(err) => Err(HarflowError::Storage(format!(
                "CDP websocket read failed: {err}"
            ))),
        }
    }

    /// Sends one text message (client-masked).
    pub fn send_text(&mut self, text: &str) -> Result<(), HarflowError> {
        self.mask_counter = self.mask_counter.wrapping_add(1);
        let frame = encode_ws_frame(
            WS_TEXT,
            true,
            text.as_bytes(),
            Some(ws_mask_key(self.mask_counter)),
        );
        self.stream
            .write_all(&frame)
            .map_err(|err| HarflowError::Storage(format!("CDP websocket write failed: {err}")))
    }

    /// Receives one complete text message, reassembling fragments and
    /// answering pings. `Ok(None)` means the peer closed the connection.
    pub fn recv_message(&mut self) -> Result<Option<String>, HarflowError> {
        let mut fragments: Vec<u8> = Vec::new();
        let mut fragmented = false;
        loop {
            // Ensure at least a full frame is buffered.
            loop {
                if parse_ws_frame(&self.buffer).is_some() {
                    break;
                }
                if !self.fill_more()? {
                    return Ok(None);
                }
            }
            let (fin, opcode, payload, consumed) =
                parse_ws_frame(&self.buffer).expect("frame checked above");
            self.buffer.drain(..consumed);
            match opcode {
                WS_PING => {
                    self.mask_counter = self.mask_counter.wrapping_add(1);
                    let pong = encode_ws_frame(
                        WS_PONG,
                        true,
                        &payload,
                        Some(ws_mask_key(self.mask_counter)),
                    );
                    self.stream.write_all(&pong).map_err(|err| {
                        HarflowError::Storage(format!("CDP websocket pong failed: {err}"))
                    })?;
                }
                WS_PONG => {}
                WS_CLOSE => return Ok(None),
                WS_CONTINUATION => {
                    fragments.extend_from_slice(&payload);
                    if fin {
                        return Ok(Some(String::from_utf8_lossy(&fragments).into_owned()));
                    }
                }
                WS_TEXT | WS_BINARY => {
                    if fin && !fragmented {
                        return Ok(Some(String::from_utf8_lossy(&payload).into_owned()));
                    }
                    fragments.extend_from_slice(&payload);
                    fragmented = true;
                    if fin {
                        return Ok(Some(String::from_utf8_lossy(&fragments).into_owned()));
                    }
                }
                _ => {}
            }
        }
    }
}

fn is_timeout_error(err: &HarflowError) -> bool {
    let msg = err.to_string();
    msg.contains("timed out")
        || msg.contains("Timed out")
        || msg.contains("WSAETIMEDOUT")
        || msg.contains("10060")
        // Windows (Winsock) can report an idle read timeout as a
        // closed/reset socket instead of `TimedOut`.
        || msg.contains("10054")
        || msg.contains("10053")
        || msg.contains("10061")
        || msg.contains("connection reset")
        || msg.contains("forcibly closed")
}

// ---------------------------------------------------------------------------
// Minimal HTTP client for the DevTools HTTP endpoints (/json/*)
// ---------------------------------------------------------------------------

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(newline) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&rest[..newline]).trim().to_string();
        let Ok(size) = usize::from_str_radix(size_text.split(';').next().unwrap_or("0"), 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let data_start = newline + 2;
        if rest.len() < data_start + size {
            break;
        }
        out.extend_from_slice(&rest[data_start..data_start + size]);
        let next = data_start + size + 2;
        if rest.len() <= next {
            break;
        }
        rest = &rest[next..];
    }
    out
}

/// Performs one plain-HTTP request to a DevTools endpoint, returning
/// `(status, body)`. `Connection: close` is requested so body framing is EOF.
pub fn http_request(method: &str, url: &str) -> Result<(u16, String), HarflowError> {
    let parsed = parse_url(url)
        .ok_or_else(|| HarflowError::InvalidArgs(format!("invalid CDP HTTP URL '{url}'")))?;
    if parsed.scheme != "http" {
        return Err(HarflowError::InvalidArgs(format!(
            "CDP HTTP endpoints must use http:// (got {}://)",
            parsed.scheme
        )));
    }
    let host_header = match parsed.port {
        Some(port) => format!("{}:{port}", parsed.host),
        None => parsed.host.clone(),
    };
    let connect_host = parsed
        .host
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let addr = (connect_host.as_str(), parsed.effective_port())
        .to_socket_addrs()
        .map_err(|err| HarflowError::Storage(format!("cannot resolve CDP host '{url}': {err}")))?
        .next()
        .ok_or_else(|| HarflowError::Storage(format!("cannot resolve CDP host '{url}'")))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|err| {
        HarflowError::Storage(format!("cannot connect to CDP endpoint '{url}': {err}"))
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|err| HarflowError::Storage(format!("cannot configure CDP socket: {err}")))?;
    let path = match &parsed.query {
        Some(query) => format!("{}?{query}", parsed.path),
        None => parsed.path.clone(),
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| HarflowError::Storage(format!("CDP HTTP write failed: {err}")))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|err| HarflowError::Storage(format!("CDP HTTP read failed: {err}")))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = if split + 4 <= raw.len() {
        raw[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        body = decode_chunked(&body);
    }
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// Resolves a `--cdp-url` value to a page-level WebSocket debugger URL.
/// Accepts `ws://...` directly, or an `http://127.0.0.1:9222` DevTools HTTP
/// endpoint, from which the first page target's socket URL is discovered
/// (creating a fresh `about:blank` target when none exists).
pub fn resolve_cdp_ws_url(cdp_url: &str) -> Result<String, HarflowError> {
    let trimmed = cdp_url.trim();
    if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        return Ok(trimmed.to_string());
    }
    if !trimmed.starts_with("http://") {
        return Err(HarflowError::InvalidArgs(format!(
            "CDP URL '{cdp_url}' must start with http://, ws:// or wss://"
        )));
    }
    let base = trimmed.trim_end_matches('/');
    let (status, body) = http_request("GET", &format!("{base}/json/list"))?;
    if status == 200 {
        if let Ok(Value::Array(targets)) = serde_json::from_str::<Value>(&body) {
            for target in &targets {
                if target.get("type").and_then(Value::as_str) == Some("page") {
                    if let Some(ws_url) = target.get("webSocketDebuggerUrl").and_then(Value::as_str)
                    {
                        return Ok(ws_url.to_string());
                    }
                }
            }
        }
    }
    // No page target yet: ask Chrome to create one (PUT in modern
    // versions, GET in older ones).
    for (method, suffix) in [
        ("PUT", "/json/new?about:blank"),
        ("GET", "/json/new?about:blank"),
    ] {
        if let Ok((status, body)) = http_request(method, &format!("{base}{suffix}")) {
            if (200..300).contains(&status) {
                if let Ok(value) = serde_json::from_str::<Value>(&body) {
                    if let Some(ws_url) = value.get("webSocketDebuggerUrl").and_then(Value::as_str)
                    {
                        return Ok(ws_url.to_string());
                    }
                }
            }
        }
    }
    Err(HarflowError::Storage(format!(
        "no page target available at CDP endpoint '{base}'; open a page in that \
         Chrome instance or start it with --remote-debugging-port"
    )))
}

// ---------------------------------------------------------------------------
// CDP session
// ---------------------------------------------------------------------------

/// In-page discovery script. Tags every candidate with
/// `data-hf-explore-idx` so clicks can re-find the exact element later.
const DISCOVERY_JS: &str = r#"(() => {
  const selector = 'a[href], button, [role="tab"], [role="menuitem"], [role="button"], a[rel~="next"], [aria-label*="next" i], [aria-label*="previous" i], [aria-label*="page" i]';
  const els = Array.from(document.querySelectorAll(selector));
  const out = [];
  els.forEach((el, idx) => {
    el.setAttribute('data-hf-explore-idx', String(idx));
    const style = getComputedStyle(el);
    const visible = style.display !== 'none' && style.visibility !== 'hidden' && !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
    const role = el.getAttribute('role') || '';
    const ariaLabel = el.getAttribute('aria-label') || '';
    const rel = (el.getAttribute('rel') || '').toLowerCase();
    const inPagination = !!(el.closest && el.closest('[class*="pagination" i]'));
    let kind = 'interactive';
    if (el.tagName === 'A' && el.hasAttribute('href')) kind = 'link';
    else if (el.tagName === 'BUTTON') kind = 'button';
    else if (role === 'tab') kind = 'tab';
    else if (role === 'menuitem') kind = 'menuitem';
    if (rel.includes('next') || /next|previous/i.test(ariaLabel) || inPagination) kind = 'pagination';
    out.push({
      index: idx,
      kind,
      tag: el.tagName.toLowerCase(),
      href: el.tagName === 'A' ? (el.getAttribute('href') || null) : null,
      text: (el.innerText || el.textContent || '').trim().slice(0, 120),
      ariaLabel,
      role,
      disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
      visible
    });
  });
  return out;
})()"#;

const FINGERPRINT_JS: &str =
    "(document.readyState + '|' + document.documentElement.childElementCount + '|' + (document.body ? document.body.innerText.length : 0))";

/// A live CDP connection collecting HTTP + WebSocket traffic into HAR entries.
pub struct CdpSession {
    ws: WsConnection,
    next_id: u64,
    /// Collected traffic (see [`CaptureCollector`]).
    pub collector: CaptureCollector,
    navigated_url: String,
    network_active: bool,
}

impl CdpSession {
    /// Connects to a DevTools HTTP endpoint or page WebSocket URL and enables
    /// the Network/Page/Runtime domains.
    pub fn connect_cdp(cdp_url: &str) -> Result<Self, HarflowError> {
        let ws_url = resolve_cdp_ws_url(cdp_url)?;
        let ws = WsConnection::connect(&ws_url)?;
        let mut session = Self {
            ws,
            next_id: 0,
            collector: CaptureCollector::new(),
            navigated_url: String::new(),
            network_active: false,
        };
        session.send_command(
            "Network.enable",
            json!({ "maxTotalBufferSize": 100_000_000, "maxResourceBufferSize": 10_000_000 }),
        )?;
        session.send_command("Page.enable", json!({}))?;
        session.send_command("Runtime.enable", json!({}))?;
        Ok(session)
    }

    fn record_message(&mut self, value: &Value) {
        if let Some(method) = value.get("method").and_then(Value::as_str) {
            if method.starts_with("Network.") {
                self.network_active = true;
            }
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            self.collector.handle_event(method, &params);
        }
    }

    /// Sends one CDP command and waits for its response, collecting any
    /// interleaved events into the traffic collector.
    pub fn send_command(&mut self, method: &str, params: Value) -> Result<Value, HarflowError> {
        self.next_id += 1;
        let id = self.next_id;
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();
        self.ws.set_read_timeout(Duration::from_secs(15))?;
        self.ws.send_text(&payload)?;
        loop {
            let Some(message) = self.ws.recv_message()? else {
                return Err(HarflowError::Storage(format!(
                    "CDP connection closed while waiting for {method}"
                )));
            };
            let value: Value = serde_json::from_str(&message)
                .map_err(|err| HarflowError::Storage(format!("invalid CDP message: {err}")))?;
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(error) = value.get("error") {
                    return Err(HarflowError::Storage(format!(
                        "CDP {method} failed: {}",
                        error
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown error")
                    )));
                }
                return Ok(value.get("result").cloned().unwrap_or(Value::Null));
            }
            self.record_message(&value);
        }
    }

    /// Drains CDP events for up to `window` without sending commands.
    /// Returns the number of messages processed.
    pub fn drain_events(&mut self, window: Duration) -> Result<usize, HarflowError> {
        self.ws.set_read_timeout(Duration::from_millis(25))?;
        let deadline = Instant::now() + window;
        let mut processed = 0usize;
        loop {
            match self.ws.recv_message() {
                Ok(Some(message)) => {
                    processed += 1;
                    if let Ok(value) = serde_json::from_str::<Value>(&message) {
                        self.record_message(&value);
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) if is_timeout_error(&err) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Ok(processed)
    }

    fn evaluate(&mut self, expression: &str) -> Result<Value, HarflowError> {
        let result = self.send_command(
            "Runtime.evaluate",
            json!({ "expression": expression, "returnByValue": true }),
        )?;
        if result.get("exceptionDetails").is_some() {
            let detail = result
                .get("exceptionDetails")
                .and_then(|d| d.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("evaluation failed");
            return Err(HarflowError::Storage(format!(
                "page evaluation failed: {}",
                truncate(detail, 200)
            )));
        }
        Ok(result
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// Drains pending events and fetches response bodies for finished requests.
    pub fn finish_capture(&mut self) -> Result<(), HarflowError> {
        self.drain_events(Duration::from_millis(100))?;
        for request_id in self.collector.finished_without_body() {
            if let Ok(result) = self.send_command(
                "Network.getResponseBody",
                json!({ "requestId": request_id }),
            ) {
                let body = result
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let base64_encoded = result
                    .get("base64Encoded")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.collector
                    .set_response_body(&request_id, body, base64_encoded);
            }
        }
        self.drain_events(Duration::from_millis(50))?;
        Ok(())
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

impl ExploreSession for CdpSession {
    fn navigate(&mut self, url: &str) -> Result<(), HarflowError> {
        let result = self.send_command("Page.navigate", json!({ "url": url }))?;
        if let Some(error_text) = result.get("errorText").and_then(Value::as_str) {
            if !error_text.is_empty() {
                return Err(HarflowError::Storage(format!(
                    "navigation to '{url}' failed: {error_text}"
                )));
            }
        }
        self.navigated_url = url.to_string();
        self.network_active = true;
        self.drain_events(Duration::from_millis(50))?;
        Ok(())
    }

    fn discover(&mut self) -> Result<Vec<DiscoveredElement>, HarflowError> {
        let value = self.evaluate(DISCOVERY_JS)?;
        if value.is_null() {
            return Ok(Vec::new());
        }
        serde_json::from_value(value)
            .map_err(|err| HarflowError::Storage(format!("invalid discovery payload: {err}")))
    }

    fn click_element(&mut self, action: &ClickAction) -> Result<Option<String>, HarflowError> {
        if action.kind == ClickActionKind::Link {
            if let Some(href) = &action.href {
                self.navigate(href)?;
                return Ok(Some(href.clone()));
            }
            return Ok(None);
        }
        let expression = format!(
            "(() => {{ const el = document.querySelector('[data-hf-explore-idx=\"{}\"]'); \
             if (el) {{ el.click(); return true; }} return false; }})()",
            action.element_index
        );
        let _ = self.evaluate(&expression)?;
        self.network_active = true;
        match self.current_url() {
            Ok(url) if !url.is_empty() && url != self.navigated_url => Ok(Some(url)),
            _ => Ok(None),
        }
    }

    fn current_url(&mut self) -> Result<String, HarflowError> {
        match self.evaluate("location.href")? {
            Value::String(url) => Ok(url),
            _ => Ok(self.navigated_url.clone()),
        }
    }

    fn poll_settle(&mut self) -> Result<(String, bool, bool), HarflowError> {
        let drained = self.drain_events(Duration::ZERO)?;
        let network_active = drained > 0 || self.network_active;
        self.network_active = false;
        match self.evaluate(FINGERPRINT_JS) {
            Ok(Value::String(fingerprint)) => {
                let ready = !fingerprint.starts_with("loading");
                Ok((fingerprint, ready, network_active))
            }
            Ok(_) => Ok(("<no-dom>".to_string(), false, network_active)),
            Err(_) => Ok(("<unavailable>".to_string(), false, network_active)),
        }
    }
}

// ---------------------------------------------------------------------------
// Standalone browser launch (headless/headed Chromium)
// ---------------------------------------------------------------------------

/// Guard for a locally launched browser process and its temporary profile.
pub struct BrowserProcess {
    child: Child,
    profile_dir: PathBuf,
}

impl Drop for BrowserProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.profile_dir);
    }
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.is_file() && std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Finds a Chromium binary: explicit path, then `$HARFLOW_BROWSER_PATH`, then
/// well-known names on `$PATH`.
pub fn find_browser_binary(explicit: Option<&Path>) -> Result<PathBuf, HarflowError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    if let Ok(env_path) = std::env::var("HARFLOW_BROWSER_PATH") {
        if !env_path.trim().is_empty() {
            candidates.push(PathBuf::from(env_path));
        }
    }
    let names = [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "chrome",
    ];
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                candidates.push(dir.join(name));
            }
        }
    }
    for candidate in candidates {
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(HarflowError::InvalidArgs(
        "no Chromium browser found for standalone capture; install Chromium/Chrome, \
         set --browser-path or $HARFLOW_BROWSER_PATH, or attach to a running browser \
         with --cdp-url http://127.0.0.1:9222"
            .to_string(),
    ))
}

fn free_local_port() -> Result<u16, HarflowError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|err| HarflowError::Storage(format!("cannot allocate a debugging port: {err}")))?;
    Ok(listener
        .local_addr()
        .map_err(|err| HarflowError::Storage(format!("cannot allocate a debugging port: {err}")))?
        .port())
}

/// Launches Chromium with a remote-debugging port and waits until its
/// DevTools HTTP endpoint answers. Returns the guard and `http://` endpoint.
pub fn launch_browser(
    binary: &Path,
    headless: bool,
) -> Result<(BrowserProcess, String), HarflowError> {
    let port = free_local_port()?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let profile_dir =
        std::env::temp_dir().join(format!("harflow-capture-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&profile_dir).map_err(|err| {
        HarflowError::Storage(format!("cannot create browser profile dir: {err}"))
    })?;
    let mut command = Command::new(binary);
    command
        .arg(format!("--remote-debugging-port={port}"))
        .arg("--remote-debugging-address=127.0.0.1")
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-extensions");
    if headless {
        command.arg("--headless=new");
    }
    command
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|err| {
        HarflowError::Storage(format!(
            "cannot launch browser '{}': {err}",
            binary.display()
        ))
    })?;
    let endpoint = format!("http://127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().map_err(|err| {
            HarflowError::Storage(format!("cannot monitor browser process: {err}"))
        })? {
            let _ = std::fs::remove_dir_all(&profile_dir);
            return Err(HarflowError::Storage(format!(
                "browser '{}' exited early with {status}",
                binary.display()
            )));
        }
        if let Ok((status, _)) = http_request("GET", &format!("{endpoint}/json/version")) {
            if status == 200 {
                return Ok((BrowserProcess { child, profile_dir }, endpoint));
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&profile_dir);
            return Err(HarflowError::Storage(format!(
                "browser DevTools endpoint at {endpoint} did not become ready within 15s"
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// Top-level capture run
// ---------------------------------------------------------------------------

/// Result of a full capture run, ready for project import.
pub struct CaptureOutcome {
    pub har_file: HarFile,
    pub report: ExploreReport,
    pub web_socket_message_count: usize,
    pub http_entry_count: usize,
    pub attached_via_cdp: bool,
}

/// Runs one capture: attaches (or launches) a browser, explores or loads the
/// start page, drains traffic, and returns the collected HAR document.
/// HTTP secrets are redacted by the downstream import pipeline; WebSocket
/// payloads are already redacted in the collector.
pub fn run_capture(
    start_url: &str,
    config: &ExploreConfig,
) -> Result<CaptureOutcome, HarflowError> {
    config.validate(start_url)?;
    let (mut session, _browser_guard, attached_via_cdp) = match &config.cdp_url {
        Some(cdp_url) => (CdpSession::connect_cdp(cdp_url)?, None, true),
        None => {
            let binary = find_browser_binary(config.browser_path.as_deref())?;
            let (guard, endpoint) = launch_browser(&binary, config.headless)?;
            (CdpSession::connect_cdp(&endpoint)?, Some(guard), false)
        }
    };
    let report = if config.explore {
        explore(&mut session, start_url, config)?
    } else {
        capture_single_page(&mut session, start_url, config)?
    };
    session.finish_capture()?;
    let web_socket_message_count = session.collector.web_socket_message_count();
    let http_entry_count = session.collector.entry_count();
    let har_file = session.collector.into_har_file();
    Ok(CaptureOutcome {
        har_file,
        report,
        web_socket_message_count,
        http_entry_count,
        attached_via_cdp,
    })
}

#[cfg(test)]
mod tests;
