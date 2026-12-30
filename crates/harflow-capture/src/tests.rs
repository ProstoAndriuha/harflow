use std::collections::BTreeMap;

use super::*;

fn el(index: usize, kind: &str, tag: &str, href: Option<&str>, text: &str) -> DiscoveredElement {
    DiscoveredElement {
        index,
        kind: kind.to_string(),
        tag: tag.to_string(),
        href: href.map(ToString::to_string),
        text: text.to_string(),
        aria_label: String::new(),
        role: String::new(),
        disabled: false,
        visible: true,
    }
}

#[test]
fn url_origin_resolution_and_same_origin_checks() {
    assert!(is_same_origin(
        "https://site.test/a",
        "https://site.test:443/b?x=1"
    ));
    assert!(!is_same_origin("https://site.test/a", "http://site.test/a"));
    assert!(!is_same_origin(
        "https://site.test/a",
        "https://other.test/a"
    ));
    assert!(!is_same_origin(
        "https://site.test/a",
        "https://site.test:8443/a"
    ));

    assert_eq!(
        resolve_url("https://site.test/docs/page", "/api/items").as_deref(),
        Some("https://site.test/api/items")
    );
    assert_eq!(
        resolve_url("https://site.test/docs/page", "next").as_deref(),
        Some("https://site.test/docs/next")
    );
    assert_eq!(
        resolve_url("https://site.test/docs/page", "../top").as_deref(),
        Some("https://site.test/top")
    );
    assert_eq!(
        resolve_url("https://site.test/a", "//cdn.test/lib.js#v1").as_deref(),
        Some("https://cdn.test/lib.js")
    );
    assert_eq!(
        resolve_url("https://site.test/a", "https://api.test/x#frag").as_deref(),
        Some("https://api.test/x")
    );
    assert_eq!(resolve_url("https://site.test/a", "#section"), None);
    assert_eq!(
        resolve_url("https://site.test/a", "javascript:void(0)"),
        None
    );
    assert_eq!(resolve_url("https://site.test/a", "mailto:a@b.test"), None);
    assert_eq!(
        strip_fragment("https://site.test/a#tab"),
        "https://site.test/a"
    );
}

#[test]
fn destructive_denylist_matches_tokens_not_substrings() {
    assert_eq!(destructive_reason("Log out", ""), Some("log out"));
    assert_eq!(destructive_reason("Delete account", ""), Some("delete"));
    assert_eq!(destructive_reason("Buy now", ""), Some("buy"));
    assert_eq!(
        destructive_reason("Submit payment", ""),
        Some("submit payment")
    );
    assert_eq!(
        destructive_reason("Continue", "https://site.test/checkout"),
        Some("checkout")
    );
    assert_eq!(destructive_reason("Buyer guide", ""), None);
    assert_eq!(destructive_reason("DeleteLater cron", ""), None);
    assert_eq!(destructive_reason("Load more", ""), None);
    assert_eq!(destructive_reason("Next page", ""), None);
}

#[test]
fn classify_filters_origin_destructive_hidden_and_duplicates() {
    let page = "https://site.test/";
    let elements = vec![
        el(0, "link", "a", Some("/a"), "A"),
        el(1, "link", "a", Some("/a#again"), "A duplicate"),
        el(2, "link", "a", Some("https://other.test/x"), "External"),
        el(3, "link", "a", Some("/logout"), "Log out"),
        el(4, "tab", "div", None, "Specs"),
        el(5, "button", "button", None, "Delete account"),
        el(6, "button", "button", None, "Search"),
        DiscoveredElement {
            disabled: true,
            ..el(7, "button", "button", None, "Disabled")
        },
        DiscoveredElement {
            visible: false,
            ..el(8, "button", "button", None, "Hidden")
        },
    ];
    let config = ExploreConfig::default();
    let actions = classify_actions(page, &elements, &config);
    let texts: Vec<&str> = actions.iter().map(|a| a.text.as_str()).collect();
    assert_eq!(texts, vec!["A", "Specs", "Search"]);
    assert_eq!(actions[0].kind, ClickActionKind::Link);
    assert_eq!(actions[0].href.as_deref(), Some("https://site.test/a"));
    assert_eq!(count_destructive_skipped(&elements, &config), 2);

    let permissive = ExploreConfig {
        same_origin: false,
        allow_destructive: true,
        ..ExploreConfig::default()
    };
    let actions = classify_actions(page, &elements, &permissive);
    assert!(actions.iter().any(|a| a.text == "External"));
    assert!(actions.iter().any(|a| a.text == "Log out"));
    assert_eq!(count_destructive_skipped(&elements, &permissive), 0);
}

#[test]
fn html_extractor_finds_links_buttons_tabs_and_pagination() {
    let html = r#"
      <a href="/items">Items</a>
      <button type="button">Load <b>more</b></button>
      <div role="tab" aria-label="Specs">Specs</div>
      <a href="/page2" rel="next" aria-label="Next page">2</a>
      <span role="menuitem">Settings</span>
      <a href="javascript:void(0)">No-op</a>
      <button disabled>Disabled</button>
    "#;
    let elements = extract_elements_from_html(html);
    let kinds: Vec<&str> = elements.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "link",
            "button",
            "tab",
            "pagination",
            "menuitem",
            "link",
            "button"
        ]
    );
    assert_eq!(elements[0].href.as_deref(), Some("/items"));
    assert_eq!(elements[1].text, "Load more");
    assert!(elements[6].disabled);
}

#[test]
fn settle_tracker_uses_quiet_window_and_times_out() {
    let mut tracker = SettleTracker::new(100, 1_000, 0);
    tracker.observe(0, "dom-v1", true, true);
    tracker.observe(50, "dom-v2", true, false);
    assert!(!tracker.is_settled(120));
    tracker.observe(120, "dom-v2", true, false);
    assert!(!tracker.is_settled(149));
    assert!(tracker.is_settled(160));
    assert!(!tracker.is_timed_out(260));
    assert!(tracker.is_timed_out(1_000));
    assert!(tracker.activity_seen());

    // Network activity alone resets the window even when DOM is stable.
    let mut tracker = SettleTracker::new(100, 1_000, 0);
    tracker.observe(0, "dom", true, false);
    tracker.observe(90, "dom", true, true);
    assert!(!tracker.is_settled(150));
    assert!(tracker.is_settled(200));
}

#[test]
fn settle_wait_proceeds_on_timeout_instead_of_hanging() {
    let config = ExploreConfig {
        quiet_window_ms: 10_000,
        settle_timeout_ms: 30,
        ..ExploreConfig::default()
    };
    let mut polls = 0usize;
    let outcome = wait_for_settle(&config, || {
        polls += 1;
        // DOM keeps changing forever (e.g. streaming page): must time out.
        Ok((format!("changing-{polls}"), true, true))
    })
    .expect("settle wait");
    assert!(outcome.timed_out);
    assert!(!outcome.settled);
    assert!(polls >= 1);
}

/// Simulated site: `/` has a link, a tab that reveals a button, a
/// destructive button, and a pagination link; `/a` links off-origin.
struct FakeSession {
    pages: BTreeMap<String, Vec<DiscoveredElement>>,
    current: String,
    clicked: Vec<String>,
    poll_counts: HashMap<String, usize>,
    specs_open: bool,
}

impl FakeSession {
    fn new() -> Self {
        let mut pages: BTreeMap<String, Vec<DiscoveredElement>> = BTreeMap::new();
        pages.insert(
            "https://site.test/".to_string(),
            vec![
                el(0, "link", "a", Some("/a"), "A page"),
                el(1, "tab", "div", None, "Specs"),
                el(2, "button", "button", None, "Delete account"),
                el(3, "pagination", "a", Some("/page2"), "Next page"),
            ],
        );
        pages.insert(
            "https://site.test/a".to_string(),
            vec![
                el(0, "link", "a", Some("https://other.test/x"), "External"),
                el(1, "button", "button", None, "Load more"),
            ],
        );
        pages.insert("https://site.test/page2".to_string(), Vec::new());
        Self {
            pages,
            current: String::new(),
            clicked: Vec::new(),
            poll_counts: HashMap::new(),
            specs_open: false,
        }
    }
}

impl ExploreSession for FakeSession {
    fn navigate(&mut self, url: &str) -> Result<(), HarflowError> {
        self.current = url.to_string();
        Ok(())
    }

    fn discover(&mut self) -> Result<Vec<DiscoveredElement>, HarflowError> {
        let mut elements = self.pages.get(&self.current).cloned().unwrap_or_default();
        if self.specs_open && self.current == "https://site.test/" {
            elements.push(el(4, "button", "button", None, "Details"));
        }
        Ok(elements)
    }

    fn click_element(&mut self, action: &ClickAction) -> Result<Option<String>, HarflowError> {
        self.clicked.push(action.text.clone());
        if action.text == "Specs" {
            self.specs_open = true;
        }
        Ok(None)
    }

    fn current_url(&mut self) -> Result<String, HarflowError> {
        Ok(self.current.clone())
    }

    fn poll_settle(&mut self) -> Result<(String, bool, bool), HarflowError> {
        let count = self.poll_counts.entry(self.current.clone()).or_insert(0);
        *count += 1;
        let fingerprint = if *count < 3 {
            format!("{}-v{}", self.current, *count)
        } else {
            format!("{}-stable", self.current)
        };
        Ok((fingerprint, true, *count == 1))
    }
}

fn fast_config() -> ExploreConfig {
    ExploreConfig {
        quiet_window_ms: 20,
        settle_timeout_ms: 2_000,
        ..ExploreConfig::default()
    }
}

#[test]
fn explorer_follows_links_tabs_and_pagination_within_budgets() {
    let mut session = FakeSession::new();
    let report =
        explore(&mut session, "https://site.test/", &fast_config()).expect("explore fake site");

    assert!(report
        .pages_visited
        .iter()
        .any(|u| u == "https://site.test/a"));
    assert!(report
        .pages_visited
        .iter()
        .any(|u| u == "https://site.test/page2"));
    assert!(!report
        .pages_visited
        .iter()
        .any(|u| u.contains("other.test")));
    // Tab clicked, then the button it revealed clicked on rediscovery.
    assert!(
        session.clicked.iter().any(|t| t == "Specs"),
        "{:?}",
        session.clicked
    );
    assert!(session.clicked.iter().any(|t| t == "Details"));
    assert!(session.clicked.iter().any(|t| t == "Load more"));
    // Destructive control never clicked.
    assert!(!session.clicked.iter().any(|t| t == "Delete account"));
    assert!(report.destructive_skipped >= 1);
    assert!(report.clicks_used <= 20);
}

#[test]
fn explorer_enforces_max_clicks_budget() {
    let mut session = FakeSession::new();
    let config = ExploreConfig {
        max_clicks: 1,
        ..fast_config()
    };
    let report = explore(&mut session, "https://site.test/", &config).expect("budgeted explore");
    assert_eq!(report.clicks_used, 1);
    assert_eq!(report.pages_visited.len(), 1);
}

#[test]
fn collector_redacts_websocket_payloads_and_builds_har() {
    let mut collector = CaptureCollector::new();
    collector.handle_event(
        "Network.requestWillBeSent",
        &json!({
            "requestId": "r1",
            "wallTime": 1_700_000_000.0,
            "timestamp": 100.0,
            "request": {
                "method": "GET",
                "url": "https://api.test/items?api_key=hf_synthetic_ws_test_key",
                "headers": { "Authorization": "Bearer hf_synthetic_ws_test_key" }
            }
        }),
    );
    collector.handle_event(
        "Network.responseReceived",
        &json!({
            "requestId": "r1",
            "timestamp": 100.5,
            "response": {
                "status": 200,
                "statusText": "OK",
                "mimeType": "application/json",
                "headers": { "Content-Type": "application/json" }
            }
        }),
    );
    collector.handle_event(
        "Network.webSocketCreated",
        &json!({
            "requestId": "ws1",
            "wallTime": 1_700_000_001.0,
            "url": "wss://api.test/stream?token=hf_synthetic_ws_test_key"
        }),
    );
    collector.handle_event(
        "Network.webSocketFrameReceived",
        &json!({
            "requestId": "ws1",
            "response": {
                "opcode": 1,
                "payloadData": "{\"access_token\":\"hf_synthetic_ws_test_key\",\"price\":42}"
            }
        }),
    );
    collector.handle_event(
        "Network.webSocketFrameSent",
        &json!({
            "requestId": "ws1",
            "response": { "opcode": 1, "payloadData": "Bearer hf_synthetic_ws_test_key" }
        }),
    );
    collector.handle_event(
        "Network.loadingFinished",
        &json!({ "requestId": "r1", "timestamp": 101.0, "encodedDataLength": 2 }),
    );
    collector.set_response_body("r1", "{\"ok\":true}", false);

    assert_eq!(collector.web_socket_message_count(), 2);
    let har = collector.into_har_file();
    assert_eq!(har.log.entries.len(), 2);
    let ws_entry = &har.log.entries[1];
    let serialized = serde_json::to_string(&har).expect("serialize har");
    assert!(serialized.contains("_webSocketMessages"), "{serialized}");
    assert!(
        !serialized.contains("hf_synthetic_ws_test_key")
            || ws_entry
                .web_socket_messages
                .iter()
                .all(|m| !m.payload.contains("hf_synthetic_ws_test_key")),
        "websocket payload leaked secret: {serialized}"
    );
    for message in &ws_entry.web_socket_messages {
        assert!(
            !message.payload.contains("hf_synthetic_ws_test_key"),
            "ws payload leaked: {}",
            message.payload
        );
    }
    assert!(ws_entry
        .web_socket_messages
        .iter()
        .any(|m| m.payload.contains("\"price\":42")));
    assert!(!ws_entry.request.url.contains("hf_synthetic_ws_test_key"));
    assert_eq!(
        har.log.entries[0].response.content.text.as_deref(),
        Some("{\"ok\":true}")
    );
}

#[test]
fn ws_frame_codec_round_trips_masked_and_extended_lengths() {
    for payload_len in [2usize, 125, 126, 200, 70_000] {
        let payload = vec![b'x'; payload_len];
        let frame = encode_ws_frame(WS_TEXT, true, &payload, Some([1, 2, 3, 4]));
        let (fin, opcode, decoded, consumed) = parse_ws_frame(&frame).expect("parse frame");
        assert!(fin);
        assert_eq!(opcode, WS_TEXT);
        assert_eq!(decoded, payload);
        assert_eq!(consumed, frame.len());
    }
    let frame = encode_ws_frame(WS_PING, true, b"hi", None);
    let (_, opcode, decoded, _) = parse_ws_frame(&frame).expect("parse ping");
    assert_eq!(opcode, WS_PING);
    assert_eq!(decoded, b"hi");
    // Incomplete frame signals "need more bytes".
    assert!(parse_ws_frame(&frame[..1]).is_none());
}

#[test]
fn config_validation_rejects_bad_inputs() {
    let config = ExploreConfig::default();
    assert!(config.validate("https://site.test/").is_ok());
    assert!(config.validate("notaurl").is_err());
    assert!(config.validate("ftp://site.test/").is_err());
    let zero_clicks = ExploreConfig {
        max_clicks: 0,
        ..ExploreConfig::default()
    };
    assert_eq!(
        zero_clicks
            .validate("https://site.test/")
            .unwrap_err()
            .exit_code()
            .as_i32(),
        2
    );
    let deep = ExploreConfig {
        max_depth: 99,
        ..ExploreConfig::default()
    };
    assert!(deep.validate("https://site.test/").is_err());
}

#[test]
fn cdp_url_validation_rejects_unknown_schemes() {
    assert!(resolve_cdp_ws_url("gopher://127.0.0.1:1").is_err());
    assert_eq!(
        resolve_cdp_ws_url("ws://127.0.0.1:9222/devtools/page/1").expect("ws passthrough"),
        "ws://127.0.0.1:9222/devtools/page/1"
    );
}

#[test]
fn parse_url_splits_authority_before_stripping_userinfo() {
    let parsed = parse_url("https://evil.test/path@site.test/").expect("parse path with @");
    assert_eq!(parsed.host, "evil.test");
    assert_eq!(parsed.path, "/path@site.test/");
    assert!(!is_same_origin(
        "https://site.test/",
        "https://evil.test/path@site.test/"
    ));

    let user = "alice";
    let cred = "hf_synthetic_pw";
    let with_userinfo_raw = format!("https://{user}:{cred}@site.test:8443/path@other.test?x=1");
    let with_userinfo = parse_url(&with_userinfo_raw).expect("parse userinfo with @ in path");
    assert_eq!(with_userinfo.host, "site.test");
    assert_eq!(with_userinfo.port, Some(8443));
    assert_eq!(with_userinfo.path, "/path@other.test");
    assert_eq!(with_userinfo.origin(), "https://site.test:8443");
    let same_origin_candidate = format!("https://{user}:{cred}@site.test:8443/path@other.test");
    assert!(is_same_origin(
        "https://site.test:8443/",
        &same_origin_candidate
    ));
}

#[test]
fn sanitize_url_strips_userinfo_fragment_and_redacts_percent_encoded_keys() {
    let user = "alice";
    let cred = "hf_synthetic_pw";
    let tok = "hf_synthetic_tok";
    let frag = "hf_synthetic_frag";
    let url = format!("wss://{user}:{cred}@api.test/stream?to%6ben={tok}&room=chat#{frag}");
    let clean = sanitize_url(&url);
    assert!(!clean.contains(user), "{clean}");
    assert!(!clean.contains(cred), "{clean}");
    assert!(!clean.contains(tok), "{clean}");
    assert!(!clean.contains(frag), "{clean}");
    assert!(clean.starts_with("wss://api.test/stream?"), "{clean}");
    assert!(clean.contains("to%6ben=[REDACTED:token:"), "{clean}");
    assert!(clean.contains("room=chat"), "{clean}");

    // Query-less URL still strips userinfo and fragment.
    let no_query_raw = format!("https://{user}:{cred}@site.test/dash#secret");
    let no_query = sanitize_url(&no_query_raw);
    assert_eq!(no_query, "https://site.test/dash");
}

#[test]
fn classify_and_count_destructive_check_both_text_and_aria_label() {
    let page = "https://site.test/";
    let elements = vec![
        DiscoveredElement {
            aria_label: "Delete account".to_string(),
            ..el(0, "button", "button", None, "×")
        },
        DiscoveredElement {
            aria_label: "Log out".to_string(),
            ..el(1, "link", "a", Some("/action"), "→")
        },
        DiscoveredElement {
            aria_label: "Close dialog".to_string(),
            ..el(2, "button", "button", None, "×")
        },
    ];
    let config = ExploreConfig::default();
    let actions = classify_actions(page, &elements, &config);
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].element_index, 2);
    assert_eq!(count_destructive_skipped(&elements, &config), 2);
}

struct LinkOnlySession {
    pages: BTreeMap<String, Vec<DiscoveredElement>>,
    current: String,
    navigated: Vec<String>,
}

impl ExploreSession for LinkOnlySession {
    fn navigate(&mut self, url: &str) -> Result<(), HarflowError> {
        self.current = url.to_string();
        self.navigated.push(url.to_string());
        Ok(())
    }

    fn discover(&mut self) -> Result<Vec<DiscoveredElement>, HarflowError> {
        Ok(self.pages.get(&self.current).cloned().unwrap_or_default())
    }

    fn click_element(&mut self, _action: &ClickAction) -> Result<Option<String>, HarflowError> {
        Ok(None)
    }

    fn current_url(&mut self) -> Result<String, HarflowError> {
        Ok(self.current.clone())
    }

    fn poll_settle(&mut self) -> Result<(String, bool, bool), HarflowError> {
        Ok((format!("stable-{}", self.current), true, false))
    }
}

#[test]
fn explorer_charges_links_on_navigation_not_enqueue() {
    let mut pages = BTreeMap::new();
    pages.insert(
        "https://site.test/".to_string(),
        vec![
            el(0, "link", "a", Some("/one"), "One"),
            el(1, "link", "a", Some("/two"), "Two"),
        ],
    );
    pages.insert("https://site.test/one".to_string(), Vec::new());
    pages.insert("https://site.test/two".to_string(), Vec::new());

    let mut session = LinkOnlySession {
        pages,
        current: String::new(),
        navigated: Vec::new(),
    };
    let config = ExploreConfig {
        max_clicks: 1,
        ..fast_config()
    };
    let report = explore(&mut session, "https://site.test/", &config).expect("explore links");
    assert_eq!(report.clicks_used, 1);
    assert_eq!(
        report.pages_visited,
        vec![
            "https://site.test/".to_string(),
            "https://site.test/one".to_string()
        ]
    );
    assert_eq!(
        session.navigated,
        vec![
            "https://site.test/".to_string(),
            "https://site.test/one".to_string()
        ]
    );
}

struct OffOriginButtonSession {
    current: String,
    discovered_urls: Vec<String>,
    clicked: Vec<String>,
}

impl ExploreSession for OffOriginButtonSession {
    fn navigate(&mut self, url: &str) -> Result<(), HarflowError> {
        self.current = url.to_string();
        Ok(())
    }

    fn discover(&mut self) -> Result<Vec<DiscoveredElement>, HarflowError> {
        self.discovered_urls.push(self.current.clone());
        if self.current == "https://site.test/" {
            Ok(vec![el(0, "button", "button", None, "External portal")])
        } else {
            Ok(vec![el(0, "button", "button", None, "External action")])
        }
    }

    fn click_element(&mut self, action: &ClickAction) -> Result<Option<String>, HarflowError> {
        self.clicked.push(action.text.clone());
        if action.text == "External portal" {
            self.current = "https://other.test/landing".to_string();
            return Ok(Some(self.current.clone()));
        }
        Ok(None)
    }

    fn current_url(&mut self) -> Result<String, HarflowError> {
        Ok(self.current.clone())
    }

    fn poll_settle(&mut self) -> Result<(String, bool, bool), HarflowError> {
        Ok((format!("stable-{}", self.current), true, false))
    }
}

#[test]
fn explorer_stops_before_discovering_off_origin_button_destination() {
    let mut session = OffOriginButtonSession {
        current: String::new(),
        discovered_urls: Vec::new(),
        clicked: Vec::new(),
    };
    let report =
        explore(&mut session, "https://site.test/", &fast_config()).expect("same-origin explore");

    assert_eq!(report.pages_visited, vec!["https://site.test/".to_string()]);
    assert_eq!(session.clicked, vec!["External portal".to_string()]);
    assert!(
        session
            .discovered_urls
            .iter()
            .all(|u| !u.contains("other.test")),
        "discovered controls on external origin: {:?}",
        session.discovered_urls
    );
}

#[test]
fn collector_records_redirect_hops_as_separate_entries_and_redacts_enveloped_ws() {
    let mut collector = CaptureCollector::new();
    collector.handle_event(
        "Network.requestWillBeSent",
        &json!({
            "requestId": "req-redir",
            "wallTime": 1_700_000_000.0,
            "timestamp": 10.0,
            "request": {
                "method": "POST",
                "url": "https://api.test/login",
                "headers": { "Content-Type": "application/json" },
                "postData": "{\"user\":\"alice\"}"
            }
        }),
    );
    collector.handle_event(
        "Network.requestWillBeSent",
        &json!({
            "requestId": "req-redir",
            "wallTime": 1_700_000_000.15,
            "timestamp": 10.15,
            "redirectResponse": {
                "url": "https://api.test/login",
                "status": 302,
                "statusText": "Found",
                "mimeType": "text/html",
                "headers": { "Location": "/home" }
            },
            "request": {
                "method": "GET",
                "url": "https://api.test/home",
                "headers": {}
            }
        }),
    );
    collector.handle_event(
        "Network.responseReceived",
        &json!({
            "requestId": "req-redir",
            "timestamp": 10.30,
            "response": {
                "url": "https://api.test/home",
                "status": 200,
                "statusText": "OK",
                "mimeType": "application/json",
                "headers": { "Content-Type": "application/json" }
            }
        }),
    );
    collector.handle_event(
        "Network.loadingFinished",
        &json!({ "requestId": "req-redir", "timestamp": 10.35 }),
    );
    collector.set_response_body("req-redir", "{\"home\":true}", false);

    collector.handle_event(
        "Network.webSocketCreated",
        &json!({
            "requestId": "ws-sio",
            "wallTime": 1_700_000_001.0,
            "url": "wss://api.test/socket.io/?to%6ben=hf_synthetic_ws_q_secret"
        }),
    );
    collector.handle_event(
        "Network.webSocketFrameSent",
        &json!({
            "requestId": "ws-sio",
            "response": {
                "opcode": 1,
                "payloadData": "42[\"auth\",{\"token\":\"hf_synthetic_sio_frame_secret\"}]"
            }
        }),
    );

    let har = collector.into_har_file();
    assert_eq!(har.log.entries.len(), 3);

    // Hop 1: original POST /login with 302 redirect response.
    let hop1 = &har.log.entries[0];
    assert_eq!(hop1.request.method, "POST");
    assert_eq!(hop1.request.url, "https://api.test/login");
    assert_eq!(hop1.response.status, 302);
    assert!(hop1
        .response
        .headers
        .iter()
        .any(|h| h.name == "Location" && h.value == "/home"));
    assert!(hop1.response.content.text.is_none());

    // Hop 2: redirected GET /home with 200 response and final body.
    let hop2 = &har.log.entries[1];
    assert_eq!(hop2.request.method, "GET");
    assert_eq!(hop2.request.url, "https://api.test/home");
    assert_eq!(hop2.response.status, 200);
    assert_eq!(
        hop2.response.content.text.as_deref(),
        Some("{\"home\":true}")
    );

    // WebSocket URL + enveloped Socket.IO frame redacted.
    let ws = &har.log.entries[2];
    assert!(!ws.request.url.contains("hf_synthetic_ws_q_secret"));
    assert!(ws.request.url.contains("[REDACTED:token:"));
    assert_eq!(ws.web_socket_messages.len(), 1);
    assert!(!ws.web_socket_messages[0]
        .payload
        .contains("hf_synthetic_sio_frame_secret"));
    assert!(ws.web_socket_messages[0].payload.starts_with("42["));
}
