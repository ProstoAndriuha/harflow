use std::fs;
use std::path::PathBuf;

use harflow_har::{parse_har_bytes, ImportLimits};
use harflow_normalizer::{normalize_har_reader, normalize_har_session};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn redaction_sample_fixture_strips_all_raw_synthetic_secrets() {
    let fixture = repo_root().join("fixtures/synthetic-secrets/redaction-sample.har.json");
    let raw_bytes = fs::read(&fixture).expect("read redaction-sample.har.json");
    let har = parse_har_bytes(&raw_bytes, &ImportLimits::default()).expect("parse fixture");
    let normalized = normalize_har_session("sec-test", "redaction-sample.har.json", &har);

    let serialized = serde_json::to_string(&normalized).expect("serialize normalized session");
    for secret in [
        "hf_synthetic_bearer_secret_0001",
        "hf_synthetic_cookie_secret_0002",
        "hf_synthetic_password_0003",
        "hf_synthetic_api_key_0004",
    ] {
        assert!(
            !serialized.contains(secret),
            "raw secret '{secret}' leaked into normalized session JSON"
        );
    }
    assert!(normalized.redacted_secrets_count >= 4);
}

#[test]
fn sensitive_headers_are_redacted_in_both_import_paths() {
    let fixture = repo_root().join("fixtures/synthetic-secrets/redaction-sample.har.json");
    let mut capture: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture).expect("read fixture")).expect("decode fixture");
    let entry = &mut capture["log"]["entries"][0];
    // Omit structured cookies so the header-to-cookie fallback is exercised.
    entry["request"]["cookies"] = serde_json::json!([]);
    entry["response"]["cookies"] = serde_json::json!([]);
    let headers = serde_json::json!([
        {"name": "x-ApI-kEy", "value": "hf_synthetic_header_key_0005"},
        {"name": "cOoKiE", "value": "sid=hf_synthetic_header_cookie_0006; theme=hf_synthetic_theme_0007"},
        {"name": "sEt-CoOkIe", "value": "sid=hf_synthetic_set_cookie_0008; Path=/; HttpOnly; SameSite=Lax"},
        {"name": "pRoXy-AuThOrIzAtIoN", "value": "Basic hf_synthetic_proxy_auth_0009"},
        {"name": "Content-Type", "value": "application/json"}
    ]);
    entry["request"]["headers"] = headers.clone();
    entry["response"]["headers"] = headers;
    let bytes = serde_json::to_vec(&capture).expect("encode synthetic capture");
    let limits = ImportLimits::default();
    let har = parse_har_bytes(&bytes, &limits).expect("parse synthetic capture");
    let memory = normalize_har_session("headers", "headers.har", &har);
    let (streamed, _) = normalize_har_reader("headers", "headers.har", bytes.as_slice(), &limits)
        .expect("stream synthetic capture");
    assert_eq!(memory, streamed);

    let serialized = serde_json::to_string(&memory).expect("serialize normalized session");
    for secret in [
        "hf_synthetic_header_key_0005",
        "hf_synthetic_header_cookie_0006",
        "hf_synthetic_theme_0007",
        "hf_synthetic_set_cookie_0008",
        "hf_synthetic_proxy_auth_0009",
    ] {
        assert!(
            !serialized.contains(secret),
            "raw header secret {secret} leaked"
        );
    }
    let normalized = &memory.entries[0];
    for headers in [&normalized.request_headers, &normalized.response_headers] {
        assert_eq!(headers.len(), 5);
        for (name, value) in &headers[..4] {
            assert!(
                value.contains("[REDACTED:"),
                "{name} was not redacted: {value}"
            );
        }
        assert_eq!(
            headers[4],
            ("Content-Type".into(), "application/json".into())
        );
    }
    assert_eq!(normalized.request_cookies.len(), 2);
    assert_eq!(normalized.response_cookies.len(), 1);
    assert!(normalized.response_headers[2]
        .1
        .ends_with("; Path=/; HttpOnly; SameSite=Lax"));
}
