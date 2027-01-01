use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use harflow_security::{
    contains_unredacted_secret_marker, fingerprint_secret, is_already_redacted,
    is_sensitive_header_name, parse_redacted_marker, sanitize_form_urlencoded,
    sanitize_header_value, sanitize_json_value, sanitize_query_param, sanitize_ws_text_payload,
};
use serde_json::json;

fn synthetic_jwt(seed: u64) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"sub":"user-{seed}","iat":{},"scope":"read:api"}}"#,
        1_700_000_000 + seed
    ));
    let sig = URL_SAFE_NO_PAD.encode(format!("synthetic_sig_{seed:016x}_non_real_secret"));
    format!("{header}.{payload}.{sig}")
}

#[test]
fn custom_sensitive_headers_are_redacted_while_pagination_headers_are_preserved() {
    for header in [
        "X-Custom-Token",
        "X-Internal-Secret",
        "X-Partner-API-Key",
        "X-Service-Auth",
        "X-User-Session",
        "X-Gateway-Credential",
    ] {
        assert!(
            is_sensitive_header_name(header),
            "expected sensitive header: {header}"
        );
        let raw = "tok_synthetic_value_99887766";
        let (redacted, was_redacted) = sanitize_header_value(header, raw);
        assert!(was_redacted, "expected redaction flag for {header}");
        assert!(
            !redacted.contains(raw),
            "raw secret leaked for header {header}: {redacted}"
        );
        assert!(
            is_already_redacted(&redacted),
            "expected redaction marker for {header}, got {redacted}"
        );
    }

    for safe_header in [
        "X-Page-Token",
        "X-Next-Page-Token",
        "X-Continuation-Token",
        "X-Sync-Token",
    ] {
        assert!(
            !is_sensitive_header_name(safe_header),
            "pagination header must not be treated as sensitive: {safe_header}"
        );
        let cursor = "cursor_page_42";
        let (val, was_redacted) = sanitize_header_value(safe_header, cursor);
        assert!(!was_redacted);
        assert_eq!(val, cursor);
    }
}

#[test]
fn zero_raw_secret_leakage_across_generated_corpus() {
    for seed in 1_u64..=64 {
        let jwt = synthetic_jwt(seed);
        let api_key = format!("sk_synthetic_{seed:08x}_secret_material");
        let refresh = format!("rt_synthetic_{seed:08x}_refresh_material");
        let passwd = format!("pw_synthetic_{seed:08x}_passphrase");

        // 1. Authorization: Bearer JWT
        let (auth, auth_redacted) =
            sanitize_header_value("Authorization", &format!("Bearer {jwt}"));
        assert!(auth_redacted);
        assert!(!auth.contains(&jwt), "JWT leaked in Authorization header");
        assert!(
            !contains_unredacted_secret_marker(&auth),
            "unredacted marker detected in {auth}"
        );

        // 2. Nested JSON payload with camelCase / snake_case / kebab-case keys
        let payload = json!({
            "accessToken": jwt,
            "refresh_token": refresh,
            "client-secret": api_key,
            "nested": {
                "userPassword": passwd,
                "items": [
                    { "apiKey": api_key, "nextPageToken": "cursor_keep_me" }
                ]
            },
            "token_type": "Bearer",
            "expires_in": 3600
        });
        let (sanitized_json, json_count) = sanitize_json_value(&payload);
        assert!(
            json_count >= 5,
            "expected >=5 redacted JSON fields, got {json_count}"
        );
        let serialized = serde_json::to_string(&sanitized_json).expect("serialize sanitized json");
        for raw in [&jwt, &api_key, &refresh, &passwd] {
            assert!(
                !serialized.contains(raw),
                "raw secret leaked in sanitized JSON for seed {seed}"
            );
        }
        assert_eq!(
            sanitized_json["nested"]["items"][0]["nextPageToken"],
            "cursor_keep_me"
        );
        assert_eq!(sanitized_json["token_type"], "Bearer");
        assert_eq!(sanitized_json["expires_in"], 3600);

        // 3. Form-urlencoded OAuth2 body
        let form = format!(
            "grant_type=refresh_token&refresh_token={refresh}&client_secret={api_key}&scope=read"
        );
        let (sanitized_form, _, form_count) = sanitize_form_urlencoded(&form);
        assert!(form_count >= 2);
        assert!(!sanitized_form.contains(&refresh));
        assert!(!sanitized_form.contains(&api_key));
        assert!(sanitized_form.contains("grant_type=refresh_token"));
        assert!(sanitized_form.contains("scope=read"));

        // 4. Query parameter
        let (sanitized_query, query_redacted) = sanitize_query_param("access_token", &jwt);
        assert!(query_redacted);
        assert!(!sanitized_query.contains(&jwt));
        assert!(is_already_redacted(&sanitized_query));

        // 5. Enveloped WebSocket frame
        let ws_frame = format!(r#"42["auth",{{"token":"{jwt}","apiKey":"{api_key}"}}]"#);
        let (sanitized_ws, ws_count) = sanitize_ws_text_payload(&ws_frame);
        assert!(ws_count >= 2);
        assert!(!sanitized_ws.contains(&jwt));
        assert!(!sanitized_ws.contains(&api_key));
    }
}

#[test]
fn redaction_is_idempotent_and_preserves_cross_channel_fingerprints() {
    let jwt = synthetic_jwt(4242);
    let expected_fp = fingerprint_secret(&jwt);

    let (bearer_once, _) = sanitize_header_value("Authorization", &format!("Bearer {jwt}"));
    let (bearer_twice, _) = sanitize_header_value("Authorization", &bearer_once);
    assert_eq!(
        bearer_once, bearer_twice,
        "header redaction must be idempotent"
    );

    let (json_once, _) = sanitize_json_value(&json!({ "access_token": jwt }));
    let (json_twice, _) = sanitize_json_value(&json_once);
    assert_eq!(json_once, json_twice, "JSON redaction must be idempotent");

    let marker = json_once["access_token"]
        .as_str()
        .expect("redacted access_token string");
    let (_, json_fp) = parse_redacted_marker(marker).expect("valid redaction marker");
    assert_eq!(json_fp, expected_fp);
    assert!(
        bearer_once.contains(&expected_fp),
        "Bearer header and JSON access_token must share correlation fingerprint"
    );

    let (set_cookie, _) =
        sanitize_header_value("Set-Cookie", "sid=sess_synthetic_xyz123; HttpOnly; Secure");
    let (cookie, _) = sanitize_header_value("Cookie", "sid=sess_synthetic_xyz123; theme=dark");
    let cookie_fp = fingerprint_secret("sess_synthetic_xyz123");
    assert!(set_cookie.contains(&cookie_fp));
    assert!(cookie.contains(&cookie_fp));
    assert!(!cookie.contains("sess_synthetic_xyz123"));
    assert!(cookie.contains("theme=[REDACTED:"));
}
