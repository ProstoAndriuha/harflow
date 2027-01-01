use std::fmt;

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
    "x-goog-api-key",
    "api-key",
    "token",
    "x-session-id",
    "www-authenticate",
    "proxy-authenticate",
];

const NON_SECRET_KEY_ALLOWLIST: &[&str] = &[
    "token_type",
    "page_token",
    "next_page_token",
    "prev_page_token",
    "sync_token",
    "continuation_token",
    "grant_type",
    "expires_in",
    "scope",
];

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "private_key",
    "session_token",
    "csrf_token",
    "auth_token",
    "bearer_token",
    "session_id",
    "token",
];

const SENSITIVE_KEY_SUFFIXES: &[&str] = &[
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_api_key",
    "_apikey",
    "_private_key",
    "_session_id",
];

/// Wrapper around a redacted secret that guarantees the raw value cannot leak through `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedValue {
    kind: String,
    fingerprint: String,
}

/// Computes a deterministic 8-hex correlation fingerprint for a string without storing the raw input.
#[must_use]
pub fn fingerprint_secret(raw: &str) -> String {
    format!("{:08x}", fnv1a_64(raw.as_bytes()))
}

impl RedactedValue {
    /// Creates a deterministic redacted placeholder for correlation without retaining the secret.
    #[must_use]
    pub fn from_secret(kind: impl Into<String>, raw_secret: &str) -> Self {
        Self {
            kind: kind.into(),
            fingerprint: fingerprint_secret(raw_secret),
        }
    }

    /// Formats the canonical redacted token marker.
    #[must_use]
    pub fn marker(&self) -> String {
        format!("[REDACTED:{}:{}]", self.kind, self.fingerprint)
    }
}

impl fmt::Debug for RedactedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.marker())
    }
}

impl fmt::Display for RedactedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.marker())
    }
}

const SENSITIVE_HEADER_SUFFIXES: &[&str] = &[
    "-token",
    "-secret",
    "-api-key",
    "-apikey",
    "-auth",
    "-password",
    "-passwd",
    "-session",
    "-session-id",
    "-credential",
];

/// Returns true if an HTTP header name holds credentials or session tokens.
#[must_use]
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if SENSITIVE_HEADERS.contains(&lower.as_str()) {
        return true;
    }
    let normalized = normalize_key_snake(&lower);
    let stripped = normalized.strip_prefix("x_").unwrap_or(&normalized);
    if NON_SECRET_KEY_ALLOWLIST.contains(&stripped) {
        return false;
    }
    SENSITIVE_HEADER_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Normalizes `camelCase`, `kebab-case`, and `snake_case` key names into canonical lowercase `snake_case`.
#[must_use]
pub fn normalize_key_snake(key: &str) -> String {
    let trimmed = key.trim();
    let mut out = String::with_capacity(trimmed.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in trimmed.chars() {
        if ch == '-' || ch == '_' || ch == ' ' {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            prev_lower_or_digit = false;
        } else if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    out
}

/// Returns true if a JSON field, form key, or query parameter name likely holds a secret.
#[must_use]
pub fn is_sensitive_key_name(key: &str) -> bool {
    let normalized = normalize_key_snake(key);
    if NON_SECRET_KEY_ALLOWLIST.contains(&normalized.as_str()) {
        return false;
    }
    if SENSITIVE_KEYS.contains(&normalized.as_str()) {
        return true;
    }
    SENSITIVE_KEY_SUFFIXES
        .iter()
        .any(|suffix| normalized.ends_with(suffix))
}

/// Returns `true` when `s` is already a HARFlow redaction marker.
#[must_use]
pub fn is_already_redacted(s: &str) -> bool {
    parse_redacted_marker(s).is_some()
}

/// Parses a canonical HARFlow redaction marker (`[REDACTED:<kind>:<fingerprint>]`) into `(kind, fingerprint)`.
#[must_use]
pub fn parse_redacted_marker(value: &str) -> Option<(&str, &str)> {
    let inner = value.trim().strip_prefix("[REDACTED:")?.strip_suffix(']')?;
    let (kind, fingerprint) = inner.rsplit_once(':')?;
    if kind.is_empty() || fingerprint.is_empty() {
        return None;
    }
    Some((kind, fingerprint))
}

fn split_auth_scheme(raw: &str) -> Option<(&'static str, &str)> {
    let trimmed = raw.trim();
    for (prefix, scheme) in [
        ("bearer ", "bearer"),
        ("basic ", "basic"),
        ("digest ", "digest"),
    ] {
        if trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            return Some((scheme, trimmed[prefix.len()..].trim()));
        }
    }
    None
}

/// Detects secret-shaped string values (`Bearer`, `Basic`, `Digest`, or 3-segment JWT)
/// and returns a deterministic redacted placeholder when matched.
#[must_use]
pub fn sanitize_secret_like_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_already_redacted(trimmed) {
        return None;
    }

    if let Some((scheme, secret)) = split_auth_scheme(trimmed) {
        if !secret.is_empty() && !secret.to_ascii_lowercase().starts_with("[redacted:") {
            let kind = match scheme {
                "bearer" => "bearer_token",
                "basic" => "basic_auth",
                "digest" => "digest_auth",
                _ => scheme,
            };
            return Some(RedactedValue::from_secret(kind, secret).marker());
        }
        return None;
    }

    if looks_like_jwt(trimmed) {
        return Some(RedactedValue::from_secret("jwt_token", trimmed).marker());
    }

    None
}

fn looks_like_jwt(candidate: &str) -> bool {
    let mut parts = candidate.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };

    if h.len() < 8 || p.len() < 8 || s.len() < 8 {
        return false;
    }
    if ![h, p, s].iter().all(|seg| {
        seg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return false;
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(h)
        .or_else(|_| URL_SAFE.decode(h))
        .ok();
    match decoded.and_then(|bytes| String::from_utf8(bytes).ok()) {
        Some(text) => text.trim_start().starts_with('{'),
        None => false,
    }
}

/// Redacts all cookie values inside a `Cookie` header while preserving cookie names and order.
#[must_use]
pub fn sanitize_cookie_header(raw: &str) -> (String, Vec<(String, String)>, usize) {
    let mut formatted_parts = Vec::new();
    let mut pairs = Vec::new();
    let mut count = 0usize;

    for segment in raw.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, val)) = trimmed.split_once('=') {
            let clean_name = name.trim().to_string();
            let clean_val = val.trim();
            let redacted = if is_already_redacted(clean_val) {
                clean_val.to_string()
            } else {
                count += 1;
                RedactedValue::from_secret("cookie", clean_val).marker()
            };
            formatted_parts.push(format!("{clean_name}={redacted}"));
            pairs.push((clean_name, redacted));
        } else {
            let redacted = if is_already_redacted(trimmed) {
                trimmed.to_string()
            } else {
                count += 1;
                RedactedValue::from_secret("cookie", trimmed).marker()
            };
            formatted_parts.push(redacted);
        }
    }

    (formatted_parts.join("; "), pairs, count)
}

/// Redacts the cookie value inside a `Set-Cookie` header using the `"cookie"` kind so
/// `Set-Cookie` and subsequent `Cookie` headers share identical fingerprints, while preserving attributes.
#[must_use]
pub fn sanitize_set_cookie_header(raw: &str) -> (String, Option<(String, String)>, usize) {
    let (first, attrs) = match raw.split_once(';') {
        Some((f, r)) => (f.trim(), Some(r.trim())),
        None => (raw.trim(), None),
    };

    if let Some((name, val)) = first.split_once('=') {
        let clean_name = name.trim().to_string();
        let clean_val = val.trim();
        let (redacted, count) = if is_already_redacted(clean_val) {
            (clean_val.to_string(), 0)
        } else {
            (RedactedValue::from_secret("cookie", clean_val).marker(), 1)
        };
        let rebuilt = match attrs {
            Some(rest) if !rest.is_empty() => format!("{clean_name}={redacted}; {rest}"),
            _ => format!("{clean_name}={redacted}"),
        };
        (rebuilt, Some((clean_name, redacted)), count)
    } else if is_already_redacted(raw) {
        (raw.to_string(), None, 0)
    } else {
        (RedactedValue::from_secret("cookie", raw).marker(), None, 1)
    }
}

/// Sanitizes an `application/x-www-form-urlencoded` body while preserving field order and duplicates.
#[must_use]
pub fn sanitize_form_urlencoded(raw: &str) -> (String, Vec<(String, String)>, usize) {
    let mut pairs = Vec::new();
    let mut serialized = Vec::new();
    let mut count = 0usize;

    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let decoded_key = percent_decode_form(raw_key);
        let decoded_val = percent_decode_form(raw_val);

        let clean_val = if is_already_redacted(&decoded_val) {
            decoded_val
        } else if is_sensitive_key_name(&decoded_key) {
            count += 1;
            RedactedValue::from_secret(normalize_key_snake(&decoded_key), &decoded_val).marker()
        } else if let Some(secret_redacted) = sanitize_secret_like_string(&decoded_val) {
            count += 1;
            secret_redacted
        } else {
            decoded_val
        };

        serialized.push(if raw_val.is_empty() && !pair.contains('=') {
            raw_key.to_string()
        } else {
            format!("{raw_key}={clean_val}")
        });
        pairs.push((decoded_key, clean_val));
    }

    (serialized.join("&"), pairs, count)
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Redacts a header value when the header name is sensitive or when the value matches a secret pattern.
#[must_use]
pub fn sanitize_header_value(name: &str, value: &str) -> (String, bool) {
    let lower_name = name.trim().to_ascii_lowercase();
    if lower_name == "cookie" {
        let (clean, _, count) = sanitize_cookie_header(value);
        return (clean, count > 0);
    }
    if lower_name == "set-cookie" {
        let (clean, _, count) = sanitize_set_cookie_header(value);
        return (clean, count > 0);
    }

    if is_sensitive_header_name(name) {
        if is_already_redacted(value) {
            return (value.to_string(), false);
        }
        let base_kind = lower_name.replace('-', "_");
        if matches!(lower_name.as_str(), "authorization" | "proxy-authorization") {
            if let Some((scheme, secret)) = split_auth_scheme(value) {
                if secret.to_ascii_lowercase().starts_with("[redacted:") {
                    return (value.to_string(), false);
                }
                if !secret.is_empty() {
                    return (
                        RedactedValue::from_secret(format!("{base_kind}_{scheme}"), secret)
                            .marker(),
                        true,
                    );
                }
            }
        } else if let Some(redacted) = sanitize_secret_like_string(value) {
            return (redacted, true);
        }
        return (RedactedValue::from_secret(base_kind, value).marker(), true);
    }

    if let Some(redacted) = sanitize_secret_like_string(value) {
        return (redacted, true);
    }

    (value.to_string(), false)
}

/// Redacts a query parameter value when its key is sensitive (after percent-decoding)
/// or its value looks like a secret token.
#[must_use]
pub fn sanitize_query_param(name: &str, value: &str) -> (String, bool) {
    let decoded_name = percent_decode_form(name);
    let decoded_value = percent_decode_form(value);
    if is_already_redacted(value) || is_already_redacted(&decoded_value) {
        return (value.to_string(), false);
    }
    if is_sensitive_key_name(&decoded_name) {
        let kind = normalize_key_snake(&decoded_name);
        return (
            RedactedValue::from_secret(kind, &decoded_value).marker(),
            true,
        );
    }
    if let Some(redacted) =
        sanitize_secret_like_string(value).or_else(|| sanitize_secret_like_string(&decoded_value))
    {
        return (redacted, true);
    }
    (value.to_string(), false)
}

/// Recursively sanitizes a JSON tree, returning the clean JSON value and redaction count.
#[must_use]
pub fn sanitize_json_value(input: &Value) -> (Value, usize) {
    match input {
        Value::Object(map) => {
            let mut count = 0usize;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key_name(k) {
                    if v.as_str().is_some_and(is_already_redacted) {
                        out.insert(k.clone(), v.clone());
                    } else {
                        let raw = v
                            .as_str()
                            .map_or_else(|| v.to_string(), ToString::to_string);
                        let marker =
                            RedactedValue::from_secret(normalize_key_snake(k), &raw).marker();
                        out.insert(k.clone(), Value::String(marker));
                        count += 1;
                    }
                } else {
                    let (clean_child, child_count) = sanitize_json_value(v);
                    count += child_count;
                    out.insert(k.clone(), clean_child);
                }
            }
            (Value::Object(out), count)
        }
        Value::Array(items) => {
            let mut count = 0usize;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (clean_item, item_count) = sanitize_json_value(item);
                count += item_count;
                out.push(clean_item);
            }
            (Value::Array(out), count)
        }
        Value::String(s) => {
            if let Some(redacted) = sanitize_secret_like_string(s) {
                (Value::String(redacted), 1)
            } else {
                (Value::String(s.clone()), 0)
            }
        }
        _ => (input.clone(), 0),
    }
}

/// Sanitizes a WebSocket JSON tree, including nested JSON-encoded string frames
/// such as SockJS `a["{\"token\":\"...\"}"]`.
fn sanitize_ws_json_value(input: &Value) -> (Value, usize) {
    let (sanitized, mut count) = sanitize_json_value(input);
    match sanitized {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(ref s) => {
                        let trimmed = s.trim();
                        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
                        {
                            if let Ok(nested) = serde_json::from_str::<Value>(trimmed) {
                                let (clean_nested, nested_count) = sanitize_json_value(&nested);
                                if nested_count > 0 {
                                    count += nested_count;
                                    out.push(Value::String(clean_nested.to_string()));
                                    continue;
                                }
                            }
                        }
                        out.push(item);
                    }
                    other => out.push(other),
                }
            }
            (Value::Array(out), count)
        }
        other => (other, count),
    }
}

/// Attempts to parse an envelope-prefixed (and optionally NUL-terminated) JSON
/// payload such as Socket.IO `42["auth",{"token":"..."}]` or SockJS `a[...]`.
fn try_sanitize_enveloped_json(payload: &str) -> Option<(String, usize)> {
    let stripped_end = payload.trim_end_matches(['\0', '\r', '\n', ' ', '\t']);
    let suffix = &payload[stripped_end.len()..];
    let expected_open = match stripped_end.as_bytes().last().copied() {
        Some(b'}') => b'{',
        Some(b']') => b'[',
        _ => return None,
    };

    let mut attempts = 0usize;
    for (idx, byte) in stripped_end.bytes().enumerate() {
        if byte != expected_open {
            continue;
        }
        attempts += 1;
        if attempts > 16 {
            break;
        }
        let candidate = &stripped_end[idx..];
        if let Ok(parsed) = serde_json::from_str::<Value>(candidate) {
            let (clean, count) = sanitize_ws_json_value(&parsed);
            if count > 0 {
                let prefix = &stripped_end[..idx];
                return Some((format!("{prefix}{clean}{suffix}"), count));
            }
            return Some((payload.to_string(), 0));
        }
    }
    None
}

fn sanitize_inline_text_secrets(payload: &str) -> (String, usize) {
    let mut total = 0usize;
    let mut lines_out = Vec::new();
    let has_newlines = payload.contains('\n');
    for line in payload.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        let cr = &line[trimmed.len()..];
        // Handle header-like lines (e.g. STOMP `authorization:Bearer ...` or `passcode:...`).
        if let Some((raw_k, raw_v)) = trimmed.split_once(':') {
            let key = raw_k.trim();
            if !key.is_empty() && !key.contains(char::is_whitespace) {
                let val_trimmed = raw_v.trim_start();
                let leading_ws = &raw_v[..raw_v.len() - val_trimmed.len()];
                let clean_val = val_trimmed.trim_end_matches('\0');
                let trailing_nul = &val_trimmed[clean_val.len()..];
                if !clean_val.is_empty() && !is_already_redacted(clean_val) {
                    if is_sensitive_header_name(key) {
                        let (redacted, changed) = sanitize_header_value(key, clean_val);
                        if changed {
                            total += 1;
                            lines_out
                                .push(format!("{raw_k}:{leading_ws}{redacted}{trailing_nul}{cr}"));
                            continue;
                        }
                    } else if is_sensitive_key_name(key) || key.eq_ignore_ascii_case("passcode") {
                        total += 1;
                        let marker =
                            RedactedValue::from_secret(normalize_key_snake(key), clean_val)
                                .marker();
                        lines_out.push(format!("{raw_k}:{leading_ws}{marker}{trailing_nul}{cr}"));
                        continue;
                    }
                }
            }
        }

        // Handle key=value query/form-style segments.
        if trimmed.contains('=') && !trimmed.contains(char::is_whitespace) {
            let (clean_form, _, count) = sanitize_form_urlencoded(trimmed);
            if count > 0 {
                total += count;
                lines_out.push(format!("{clean_form}{cr}"));
                continue;
            }
        }

        // Scan whitespace-delimited tokens for `Bearer <tok>`, `Basic <tok>`, `Digest <tok>`,
        // raw JWTs, or `key=value` assignments.
        let mut rebuilt = String::with_capacity(trimmed.len());
        let mut cursor = 0usize;
        let bytes = trimmed.as_bytes();
        while cursor < bytes.len() {
            if bytes[cursor].is_ascii_whitespace() {
                rebuilt.push(bytes[cursor] as char);
                cursor += 1;
                continue;
            }
            let start = cursor;
            while cursor < bytes.len() && !bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let token = &trimmed[start..cursor];
            if token.eq_ignore_ascii_case("bearer")
                || token.eq_ignore_ascii_case("basic")
                || token.eq_ignore_ascii_case("digest")
            {
                let ws_start = cursor;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                let secret_start = cursor;
                while cursor < bytes.len() && !bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                let secret = &trimmed[secret_start..cursor];
                let candidate = format!("{token} {secret}");
                if let Some(redacted) = sanitize_secret_like_string(&candidate) {
                    total += 1;
                    rebuilt.push_str(&redacted);
                } else {
                    rebuilt.push_str(&trimmed[start..ws_start]);
                    rebuilt.push_str(&trimmed[ws_start..cursor]);
                }
                continue;
            }
            if let Some((k, v)) = token.split_once('=') {
                let (clean_v, changed) = sanitize_query_param(k, v);
                if changed {
                    total += 1;
                    rebuilt.push_str(k);
                    rebuilt.push('=');
                    rebuilt.push_str(&clean_v);
                    continue;
                }
            }
            if let Some(redacted) = sanitize_secret_like_string(token) {
                total += 1;
                rebuilt.push_str(&redacted);
            } else {
                rebuilt.push_str(token);
            }
        }
        lines_out.push(format!("{rebuilt}{cr}"));
    }

    if total == 0 {
        (payload.to_string(), 0)
    } else if has_newlines {
        (lines_out.join("\n"), total)
    } else {
        (lines_out.into_iter().next().unwrap_or_default(), total)
    }
}

fn sanitize_single_ws_text_frame(payload: &str) -> (String, usize) {
    if let Ok(parsed) = serde_json::from_str::<Value>(payload) {
        let (clean, count) = sanitize_ws_json_value(&parsed);
        return if count > 0 {
            (clean.to_string(), count)
        } else {
            (payload.to_string(), 0)
        };
    }
    if let Some((clean, count)) = try_sanitize_enveloped_json(payload) {
        return (clean, count);
    }
    if let Some(redacted) = sanitize_secret_like_string(payload) {
        return (redacted, 1);
    }
    sanitize_inline_text_secrets(payload)
}

/// Redacts secrets from a WebSocket text payload before storage: whole-payload
/// JSON, SignalR `\x1e`-delimited JSON frames, envelope-prefixed JSON frames
/// (e.g. Socket.IO `42["auth",{"token":"..."}]` and SockJS `a[...]`), auth
/// tokens, and key/value credentials.
#[must_use]
pub fn sanitize_ws_text_payload(payload: &str) -> (String, usize) {
    if payload.contains('\x1e') {
        let mut total = 0usize;
        let parts: Vec<String> = payload
            .split('\x1e')
            .map(|segment| {
                if segment.is_empty() {
                    String::new()
                } else {
                    let (clean, count) = sanitize_single_ws_text_frame(segment);
                    total += count;
                    clean
                }
            })
            .collect();
        return if total > 0 {
            (parts.join("\x1e"), total)
        } else {
            (payload.to_string(), 0)
        };
    }
    sanitize_single_ws_text_frame(payload)
}

/// Checks text exports (SDKs, reports) for obvious unredacted secret header/token leaks.
#[must_use]
pub fn contains_unredacted_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for line in lower.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("authorization:") {
            if !rest.contains("[redacted:") {
                return true;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("bearer ") {
            if !rest.starts_with("[redacted:") && rest.len() > 8 {
                return true;
            }
        }
    }
    false
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash & 0xffff_ffff
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_synthetic_jwt() -> String {
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"hf_user_01","scope":"read"}"#);
        format!("{hdr}.{payload}.syntheticSig12345")
    }

    #[test]
    fn redacted_value_never_exposes_raw_secret_in_debug_or_display() {
        let secret = "hf_synthetic_super_secret_value_12345";
        let redacted = RedactedValue::from_secret("authorization", secret);
        let debug_str = format!("{redacted:?}");
        let display_str = format!("{redacted}");
        assert!(!debug_str.contains(secret));
        assert!(!display_str.contains(secret));
        assert!(display_str.starts_with("[REDACTED:authorization:"));
    }

    #[test]
    fn sanitizes_headers_and_nested_json_deterministically() {
        let (clean_auth, changed) =
            sanitize_header_value("Authorization", "Bearer hf_synthetic_abc");
        assert!(changed);
        assert!(!clean_auth.contains("hf_synthetic_abc"));

        let payload = serde_json::json!({
            "user": "alice",
            "access_token": "hf_synthetic_access_999",
            "nested": { "password": "hf_synthetic_password" }
        });
        let (sanitized, count) = sanitize_json_value(&payload);
        assert_eq!(count, 2);
        let serialized = sanitized.to_string();
        assert!(!serialized.contains("hf_synthetic_access_999"));
        assert!(!serialized.contains("hf_synthetic_password"));
        assert!(serialized.contains("alice"));
    }

    #[test]
    fn detects_jwt_basic_and_preserves_pagination_tokens() {
        let jwt = make_synthetic_jwt();
        let (clean_query, q_changed) = sanitize_query_param("state_blob", &jwt);
        assert!(q_changed);
        assert!(!clean_query.contains(&jwt));
        assert!(clean_query.starts_with("[REDACTED:jwt_token:"));

        let json_with_jwt = serde_json::json!({
            "data": jwt,
            "page_token": "cursor_page_2",
            "next_page_token": "cursor_page_3"
        });
        let (clean_json, count) = sanitize_json_value(&json_with_jwt);
        assert_eq!(count, 1);
        assert_eq!(clean_json["page_token"], "cursor_page_2");
        assert_eq!(clean_json["next_page_token"], "cursor_page_3");

        let (reclean, recount) = sanitize_json_value(&clean_json);
        assert_eq!(reclean, clean_json);
        assert_eq!(recount, 0);

        let (basic, b_changed) = sanitize_header_value("X-Proxy-Auth", "Basic dXNlcjpwYXNz");
        assert!(b_changed);
        assert!(basic.starts_with("[REDACTED:basic_auth:"));
    }

    #[test]
    fn correlates_set_cookie_and_cookie_fingerprints_and_redacts_form_bodies() {
        let (set_cookie_hdr, set_pair, sc_count) =
            sanitize_set_cookie_header("sid=hf_synthetic_sess_77; HttpOnly; Secure");
        let (cookie_hdr, cookie_pairs, c_count) =
            sanitize_cookie_header("sid=hf_synthetic_sess_77; theme=dark");

        assert_eq!(sc_count, 1);
        assert_eq!(c_count, 2);
        assert!(set_cookie_hdr.contains("; HttpOnly; Secure"));
        assert!(!set_cookie_hdr.contains("hf_synthetic_sess_77"));
        assert!(!cookie_hdr.contains("hf_synthetic_sess_77"));
        assert_eq!(set_pair.expect("pair").1, cookie_pairs[0].1);

        let form = "grant_type=password&password=hf_synthetic_pw&client_secret=hf_synthetic_cs&tag=a&tag=b";
        let (clean_form, pairs, form_count) = sanitize_form_urlencoded(form);
        assert_eq!(form_count, 2);
        assert!(!clean_form.contains("hf_synthetic_pw"));
        assert!(!clean_form.contains("hf_synthetic_cs"));
        assert_eq!(pairs[0], ("grant_type".into(), "password".into()));
        assert_eq!(pairs[3], ("tag".into(), "a".into()));
        assert_eq!(pairs[4], ("tag".into(), "b".into()));
    }

    #[test]
    fn correlates_json_access_token_and_bearer_header_fingerprints() {
        let token = "hf_synthetic_Tok_42";
        let (clean_json, j_count) =
            sanitize_json_value(&serde_json::json!({ "access_token": token }));
        assert_eq!(j_count, 1);
        let json_marker = clean_json["access_token"].as_str().expect("json marker");

        let (clean_hdr, h_changed) =
            sanitize_header_value("Authorization", &format!("Bearer {token}"));
        assert!(h_changed);
        assert!(!clean_hdr.contains(token));

        let (j_kind, j_fp) = parse_redacted_marker(json_marker).expect("parse json marker");
        let (h_kind, h_fp) = parse_redacted_marker(&clean_hdr).expect("parse hdr marker");
        assert_eq!(j_kind, "access_token");
        assert_eq!(h_kind, "authorization_bearer");
        assert_eq!(j_fp, h_fp);
        assert!(parse_redacted_marker("plain-value").is_none());
    }

    #[test]
    fn handles_multibyte_utf8_strings_without_panicking() {
        let utf8_text = "ほっぺの　りょうがわに\nちいさい　でんきぶくろを　もつ。";
        assert!(sanitize_secret_like_string(utf8_text).is_none());
        let (val, count) = sanitize_json_value(&serde_json::json!({ "flavor_text": utf8_text }));
        assert_eq!(count, 0);
        assert_eq!(val["flavor_text"], utf8_text);
    }

    #[test]
    fn redacts_camelcase_keys_and_preserves_camelcase_pagination_tokens() {
        let payload = serde_json::json!({
            "accessToken": "hf_synthetic_opaque_tok",
            "refreshToken": "hf_synthetic_refresh_tok",
            "nextPageToken": "cursor_2",
            "tokenType": "Bearer"
        });
        let (clean, count) = sanitize_json_value(&payload);
        assert_eq!(count, 2);
        let access_marker = clean["accessToken"].as_str().expect("redacted accessToken");
        assert!(access_marker.starts_with("[REDACTED:access_token:"));
        assert!(clean["refreshToken"]
            .as_str()
            .expect("redacted refreshToken")
            .starts_with("[REDACTED:refresh_token:"));
        assert_eq!(clean["nextPageToken"], "cursor_2");
        assert_eq!(clean["tokenType"], "Bearer");
    }

    #[test]
    fn percent_decodes_query_param_names_and_values_before_redaction() {
        let (clean, changed) = sanitize_query_param("to%6ben", "hf_synthetic_encoded_tok");
        assert!(changed);
        assert!(clean.starts_with("[REDACTED:token:"), "{clean}");
        assert!(!clean.contains("hf_synthetic_encoded_tok"));

        let (clean_key, changed_key) =
            sanitize_query_param("api%5Fkey", "hf_synthetic_encoded_key");
        assert!(changed_key);
        assert!(clean_key.starts_with("[REDACTED:api_key:"), "{clean_key}");

        let (clean_bearer, changed_bearer) =
            sanitize_query_param("auth", "Bearer%20hf_synthetic_bearer_tok");
        assert!(changed_bearer);
        assert!(
            clean_bearer.starts_with("[REDACTED:bearer_token:"),
            "{clean_bearer}"
        );
        assert!(!clean_bearer.contains("hf_synthetic_bearer_tok"));

        let (benign, benign_changed) = sanitize_query_param("page", "2");
        assert!(!benign_changed);
        assert_eq!(benign, "2");
    }

    #[test]
    fn sanitizes_enveloped_websocket_text_frames() {
        let sio_sample = "hf_synthetic_sio_tok";
        let socketio = format!(r#"42["auth",{{"token":"{sio_sample}","room":"lobby"}}]"#);
        let (clean_sio, count_sio) = sanitize_ws_text_payload(&socketio);
        assert_eq!(count_sio, 1);
        assert!(clean_sio.starts_with("42["), "{clean_sio}");
        assert!(clean_sio.contains("[REDACTED:token:"), "{clean_sio}");
        assert!(clean_sio.contains("\"room\":\"lobby\""), "{clean_sio}");
        assert!(!clean_sio.contains(sio_sample));

        let ns_sample = "hf_synthetic_ns_key";
        let namespaced = format!(r#"42/admin,7["login",{{"apiKey":"{ns_sample}"}}]"#);
        let (clean_ns, count_ns) = sanitize_ws_text_payload(&namespaced);
        assert_eq!(count_ns, 1);
        assert!(clean_ns.starts_with("42/admin,7["), "{clean_ns}");
        assert!(!clean_ns.contains(ns_sample));

        let signalr = "{\"type\":1,\"arguments\":[{\"token\":\"hf_synthetic_sr_tok\"}]}\x1e";
        let (clean_sr, count_sr) = sanitize_ws_text_payload(signalr);
        assert_eq!(count_sr, 1);
        assert!(clean_sr.ends_with('\x1e'));
        assert!(!clean_sr.contains("hf_synthetic_sr_tok"));

        let sockjs = r#"a["{\"token\":\"hf_synthetic_sjs_tok\",\"ok\":true}"]"#;
        let (clean_sjs, count_sjs) = sanitize_ws_text_payload(sockjs);
        assert_eq!(count_sjs, 1);
        assert!(clean_sjs.starts_with("a["), "{clean_sjs}");
        assert!(!clean_sjs.contains("hf_synthetic_sjs_tok"));

        let stomp = "CONNECT\npasscode:hf_synthetic_stomp_pw\nlogin:guest\n\n\0";
        let (clean_stomp, count_stomp) = sanitize_ws_text_payload(stomp);
        assert_eq!(count_stomp, 1);
        assert!(!clean_stomp.contains("hf_synthetic_stomp_pw"));
        assert!(clean_stomp.contains("login:guest"));

        let (plain, plain_count) = sanitize_ws_text_payload("Hello, WebSockets!");
        assert_eq!(plain_count, 0);
        assert_eq!(plain, "Hello, WebSockets!");
    }
}
