use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;

use serde_json::{json, Value};
use uuid::Uuid;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_harflow")
}

const SYNTHETIC_SECRET: &str = "hf_synthetic_cdp_secret";

// ---------------------------------------------------------------------------
// Minimal fake Chrome: DevTools HTTP endpoint + CDP over WebSocket.
// ---------------------------------------------------------------------------

fn encode_server_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let mut frame = vec![0x81u8];
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

fn parse_client_frame(buf: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0F;
    let masked = buf[1] & 0x80 != 0;
    let indicator = buf[1] & 0x7F;
    let mut offset = 2usize;
    let len = match indicator {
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
    let key = if masked {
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
    if buf.len() < offset + len {
        return None;
    }
    let mut payload = buf[offset..offset + len].to_vec();
    if let Some(key) = key {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[i % 4];
        }
    }
    Some((opcode, payload, offset + len))
}

fn read_client_message(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some((opcode, payload, consumed)) = parse_client_frame(buf) {
            buf.drain(..consumed);
            if opcode == 8 {
                return None;
            }
            if opcode == 0x1 || opcode == 0x2 {
                return Some(String::from_utf8_lossy(&payload).into_owned());
            }
            continue;
        }
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
}

fn navigation_events() -> Vec<Value> {
    vec![
        json!({
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": "r1",
                "wallTime": 1_700_000_000.0,
                "timestamp": 10.0,
                "request": {
                    "method": "GET",
                    "url": "https://app.example.test/api/items",
                    "headers": { "Authorization": format!("Bearer {SYNTHETIC_SECRET}") }
                }
            }
        }),
        json!({
            "method": "Network.responseReceived",
            "params": {
                "requestId": "r1",
                "timestamp": 10.2,
                "response": {
                    "status": 200,
                    "statusText": "OK",
                    "mimeType": "application/json",
                    "url": "https://app.example.test/api/items",
                    "headers": { "Content-Type": "application/json" }
                }
            }
        }),
        json!({
            "method": "Network.loadingFinished",
            "params": { "requestId": "r1", "timestamp": 10.3, "encodedDataLength": 13 }
        }),
        json!({
            "method": "Network.webSocketCreated",
            "params": {
                "requestId": "ws1",
                "wallTime": 1_700_000_000.5,
                "url": format!("wss://app.example.test/stream?token={SYNTHETIC_SECRET}")
            }
        }),
        json!({
            "method": "Network.webSocketFrameReceived",
            "params": {
                "requestId": "ws1",
                "timestamp": 11.0,
                "response": {
                    "opcode": 1,
                    "payloadData": format!(
                        "{{\"access_token\":\"{SYNTHETIC_SECRET}\",\"tick\":1}}"
                    )
                }
            }
        }),
    ]
}

fn discovery_value() -> Value {
    json!([
        {
            "index": 0, "kind": "tab", "tag": "div", "href": null,
            "text": "Live prices", "ariaLabel": "", "role": "tab",
            "disabled": false, "visible": true
        },
        {
            "index": 1, "kind": "button", "tag": "button", "href": null,
            "text": "Delete account", "ariaLabel": "", "role": "",
            "disabled": false, "visible": true
        },
        {
            "index": 2, "kind": "link", "tag": "a", "href": "/other",
            "text": "Other page", "ariaLabel": "", "role": "",
            "disabled": false, "visible": true
        }
    ])
}

fn evaluate_result(expression: &str) -> Value {
    if expression.contains("el.click()") {
        json!({ "result": { "type": "boolean", "value": true } })
    } else if expression.contains("querySelectorAll") {
        json!({ "result": { "type": "object", "value": discovery_value() } })
    } else if expression.contains("location.href") {
        json!({ "result": { "type": "string", "value": "https://app.example.test/" } })
    } else if expression.contains("readyState") {
        json!({ "result": { "type": "string", "value": "complete|3|42" } })
    } else {
        json!({ "result": { "type": "undefined" } })
    }
}

fn handle_connection(mut stream: TcpStream, port: u16, extra_events: Vec<Value>) {
    // Read the HTTP request head, keeping any leftover bytes for WS frames.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
    }
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut leftover: Vec<u8> = buf[head_end + 4..].to_vec();

    if head.contains("/json/list") {
        let body = json!([{
            "type": "page",
            "title": "Fake",
            "url": "https://app.example.test/",
            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/fake-1")
        }])
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        return;
    }

    if head.to_ascii_lowercase().contains("upgrade: websocket") {
        let _ = stream.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        );
        while let Some(message) = read_client_message(&mut stream, &mut leftover) {
            let Ok(command) = serde_json::from_str::<Value>(&message) else {
                continue;
            };
            let id = command.get("id").cloned().unwrap_or(Value::Null);
            let method = command
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let result = match method.as_str() {
                "Page.navigate" => {
                    for event in navigation_events().into_iter().chain(extra_events.clone()) {
                        let frame = encode_server_text_frame(&event.to_string());
                        if stream.write_all(&frame).is_err() {
                            return;
                        }
                    }
                    json!({ "frameId": "frame-1" })
                }
                "Runtime.evaluate" => {
                    let expression = command
                        .get("params")
                        .and_then(|p| p.get("expression"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    evaluate_result(expression)
                }
                "Network.getResponseBody" => {
                    json!({ "body": "{\"items\":[]}", "base64Encoded": false })
                }
                _ => json!({}),
            };
            let response = json!({ "id": id, "result": result }).to_string();
            if stream
                .write_all(&encode_server_text_frame(&response))
                .is_err()
            {
                return;
            }
        }
    }
}

fn spawn_fake_chrome_with_events(extra_events: Vec<Value>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake chrome");
    let port = listener.local_addr().expect("fake chrome addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let events = extra_events.clone();
                    // Handle each connection on its own thread so a
                    // long-lived WebSocket connection does not block the
                    // HTTP endpoint (slower scheduling on Windows makes the
                    // sequential version flaky there).
                    std::thread::spawn(move || handle_connection(stream, port, events));
                }
                Err(_) => break,
            }
        }
    });
    port
}

fn spawn_fake_chrome() -> u16 {
    spawn_fake_chrome_with_events(Vec::new())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn capture_help_lists_explore_and_cdp_flags() {
    let out = Command::new(bin_path())
        .args(["capture", "--help"])
        .output()
        .expect("run capture --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--explore",
        "--cdp-url",
        "--max-clicks",
        "--max-depth",
        "--same-origin",
    ] {
        assert!(stdout.contains(flag), "help missing {flag}:\n{stdout}");
    }
}

#[test]
fn capture_invalid_url_exits_2() {
    let out = Command::new(bin_path())
        .args([
            "capture",
            "notaurl",
            "--explore",
            "--project",
            &std::env::temp_dir()
                .join(format!("harflow_cap_bad_{}", Uuid::new_v4()))
                .to_string_lossy(),
        ])
        .output()
        .expect("run capture with invalid url");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("http://"), "stderr: {stderr}");
}

#[test]
fn capture_unreachable_cdp_exits_1_without_hanging() {
    // Bind then drop a listener to obtain a port nothing listens on.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe");
        listener.local_addr().expect("probe addr").port()
    };
    let out = Command::new(bin_path())
        .args([
            "capture",
            "https://example.test/",
            "--explore",
            "--cdp-url",
            &format!("http://127.0.0.1:{port}"),
            "--project",
            &std::env::temp_dir()
                .join(format!("harflow_cap_down_{}", Uuid::new_v4()))
                .to_string_lossy(),
        ])
        .output()
        .expect("run capture with unreachable cdp");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("CDP"), "stderr: {stderr}");
}

#[test]
fn capture_explore_via_fake_cdp_redacts_before_saving() {
    let port = spawn_fake_chrome();
    let project_dir = std::env::temp_dir().join(format!("harflow_cap_{}", Uuid::new_v4()));

    let out = Command::new(bin_path())
        .args([
            "capture",
            "https://app.example.test/",
            "--explore",
            "--cdp-url",
            &format!("http://127.0.0.1:{port}"),
            "--project",
            project_dir.to_str().expect("project path"),
            "--quiet-window-ms",
            "30",
            "--json",
        ])
        .output()
        .expect("run capture --explore against fake chrome");
    assert!(
        out.status.success(),
        "capture stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    let summary: Value = serde_json::from_slice(&out.stdout).expect("capture json summary");
    assert_eq!(summary["mode"], "explore");
    assert_eq!(summary["attachedViaCdp"], true);
    assert!(
        summary["httpEntries"].as_u64().unwrap_or(0) >= 1,
        "summary: {summary}"
    );
    assert!(
        summary["webSocketMessages"].as_u64().unwrap_or(0) >= 1,
        "summary: {summary}"
    );
    assert!(
        summary["clicksUsed"].as_u64().unwrap_or(0) >= 2,
        "expected tab click + link navigation, summary: {summary}"
    );
    assert!(
        summary["destructiveSkipped"].as_u64().unwrap_or(0) >= 1,
        "summary: {summary}"
    );
    let pages: Vec<&str> = summary["pagesVisited"]
        .as_array()
        .expect("pages array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        pages.contains(&"https://app.example.test/other"),
        "pages: {pages:?}"
    );

    // Project was created and analyzed through the normal pipeline.
    assert!(project_dir.join("project.json").exists());
    assert!(project_dir.join("api-model.json").exists());
    let api_model = fs::read_to_string(project_dir.join("api-model.json")).expect("read api-model");
    assert!(api_model.contains("api/items"), "api-model: {api_model}");

    // Secret redaction before saving: no persisted file may contain the raw
    // synthetic secret (HTTP header, WS URL token, or WS frame payload).
    for name in ["project.json", "api-model.json", "harflow.sqlite"] {
        let bytes = fs::read(project_dir.join(name)).unwrap_or_else(|_| panic!("read {name}"));
        let lossy = String::from_utf8_lossy(&bytes);
        assert!(
            !lossy.contains(SYNTHETIC_SECRET),
            "raw secret leaked into {name}"
        );
    }
    // WebSocket frames survived into storage in redacted form.
    let sqlite_bytes = fs::read(project_dir.join("harflow.sqlite")).expect("read sqlite");
    let sqlite_lossy = String::from_utf8_lossy(&sqlite_bytes);
    assert!(
        sqlite_lossy.contains("webSocketMessages"),
        "sqlite missing websocket frames"
    );
    assert!(
        sqlite_lossy.contains("tick"),
        "sqlite missing ws payload content"
    );

    let _ = fs::remove_dir_all(&project_dir);
}

#[test]
fn capture_output_redacts_url_credentials_userinfo_and_fragments() {
    let port = spawn_fake_chrome();
    let user = "alice";
    let cred = "hf_synthetic_url_pass";
    let tok = "hf_synthetic_url_tok";
    let frag = "hf_synthetic_frag";
    let sensitive_url =
        format!("https://{user}:{cred}@app.example.test/?to%6ben={tok}&page=1#{frag}");

    for as_json in [true, false] {
        let project_dir = std::env::temp_dir().join(format!("harflow_cap_red_{}", Uuid::new_v4()));
        let mut args = vec![
            "capture".to_string(),
            sensitive_url.to_string(),
            "--cdp-url".to_string(),
            format!("http://127.0.0.1:{port}"),
            "--project".to_string(),
            project_dir.to_string_lossy().into_owned(),
            "--quiet-window-ms".to_string(),
            "30".to_string(),
        ];
        if as_json {
            args.push("--json".to_string());
        }

        let out = Command::new(bin_path())
            .args(&args)
            .output()
            .expect("run capture with credentialed url");
        assert!(
            out.status.success(),
            "stderr: {}\nstdout: {}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for leaked in [
            "alice",
            "hf_synthetic_url_pass",
            "hf_synthetic_url_tok",
            "hf_synthetic_frag",
        ] {
            assert!(
                !stdout.contains(leaked),
                "stdout (json={as_json}) leaked '{leaked}': {stdout}"
            );
        }
        assert!(
            stdout.contains("[REDACTED:token:"),
            "expected redacted token marker in stdout (json={as_json}): {stdout}"
        );
        let _ = fs::remove_dir_all(&project_dir);
    }
}

#[test]
fn capture_applies_config_import_limits_and_strict_mode() {
    // 1. --config maxEntries=1 must reject a 2-entry capture (HTTP + WebSocket).
    let port = spawn_fake_chrome();
    let base = std::env::temp_dir().join(format!("harflow_cap_cfg_{}", Uuid::new_v4()));
    fs::create_dir_all(&base).expect("create temp dir");
    let cfg_path = base.join("config.json");
    fs::write(&cfg_path, r#"{"maxEntries": 1}"#).expect("write config");
    let project_dir = base.join("proj-limit");

    let out = Command::new(bin_path())
        .args([
            "capture",
            "https://app.example.test/",
            "--cdp-url",
            &format!("http://127.0.0.1:{port}"),
            "--project",
            project_dir.to_str().expect("project path"),
            "--config",
            cfg_path.to_str().expect("config path"),
            "--quiet-window-ms",
            "30",
        ])
        .output()
        .expect("run capture with maxEntries=1 config");
    assert_eq!(
        out.status.code(),
        Some(3),
        "expected exit code 3 from maxEntries limit; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. --strict must fail when a malformed/partial entry (empty URL) is skipped.
    let strict_port = spawn_fake_chrome_with_events(vec![json!({
        "method": "Network.webSocketFrameReceived",
        "params": {
            "requestId": "ws-orphan",
            "response": { "opcode": 1, "payloadData": "{\"orphan\":true}" }
        }
    })]);
    let strict_proj = base.join("proj-strict");
    let strict_out = Command::new(bin_path())
        .args([
            "capture",
            "https://app.example.test/",
            "--cdp-url",
            &format!("http://127.0.0.1:{strict_port}"),
            "--project",
            strict_proj.to_str().expect("strict project path"),
            "--quiet-window-ms",
            "30",
            "--strict",
        ])
        .output()
        .expect("run capture with --strict");
    assert_eq!(
        strict_out.status.code(),
        Some(3),
        "expected exit code 3 in --strict mode; stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&strict_out.stderr),
        String::from_utf8_lossy(&strict_out.stdout)
    );

    let _ = fs::remove_dir_all(&base);
}
