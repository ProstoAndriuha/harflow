use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use flate2::write::GzEncoder;
use flate2::Compression;
use uuid::Uuid;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_harflow")
}

#[test]
fn doctor_json_exits_zero_with_expected_fields() {
    let out = Command::new(bin_path())
        .args(["doctor", "--json"])
        .output()
        .expect("run harflow doctor");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid doctor json");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["schemaVersion"], "1.0.0");
    assert_eq!(json["offlineDefault"], true);
}

#[test]
fn full_import_analyze_endpoints_graph_export_report_pipeline() {
    let project_dir = std::env::temp_dir().join(format!("harflow_cli_e2e_{}", Uuid::new_v4()));
    let fixture = repo_root().join("fixtures/har-valid/minimal-rest.har.json");

    let import = Command::new(bin_path())
        .args([
            "import",
            fixture.to_str().expect("fixture path"),
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("run import");
    assert!(
        import.status.success(),
        "import stderr: {}",
        String::from_utf8_lossy(&import.stderr)
    );
    assert!(project_dir.join("project.json").exists());
    assert!(project_dir.join("api-model.json").exists());
    assert!(project_dir.join("harflow.sqlite").exists());

    for args in [
        vec!["analyze", project_dir.to_str().unwrap()],
        vec!["endpoints", project_dir.to_str().unwrap(), "--json"],
        vec!["graph", project_dir.to_str().unwrap(), "--format", "json"],
        vec![
            "export",
            project_dir.to_str().unwrap(),
            "--format",
            "openapi",
        ],
        vec![
            "report",
            project_dir.to_str().unwrap(),
            "--format",
            "markdown",
        ],
        vec!["validate", project_dir.to_str().unwrap(), "--mode", "mock"],
    ] {
        let out = Command::new(bin_path())
            .args(&args)
            .output()
            .expect("run subcommand");
        assert!(
            out.status.success(),
            "command {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = fs::remove_dir_all(&project_dir);
}

#[test]
fn malformed_har_exits_3_and_unknown_flag_exits_2() {
    let project_dir = std::env::temp_dir().join(format!("harflow_cli_bad_{}", Uuid::new_v4()));
    let bad_fixture = repo_root().join("fixtures/har-invalid/malformed-missing-log.har.json");

    let bad_import = Command::new(bin_path())
        .args([
            "import",
            bad_fixture.to_str().expect("bad fixture"),
            "--project",
            project_dir.to_str().expect("project path"),
        ])
        .output()
        .expect("run bad import");
    assert_eq!(bad_import.status.code(), Some(3));

    let bad_flag = Command::new(bin_path())
        .arg("--unknown-flag")
        .output()
        .expect("run unknown flag");
    assert_eq!(bad_flag.status.code(), Some(2));

    let _ = fs::remove_dir_all(&project_dir);
}

fn import_invalid_source(contents: Option<&str>) -> std::process::Output {
    let dir = std::env::temp_dir().join(format!("harflow_cli_bad_source_{}", Uuid::new_v4()));
    fs::create_dir(&dir).expect("create temporary directory");
    let source = match contents {
        Some(contents) => {
            let path = dir.join("malformed.har");
            fs::write(&path, contents).expect("write invalid HAR");
            path
        }
        None => dir.join("missing-capture.har"),
    };
    let out = Command::new(bin_path())
        .arg("import")
        .arg(&source)
        .arg("--project")
        .arg(dir.join("project"))
        .output();
    fs::remove_dir_all(&dir).expect("remove temporary directory");
    out.expect("run invalid import")
}

#[test]
fn missing_har_reports_the_file_and_exits_3() {
    let out = import_invalid_source(None);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot open HAR file"), "stderr: {stderr}");
    assert!(stderr.contains("missing-capture.har"), "stderr: {stderr}");
    assert!(out.stdout.is_empty());
}

#[test]
fn invalid_har_json_reports_the_syntax_error_and_exits_3() {
    let out = import_invalid_source(Some(r#"{"log": }"#));
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("malformed HAR JSON"), "stderr: {stderr}");
    assert!(out.stdout.is_empty());
}

#[test]
fn multi_har_and_gzip_import_strict_and_config_validation() {
    let base = std::env::temp_dir().join(format!("harflow_cli_multi_{}", Uuid::new_v4()));
    let project_dir = base.join("proj-multi");
    let session_a = repo_root().join("fixtures/multi-session/session-a.har.json");
    let session_b = repo_root().join("fixtures/multi-session/session-b.har.json");

    let multi = Command::new(bin_path())
        .args([
            "import",
            session_a.to_str().unwrap(),
            session_b.to_str().unwrap(),
            "--project",
            project_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run multi import");
    assert!(
        multi.status.success(),
        "multi stderr: {}",
        String::from_utf8_lossy(&multi.stderr)
    );
    let multi_json: serde_json::Value =
        serde_json::from_slice(&multi.stdout).expect("parse multi json");
    assert_eq!(multi_json["importedCount"], 2);

    let analyze = Command::new(bin_path())
        .args(["analyze", project_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run analyze");
    assert!(analyze.status.success());
    let stats: serde_json::Value = serde_json::from_slice(&analyze.stdout).expect("parse stats");
    assert_eq!(stats["totalRequests"], 2);

    // Gzipped HAR import test
    fs::create_dir_all(&base).expect("mkdir base");
    let gz_path = base.join("sample.har.gz");
    let raw_bytes = fs::read(&session_a).expect("read session_a");
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw_bytes).expect("write gz");
    fs::write(&gz_path, enc.finish().expect("finish gz")).expect("write gz file");

    let gz_proj = base.join("proj-gz");
    let gz_out = Command::new(bin_path())
        .args([
            "import",
            gz_path.to_str().unwrap(),
            "--project",
            gz_proj.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run gz import");
    assert!(
        gz_out.status.success(),
        "gz stderr: {}",
        String::from_utf8_lossy(&gz_out.stderr)
    );

    // Strict mode failure on partial entry
    let partial_har = base.join("partial.har.json");
    fs::write(
        &partial_har,
        r#"{"log":{"version":"1.2","entries":[{"request":{"method":"","url":""}},{"request":{"method":"GET","url":"https://api.example.test/ok"}}]}}"#,
    )
    .expect("write partial har");
    let strict_proj = base.join("proj-strict");
    let strict_out = Command::new(bin_path())
        .args([
            "import",
            partial_har.to_str().unwrap(),
            "--project",
            strict_proj.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .expect("run strict import");
    assert_eq!(strict_out.status.code(), Some(3));

    // Missing --config exits with code 2 (InvalidArgs)
    let bad_cfg_out = Command::new(bin_path())
        .args([
            "import",
            session_a.to_str().unwrap(),
            "--project",
            base.join("proj-badcfg").to_str().unwrap(),
            "--config",
            base.join("missing-config.json").to_str().unwrap(),
        ])
        .output()
        .expect("run bad config");
    assert_eq!(bad_cfg_out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn clean_and_schemas_cli_commands_work_end_to_end() {
    let project_dir = std::env::temp_dir().join(format!("harflow_cli_p2_{}", Uuid::new_v4()));
    let mixed = repo_root().join("fixtures/har-valid/ecommerce-mixed-traffic.har.json");

    let import = Command::new(bin_path())
        .args([
            "import",
            mixed.to_str().unwrap(),
            "--project",
            project_dir.to_str().unwrap(),
        ])
        .output()
        .expect("import mixed");
    assert!(import.status.success());

    let clean_preview = Command::new(bin_path())
        .args([
            "clean",
            project_dir.to_str().unwrap(),
            "--preview",
            "--json",
        ])
        .output()
        .expect("clean preview");
    assert!(clean_preview.status.success());
    let preview_json: serde_json::Value =
        serde_json::from_slice(&clean_preview.stdout).expect("parse preview json");
    assert_eq!(preview_json["excludedEntries"], 4);

    let clean_restore = Command::new(bin_path())
        .args([
            "clean",
            project_dir.to_str().unwrap(),
            "--restore-request",
            "sess-0001-req-0001",
            "--json",
        ])
        .output()
        .expect("clean restore");
    assert!(clean_restore.status.success());
    let restored_json: serde_json::Value =
        serde_json::from_slice(&clean_restore.stdout).expect("parse restored json");
    assert_eq!(restored_json["excludedEntries"], 3);

    let analyze = Command::new(bin_path())
        .args(["analyze", project_dir.to_str().unwrap()])
        .output()
        .expect("analyze mixed");
    assert!(analyze.status.success());

    let schemas = Command::new(bin_path())
        .args(["schemas", project_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("schemas json");
    assert!(schemas.status.success());
    let schemas_json: serde_json::Value =
        serde_json::from_slice(&schemas.stdout).expect("parse schemas json");
    assert!(schemas_json.as_array().unwrap().len() >= 3);

    let _ = fs::remove_dir_all(&project_dir);
}

#[test]
fn dependencies_sessions_and_graph_kind_cli_commands_work_end_to_end() {
    let project_dir = std::env::temp_dir().join(format!("harflow_cli_p3_{}", Uuid::new_v4()));
    let mixed = repo_root().join("fixtures/har-valid/ecommerce-mixed-traffic.har.json");
    let session_b = repo_root().join("fixtures/multi-session/session-b.har.json");

    let import = Command::new(bin_path())
        .args([
            "import",
            mixed.to_str().unwrap(),
            session_b.to_str().unwrap(),
            "--project",
            project_dir.to_str().unwrap(),
        ])
        .output()
        .expect("import multi");
    assert!(import.status.success());

    let analyze = Command::new(bin_path())
        .args(["analyze", project_dir.to_str().unwrap()])
        .output()
        .expect("analyze");
    assert!(analyze.status.success());

    let deps_out = Command::new(bin_path())
        .args(["dependencies", project_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("dependencies json");
    assert!(deps_out.status.success());
    let deps_json: serde_json::Value =
        serde_json::from_slice(&deps_out.stdout).expect("parse dependencies");
    let deps_arr = deps_json.as_array().expect("deps array");
    assert!(!deps_arr.is_empty());
    let first_dep_id = deps_arr[0]["id"].as_str().expect("dep id").to_string();

    let confirm_out = Command::new(bin_path())
        .args([
            "dependencies",
            project_dir.to_str().unwrap(),
            "--confirm",
            &first_dep_id,
            "--status",
            "user-confirmed",
            "--json",
        ])
        .output()
        .expect("confirm dep");
    assert!(confirm_out.status.success());
    let confirmed_json: serde_json::Value =
        serde_json::from_slice(&confirm_out.stdout).expect("parse confirmed");
    assert!(confirmed_json
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["id"] == first_dep_id && d["status"] == "user_confirmed"));

    // Override must persist across subsequent re-analysis.
    let reanalyze = Command::new(bin_path())
        .args(["analyze", project_dir.to_str().unwrap()])
        .output()
        .expect("reanalyze");
    assert!(reanalyze.status.success());

    let after_reanalyze = Command::new(bin_path())
        .args([
            "dependencies",
            project_dir.to_str().unwrap(),
            "--status",
            "user-confirmed",
            "--json",
        ])
        .output()
        .expect("deps after reanalyze");
    assert!(after_reanalyze.status.success());
    let persisted: serde_json::Value =
        serde_json::from_slice(&after_reanalyze.stdout).expect("parse persisted");
    assert!(persisted
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["id"] == first_dep_id));

    let sessions_lc = Command::new(bin_path())
        .args(["sessions", project_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("sessions lifecycle");
    assert!(sessions_lc.status.success());
    let lc_json: serde_json::Value =
        serde_json::from_slice(&sessions_lc.stdout).expect("parse lifecycle");
    assert!(!lc_json["authFlows"].as_array().unwrap().is_empty());

    let sessions_cmp = Command::new(bin_path())
        .args([
            "sessions",
            project_dir.to_str().unwrap(),
            "--compare",
            "--json",
        ])
        .output()
        .expect("sessions compare");
    assert!(sessions_cmp.status.success());
    let cmp_json: serde_json::Value =
        serde_json::from_slice(&sessions_cmp.stdout).expect("parse compare");
    assert_eq!(cmp_json["sessionIds"].as_array().unwrap().len(), 2);

    let req_graph = Command::new(bin_path())
        .args([
            "graph",
            project_dir.to_str().unwrap(),
            "--kind",
            "request-dependency",
            "--json",
        ])
        .output()
        .expect("graph request-dependency");
    assert!(req_graph.status.success());
    let graph_json: serde_json::Value =
        serde_json::from_slice(&req_graph.stdout).expect("parse graph");
    assert_eq!(graph_json["kind"], "request_dependency");
    assert!(!graph_json["edges"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(&project_dir);
}
