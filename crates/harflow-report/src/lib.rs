pub mod export;

use std::collections::BTreeSet;

use chrono::Utc;
use harflow_core::SCHEMA_VERSION;
use harflow_model::{ApiModel, ConfirmationStatus, Diagnostic};
use serde::{Deserialize, Serialize};

pub use crate::export::{
    build_verified_zip, ensure_no_secret_leakage, export_artifact, render_graph_dot,
    render_graph_mermaid, render_graph_svg, ExportArtifactKind, ExportPayload, ExportedArtifact,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportReadiness {
    NotReady,
    Partial,
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportTotals {
    pub requests: usize,
    pub endpoints: usize,
    pub domains: usize,
    pub dependencies: usize,
    pub auth_flows: usize,
    pub unknown_mappings: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisReport {
    pub schema_version: String,
    pub project_id: String,
    pub generated_at: String,
    pub totals: ReportTotals,
    pub export_readiness: ExportReadiness,
    pub diagnostics: Vec<Diagnostic>,
}

/// Builds a structured analysis report matching `schemas/analysis-report.schema.json`.
#[must_use]
pub fn build_report(model: &ApiModel) -> AnalysisReport {
    let domains: BTreeSet<&str> = model.endpoints.iter().map(|e| e.host.as_str()).collect();
    let unknown_mappings = model
        .dependencies
        .iter()
        .filter(|d| d.status == ConfirmationStatus::Unknown)
        .count();

    let readiness = if model.endpoints.is_empty() {
        ExportReadiness::NotReady
    } else if unknown_mappings > 0 {
        ExportReadiness::Partial
    } else {
        ExportReadiness::Ready
    };

    AnalysisReport {
        schema_version: SCHEMA_VERSION.to_string(),
        project_id: model.project_id.clone(),
        generated_at: Utc::now().to_rfc3339(),
        totals: ReportTotals {
            requests: model.metadata.total_requests,
            endpoints: model.endpoints.len(),
            domains: domains.len(),
            dependencies: model.dependencies.len(),
            auth_flows: model.auth_flows.len(),
            unknown_mappings,
        },
        export_readiness: readiness,
        diagnostics: model.diagnostics.clone(),
    }
}

/// Renders a concise Markdown report suitable for CLI output and documentation exports.
#[must_use]
pub fn render_markdown_report(report: &AnalysisReport) -> String {
    format!(
        "# HARFlow Analysis Report\n\n\
        - **Schema Version:** `{}`\n\
        - **Project ID:** `{}`\n\
        - **Generated At:** `{}`\n\
        - **Export Readiness:** `{:?}`\n\n\
        ## Summary Metrics\n\n\
        | Metric | Count |\n\
        | ------ | ----- |\n\
        | Total Requests | {} |\n\
        | Unique Endpoints | {} |\n\
        | API Domains | {} |\n\
        | Dependencies | {} |\n\
        | Auth Flows | {} |\n\
        | Unknown Mappings | {} |\n",
        report.schema_version,
        report.project_id,
        report.generated_at,
        report.export_readiness,
        report.totals.requests,
        report.totals.endpoints,
        report.totals.domains,
        report.totals.dependencies,
        report.totals.auth_flows,
        report.totals.unknown_mappings,
    )
}

/// Renders a self-contained HTML analysis report with endpoint summary table.
#[must_use]
pub fn render_html_report(report: &AnalysisReport, model: &ApiModel) -> String {
    let mut rows = String::new();
    for ep in &model.endpoints {
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
            export::escape_xml(&ep.method),
            export::escape_xml(&ep.path_template),
            export::escape_xml(&ep.host),
            export::escape_xml(&ep.category),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"4\">No endpoints discovered</td></tr>\n");
    }

    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
  <meta charset=\"utf-8\" />\n\
  <title>HARFlow Analysis Report — {}</title>\n\
  <style>\n\
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem auto; max-width: 960px; color: #0f172a; background: #f8fafc; line-height: 1.5; }}\n\
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}\n\
    .card {{ background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; }}\n\
    .card strong {{ display: block; font-size: 1.5rem; }}\n\
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #cbd5e1; }}\n\
    th, td {{ text-align: left; padding: 0.6rem 0.8rem; border-bottom: 1px solid #e2e8f0; }}\n\
    th {{ background: #f1f5f9; }}\n\
    code {{ background: #e2e8f0; padding: 0.1rem 0.35rem; border-radius: 4px; }}\n\
  </style>\n\
</head>\n\
<body>\n\
  <h1>HARFlow Analysis Report — {}</h1>\n\
  <p>Schema <code>{}</code> &middot; Project <code>{}</code> &middot; Readiness <strong>{:?}</strong></p>\n\
  <div class=\"grid\">\n\
    <div class=\"card\"><span>Requests</span><strong>{}</strong></div>\n\
    <div class=\"card\"><span>Endpoints</span><strong>{}</strong></div>\n\
    <div class=\"card\"><span>Domains</span><strong>{}</strong></div>\n\
    <div class=\"card\"><span>Dependencies</span><strong>{}</strong></div>\n\
    <div class=\"card\"><span>Auth Flows</span><strong>{}</strong></div>\n\
    <div class=\"card\"><span>Unknown</span><strong>{}</strong></div>\n\
  </div>\n\
  <h2>Discovered Endpoints</h2>\n\
  <table>\n\
    <thead><tr><th>Method</th><th>Path</th><th>Host</th><th>Category</th></tr></thead>\n\
    <tbody>\n{}    </tbody>\n\
  </table>\n\
</body>\n\
</html>\n",
        export::escape_xml(&model.metadata.project_name),
        export::escape_xml(&model.metadata.project_name),
        export::escape_xml(&report.schema_version),
        export::escape_xml(&report.project_id),
        report.export_readiness,
        report.totals.requests,
        report.totals.endpoints,
        report.totals.domains,
        report.totals.dependencies,
        report.totals.auth_flows,
        report.totals.unknown_mappings,
        rows,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use harflow_graph::GraphKind;

    use super::*;

    #[test]
    fn builds_and_renders_markdown_and_html_report() {
        let model = ApiModel::empty("proj-rpt", "Report Test");
        let report = build_report(&model);
        assert_eq!(report.export_readiness, ExportReadiness::NotReady);
        let md = render_markdown_report(&report);
        assert!(md.contains("HARFlow Analysis Report"));
        assert!(md.contains("proj-rpt"));
        let html = render_html_report(&report, &model);
        assert!(html.contains("<!doctype html>"));
        assert!(html.contains("Report Test"));
    }

    #[test]
    fn exports_project_bundle_zip_with_valid_pkzip_signature() {
        let model = ApiModel::empty("proj-zip", "Bundle Demo");
        let exported = export_artifact(
            &model,
            ExportArtifactKind::ProjectBundleZip,
            GraphKind::Endpoint,
        )
        .expect("bundle zip");
        assert_eq!(exported.filename, "harflow-bundle.zip");
        assert!(exported.entry_count >= 20);
        match exported.payload {
            ExportPayload::Binary(bytes) => {
                assert!(bytes.starts_with(b"PK\x03\x04"));
            }
            ExportPayload::Text(_) => panic!("expected binary ZIP payload"),
        }
    }

    #[test]
    fn rejects_zip_containing_unredacted_secret_marker() {
        let mut files = BTreeMap::new();
        files.insert(
            "leak.txt".to_string(),
            "Authorization: Bearer hf_synthetic_unredacted_secret_value".to_string(),
        );
        let err = build_verified_zip(&files).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 7);
    }
}
