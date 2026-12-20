use std::collections::BTreeMap;
use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use harflow_core::HarflowError;
use harflow_generator::{generate_sdk_preview, SdkTarget};
use harflow_graph::{build_graph, GraphKind, GraphViewModel};
use harflow_model::ApiModel;
use harflow_openapi::{build_openapi_document, render_openapi_json, render_openapi_yaml};
use harflow_security::contains_unredacted_secret_marker;
use serde::{Deserialize, Serialize};

use crate::{build_report, render_html_report, render_markdown_report};

/// Supported export artifact kinds produced by `ExportManager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportArtifactKind {
    OpenApiJson,
    OpenApiYaml,
    MarkdownReport,
    HtmlReport,
    GraphJson,
    GraphSvg,
    GraphMermaid,
    GraphDot,
    PythonSdkZip,
    TypeScriptSdkZip,
    ProjectBundleZip,
}

/// Output payload produced by `ExportManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportPayload {
    Text(String),
    Binary(Vec<u8>),
}

/// Verified export artifact that has passed the mandatory final secret-leakage gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedArtifact {
    pub filename: String,
    pub mime_type: &'static str,
    pub payload: ExportPayload,
    pub entry_count: usize,
}

/// Exports a single artifact or ZIP bundle after running the mandatory final secret scan.
pub fn export_artifact(
    model: &ApiModel,
    kind: ExportArtifactKind,
    graph_kind: GraphKind,
) -> Result<ExportedArtifact, HarflowError> {
    match kind {
        ExportArtifactKind::OpenApiJson => {
            let doc = build_openapi_document(model);
            let text = render_openapi_json(&doc)?;
            ensure_no_secret_leakage("openapi.json", &text)?;
            Ok(ExportedArtifact {
                filename: "openapi.json".to_string(),
                mime_type: "application/json",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::OpenApiYaml => {
            let doc = build_openapi_document(model);
            let text = render_openapi_yaml(&doc)?;
            ensure_no_secret_leakage("openapi.yaml", &text)?;
            Ok(ExportedArtifact {
                filename: "openapi.yaml".to_string(),
                mime_type: "application/yaml",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::MarkdownReport => {
            let report = build_report(model);
            let text = render_markdown_report(&report);
            ensure_no_secret_leakage("analysis-report.md", &text)?;
            Ok(ExportedArtifact {
                filename: "analysis-report.md".to_string(),
                mime_type: "text/markdown",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::HtmlReport => {
            let report = build_report(model);
            let text = render_html_report(&report, model);
            ensure_no_secret_leakage("analysis-report.html", &text)?;
            Ok(ExportedArtifact {
                filename: "analysis-report.html".to_string(),
                mime_type: "text/html",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::GraphJson => {
            let graph = build_graph(model, &[], graph_kind);
            let text = serde_json::to_string_pretty(&graph)
                .map_err(|e| HarflowError::Generation(e.to_string()))?;
            ensure_no_secret_leakage("graph.json", &text)?;
            Ok(ExportedArtifact {
                filename: "graph.json".to_string(),
                mime_type: "application/json",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::GraphSvg => {
            let graph = build_graph(model, &[], graph_kind);
            let text = render_graph_svg(&graph);
            ensure_no_secret_leakage("graph.svg", &text)?;
            Ok(ExportedArtifact {
                filename: "graph.svg".to_string(),
                mime_type: "image/svg+xml",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::GraphMermaid => {
            let graph = build_graph(model, &[], graph_kind);
            let text = render_graph_mermaid(&graph);
            ensure_no_secret_leakage("graph.mmd", &text)?;
            Ok(ExportedArtifact {
                filename: "graph.mmd".to_string(),
                mime_type: "text/plain",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::GraphDot => {
            let graph = build_graph(model, &[], graph_kind);
            let text = render_graph_dot(&graph);
            ensure_no_secret_leakage("graph.dot", &text)?;
            Ok(ExportedArtifact {
                filename: "graph.dot".to_string(),
                mime_type: "text/vnd.graphviz",
                payload: ExportPayload::Text(text),
                entry_count: 1,
            })
        }
        ExportArtifactKind::PythonSdkZip => {
            let bundle = generate_sdk_preview(model, SdkTarget::PythonHttpx)?;
            let files: BTreeMap<String, String> = bundle
                .files
                .into_iter()
                .map(|f| (f.path, f.content))
                .collect();
            let entry_count = files.len();
            let zip_bytes = build_verified_zip(&files)?;
            Ok(ExportedArtifact {
                filename: "harflow-python-sdk.zip".to_string(),
                mime_type: "application/zip",
                payload: ExportPayload::Binary(zip_bytes),
                entry_count,
            })
        }
        ExportArtifactKind::TypeScriptSdkZip => {
            let bundle = generate_sdk_preview(model, SdkTarget::TypeScriptFetch)?;
            let files: BTreeMap<String, String> = bundle
                .files
                .into_iter()
                .map(|f| (f.path, f.content))
                .collect();
            let entry_count = files.len();
            let zip_bytes = build_verified_zip(&files)?;
            Ok(ExportedArtifact {
                filename: "harflow-typescript-sdk.zip".to_string(),
                mime_type: "application/zip",
                payload: ExportPayload::Binary(zip_bytes),
                entry_count,
            })
        }
        ExportArtifactKind::ProjectBundleZip => {
            let mut files = BTreeMap::new();
            let doc = build_openapi_document(model);
            files.insert("openapi.json".to_string(), render_openapi_json(&doc)?);
            files.insert("openapi.yaml".to_string(), render_openapi_yaml(&doc)?);

            let report = build_report(model);
            files.insert(
                "analysis-report.md".to_string(),
                render_markdown_report(&report),
            );
            files.insert(
                "analysis-report.html".to_string(),
                render_html_report(&report, model),
            );
            files.insert(
                "api-model.json".to_string(),
                serde_json::to_string_pretty(model)
                    .map_err(|e| HarflowError::Generation(e.to_string()))?,
            );

            let graph = build_graph(model, &[], graph_kind);
            files.insert(
                "graph.json".to_string(),
                serde_json::to_string_pretty(&graph)
                    .map_err(|e| HarflowError::Generation(e.to_string()))?,
            );
            files.insert("graph.svg".to_string(), render_graph_svg(&graph));

            let py_sdk = generate_sdk_preview(model, SdkTarget::PythonHttpx)?;
            for file in py_sdk.files {
                files.insert(format!("sdk-python/{}", file.path), file.content);
            }
            let ts_sdk = generate_sdk_preview(model, SdkTarget::TypeScriptFetch)?;
            for file in ts_sdk.files {
                files.insert(format!("sdk-typescript/{}", file.path), file.content);
            }

            let entry_count = files.len();
            let zip_bytes = build_verified_zip(&files)?;
            Ok(ExportedArtifact {
                filename: "harflow-bundle.zip".to_string(),
                mime_type: "application/zip",
                payload: ExportPayload::Binary(zip_bytes),
                entry_count,
            })
        }
    }
}

/// Enforces the mandatory final secret-leakage gate on any text artifact.
pub fn ensure_no_secret_leakage(path: &str, content: &str) -> Result<(), HarflowError> {
    if contains_unredacted_secret_marker(content) {
        return Err(HarflowError::SecurityViolation(format!(
            "export artifact '{path}' failed final secret-leakage scan"
        )));
    }
    Ok(())
}

/// Builds a deterministic PKZIP archive (Deflate compressed) after verifying every file passes
/// the mandatory secret-leakage scan.
pub fn build_verified_zip(files: &BTreeMap<String, String>) -> Result<Vec<u8>, HarflowError> {
    for (name, content) in files {
        ensure_no_secret_leakage(name, content)?;
    }

    let mut archive = Vec::new();
    let mut central_directory = Vec::new();

    for (name, content) in files {
        let name_bytes = name.as_bytes();
        let raw_bytes = content.as_bytes();

        let mut crc = Crc::new();
        crc.update(raw_bytes);
        let crc32 = crc.sum();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(raw_bytes)
            .map_err(|e| HarflowError::Generation(e.to_string()))?;
        let compressed = encoder
            .finish()
            .map_err(|e| HarflowError::Generation(e.to_string()))?;

        let local_header_offset = u32::try_from(archive.len())
            .map_err(|_| HarflowError::Generation("ZIP archive exceeds 4 GiB limit".to_string()))?;
        let compressed_size = u32::try_from(compressed.len())
            .map_err(|_| HarflowError::Generation("ZIP entry exceeds 4 GiB limit".to_string()))?;
        let uncompressed_size = u32::try_from(raw_bytes.len())
            .map_err(|_| HarflowError::Generation("ZIP entry exceeds 4 GiB limit".to_string()))?;
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| HarflowError::Generation("ZIP entry path too long".to_string()))?;

        // Local file header (PK\x03\x04)
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        archive.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        archive.extend_from_slice(&8u16.to_le_bytes()); // compression method: Deflate
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod time (deterministic)
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod date (deterministic)
        archive.extend_from_slice(&crc32.to_le_bytes());
        archive.extend_from_slice(&compressed_size.to_le_bytes());
        archive.extend_from_slice(&uncompressed_size.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(&compressed);

        // Central directory file header (PK\x01\x02)
        central_directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_directory.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_directory.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_directory.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
        central_directory.extend_from_slice(&8u16.to_le_bytes()); // Deflate
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes());
        central_directory.extend_from_slice(&crc32.to_le_bytes());
        central_directory.extend_from_slice(&compressed_size.to_le_bytes());
        central_directory.extend_from_slice(&uncompressed_size.to_le_bytes());
        central_directory.extend_from_slice(&name_len.to_le_bytes());
        central_directory.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_directory.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_directory.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central_directory.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_directory.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_directory.extend_from_slice(&local_header_offset.to_le_bytes());
        central_directory.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(archive.len())
        .map_err(|_| HarflowError::Generation("ZIP archive exceeds 4 GiB limit".to_string()))?;
    let cd_size = u32::try_from(central_directory.len())
        .map_err(|_| HarflowError::Generation("ZIP central directory too large".to_string()))?;
    let total_entries = u16::try_from(files.len())
        .map_err(|_| HarflowError::Generation("ZIP archive has too many entries".to_string()))?;

    archive.extend_from_slice(&central_directory);

    // End of central directory record (PK\x05\x06)
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // disk number
    archive.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    archive.extend_from_slice(&total_entries.to_le_bytes());
    archive.extend_from_slice(&total_entries.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(archive)
}

/// Renders a deterministic standalone SVG diagram of a `GraphViewModel`.
#[must_use]
pub fn render_graph_svg(graph: &GraphViewModel) -> String {
    let cols = 3usize;
    let node_w = 240usize;
    let node_h = 56usize;
    let gap_x = 60usize;
    let gap_y = 48usize;
    let pad = 32usize;

    let rows = graph.nodes.len().div_ceil(cols).max(1);
    let width = pad * 2 + cols * node_w + (cols.saturating_sub(1)) * gap_x;
    let height = pad * 2 + rows * node_h + (rows.saturating_sub(1)) * gap_y;

    let mut positions: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (idx, node) in graph.nodes.iter().enumerate() {
        let col = idx % cols;
        let row = idx / cols;
        let x = pad + col * (node_w + gap_x);
        let y = pad + row * (node_h + gap_y);
        positions.insert(node.id.as_str(), (x, y));
    }

    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\">\n\
         <rect width=\"100%\" height=\"100%\" fill=\"#0f172a\"/>\n\
         <defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#38bdf8\"/></marker></defs>\n"
    );

    for edge in &graph.edges {
        if let (Some(&(sx, sy)), Some(&(tx, ty))) = (
            positions.get(edge.source_node_id.as_str()),
            positions.get(edge.target_node_id.as_str()),
        ) {
            let x1 = sx + node_w / 2;
            let y1 = sy + node_h / 2;
            let x2 = tx + node_w / 2;
            let y2 = ty + node_h / 2;
            out.push_str(&format!(
                "  <line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"#38bdf8\" stroke-width=\"1.75\" marker-end=\"url(#arrow)\"/>\n"
            ));
        }
    }

    for node in &graph.nodes {
        if let Some(&(x, y)) = positions.get(node.id.as_str()) {
            let label = escape_xml(&node.label);
            out.push_str(&format!(
                "  <g transform=\"translate({x},{y})\">\n\
                 <rect width=\"{node_w}\" height=\"{node_h}\" rx=\"8\" fill=\"#1e293b\" stroke=\"#475569\" stroke-width=\"1.5\"/>\n\
                 <text x=\"12\" y=\"33\" fill=\"#f8fafc\" font-family=\"monospace\" font-size=\"12\">{label}</text>\n\
                 </g>\n"
            ));
        }
    }

    out.push_str("</svg>\n");
    out
}

/// Renders a `GraphViewModel` as a Mermaid `flowchart LR` diagram.
///
/// Node identifiers are sanitized to `n0`, `n1`, ... (mapped deterministically in document
/// order) because Mermaid identifiers cannot contain hyphens, slashes or dots. Edge confidence
/// and confirmation status are encoded inside the edge label, since Mermaid flowchart edges do
/// not support arbitrary attributes.
#[must_use]
pub fn render_graph_mermaid(graph: &GraphViewModel) -> String {
    let mut id_map: BTreeMap<&str, String> = BTreeMap::new();
    for (idx, node) in graph.nodes.iter().enumerate() {
        id_map.insert(node.id.as_str(), format!("n{idx}"));
    }
    let mut out = String::from("flowchart LR\n");
    for node in &graph.nodes {
        let safe_id = id_map
            .get(node.id.as_str())
            .cloned()
            .unwrap_or_else(|| sanitize_mermaid_id(&node.id));
        out.push_str(&format!(
            "    {safe_id}[\"{}\"]\n",
            escape_mermaid_label(&node.label)
        ));
    }
    for edge in &graph.edges {
        let src = id_map
            .get(edge.source_node_id.as_str())
            .cloned()
            .unwrap_or_else(|| sanitize_mermaid_id(&edge.source_node_id));
        let dst = id_map
            .get(edge.target_node_id.as_str())
            .cloned()
            .unwrap_or_else(|| sanitize_mermaid_id(&edge.target_node_id));
        let label = format!(
            "{} (conf {:.2}, {})",
            edge.label,
            edge.confidence,
            confirmation_status_str(edge.status)
        );
        out.push_str(&format!(
            "    {src} -->|\"{}\"| {dst}\n",
            escape_mermaid_label(&label)
        ));
    }
    out
}

fn confirmation_status_str(status: harflow_model::ConfirmationStatus) -> &'static str {
    match status {
        harflow_model::ConfirmationStatus::Confirmed => "confirmed",
        harflow_model::ConfirmationStatus::Likely => "likely",
        harflow_model::ConfirmationStatus::Unknown => "unknown",
        harflow_model::ConfirmationStatus::Rejected => "rejected",
        harflow_model::ConfirmationStatus::UserConfirmed => "user_confirmed",
    }
}

fn sanitize_mermaid_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 1);
    if raw.chars().next().is_none_or(|c| !c.is_ascii_alphabetic()) {
        out.push('n');
    }
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

fn escape_mermaid_label(input: &str) -> String {
    input
        .replace('&', "#amp;")
        .replace('"', "#quot;")
        .replace('|', "#124;")
        .replace('[', "#91;")
        .replace(']', "#93;")
        .replace('{', "#123;")
        .replace('}', "#125;")
        .replace(['\n', '\r'], " ")
}

/// Renders a `GraphViewModel` as a Graphviz DOT `digraph` document.
#[must_use]
pub fn render_graph_dot(graph: &GraphViewModel) -> String {
    let mut out =
        String::from("digraph harflow {\n    rankdir=LR;\n    node [shape=box, style=rounded];\n");
    for node in &graph.nodes {
        out.push_str(&format!(
            "    \"{}\" [label=\"{}\"];\n",
            escape_dot(&node.id),
            escape_dot(&node.label)
        ));
    }
    for edge in &graph.edges {
        let label = format!(
            "{} (conf {:.2}, {})",
            edge.label,
            edge.confidence,
            confirmation_status_str(edge.status)
        );
        out.push_str(&format!(
            "    \"{}\" -> \"{}\" [label=\"{}\"];\n",
            escape_dot(&edge.source_node_id),
            escape_dot(&edge.target_node_id),
            escape_dot(&label)
        ));
    }
    out.push_str("}\n");
    out
}

fn escape_dot(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

pub(crate) fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use harflow_graph::{GraphEdge, GraphKind, GraphNode, GraphViewModel};
    use harflow_model::ConfirmationStatus;

    use super::*;

    fn sample_graph() -> GraphViewModel {
        GraphViewModel {
            schema_version: "test".to_string(),
            project_id: "p1".to_string(),
            kind: GraphKind::Endpoint,
            nodes: vec![
                GraphNode {
                    id: "ep-1".to_string(),
                    label: "GET /v1/items".to_string(),
                    node_type: "endpoint".to_string(),
                    method: Some("GET".to_string()),
                    host: Some("api.example.test".to_string()),
                },
                GraphNode {
                    id: "ep-2".to_string(),
                    label: "POST /v1/items/{id}".to_string(),
                    node_type: "endpoint".to_string(),
                    method: Some("POST".to_string()),
                    host: Some("api.example.test".to_string()),
                },
            ],
            edges: vec![GraphEdge {
                id: "dep-1".to_string(),
                source_node_id: "ep-1".to_string(),
                target_node_id: "ep-2".to_string(),
                status: ConfirmationStatus::Confirmed,
                confidence: 0.92,
                label: "$.id -> id".to_string(),
                dependency_type: None,
                is_pagination_loop: None,
            }],
            has_cycles: false,
        }
    }

    fn empty_graph() -> GraphViewModel {
        GraphViewModel {
            schema_version: "test".to_string(),
            project_id: "p1".to_string(),
            kind: GraphKind::Endpoint,
            nodes: Vec::new(),
            edges: Vec::new(),
            has_cycles: false,
        }
    }

    #[test]
    fn mermaid_renders_flowchart_lr_with_edges_and_annotations() {
        let out = render_graph_mermaid(&sample_graph());
        assert!(out.starts_with("flowchart LR\n"));
        assert!(out.contains("GET /v1/items"));
        assert!(out.contains("-->|\""));
        assert!(out.contains("conf 0.92"));
        assert!(out.contains("confirmed"));
        // No raw attribute syntax like a --> b [conf=...] which Mermaid rejects.
        assert!(!out.contains("conf=\""));
    }

    #[test]
    fn mermaid_escapes_special_characters() {
        let mut graph = sample_graph();
        graph.nodes[0].label = "GET /v1/\"weird\"[x]|pipe{a}".to_string();
        graph.edges[0].label = "\"quoted\" [bracket]".to_string();
        let out = render_graph_mermaid(&graph);
        assert!(!out.contains("\"weird\""));
        assert!(out.contains("#quot;"));
        assert!(out.contains("#91;"));
        assert!(out.contains("#124;"));
    }

    #[test]
    fn mermaid_empty_graph_is_valid() {
        let out = render_graph_mermaid(&empty_graph());
        assert_eq!(out, "flowchart LR\n");
    }

    #[test]
    fn dot_renders_digraph_with_escaped_quotes_and_paths() {
        let mut graph = sample_graph();
        graph.nodes[0].label = "GET /v1/\"quoted\"\\back".to_string();
        let out = render_graph_dot(&graph);
        assert!(out.starts_with("digraph harflow {"));
        assert!(out.ends_with("}\n"));
        assert!(out.contains("rankdir=LR;"));
        assert!(out.contains("\"ep-1\" -> \"ep-2\""));
        assert!(out.contains("\\\"quoted\\\""));
        assert!(out.contains("\\\\back"));
        assert!(!out.contains("\n\n\n"));
        // label line must not contain an unescaped interior quote terminating it early
        let node_line = out.lines().find(|l| l.contains("quoted")).unwrap();
        assert!(node_line.trim().ends_with("];"));
    }

    #[test]
    fn dot_empty_graph_is_valid() {
        let out = render_graph_dot(&empty_graph());
        assert!(out.contains("digraph harflow {"));
        assert!(out.ends_with("}\n"));
    }

    #[test]
    fn export_mermaid_and_dot_pass_secret_scan() {
        let model = ApiModel::empty("proj-exp", "Export Demo");
        let mmd = export_artifact(
            &model,
            ExportArtifactKind::GraphMermaid,
            GraphKind::Endpoint,
        )
        .expect("mermaid export");
        assert_eq!(mmd.filename, "graph.mmd");
        match mmd.payload {
            ExportPayload::Text(text) => assert!(text.starts_with("flowchart LR")),
            ExportPayload::Binary(_) => panic!("expected text payload"),
        }
        let dot = export_artifact(&model, ExportArtifactKind::GraphDot, GraphKind::Endpoint)
            .expect("dot export");
        assert_eq!(dot.filename, "graph.dot");
        match dot.payload {
            ExportPayload::Text(text) => assert!(text.contains("digraph harflow")),
            ExportPayload::Binary(_) => panic!("expected text payload"),
        }
    }
}
