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

pub(crate) fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
