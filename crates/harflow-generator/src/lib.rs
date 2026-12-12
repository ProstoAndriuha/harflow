mod python;
mod typescript;

use std::collections::BTreeSet;

use harflow_core::HarflowError;
use harflow_model::{ApiModel, Endpoint};
use harflow_security::contains_unredacted_secret_marker;
use serde::{Deserialize, Serialize};

/// Supported SDK generation targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkTarget {
    PythonHttpx,
    TypeScriptFetch,
}

/// Configurable SDK generation options (defaults are safe and deterministic).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGenerationOptions {
    pub package_name: Option<String>,
    pub default_timeout_secs: f64,
    pub max_retries: u32,
}

impl Default for SdkGenerationOptions {
    fn default() -> Self {
        Self {
            package_name: None,
            default_timeout_secs: 30.0,
            max_retries: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkBundle {
    pub target: SdkTarget,
    pub files: Vec<GeneratedFile>,
}

/// Validates that generated SDK source files contain zero leaked raw secret markers.
pub fn validate_bundle_no_secrets(bundle: &SdkBundle) -> Result<(), HarflowError> {
    for file in &bundle.files {
        if contains_unredacted_secret_marker(&file.content) {
            return Err(HarflowError::SecurityViolation(format!(
                "generated SDK file '{}' contains an unredacted secret marker",
                file.path
            )));
        }
    }
    Ok(())
}

/// Generates a full typed async SDK bundle for the requested target with zero embedded secrets.
pub fn generate_sdk(
    model: &ApiModel,
    target: SdkTarget,
    options: &SdkGenerationOptions,
) -> Result<SdkBundle, HarflowError> {
    let files = match target {
        SdkTarget::PythonHttpx => python::render_python_sdk(model, options),
        SdkTarget::TypeScriptFetch => typescript::render_typescript_sdk(model, options),
    };

    let bundle = SdkBundle { target, files };
    validate_bundle_no_secrets(&bundle)?;
    Ok(bundle)
}

/// Generates a deterministic SDK bundle using default generation options.
pub fn generate_sdk_preview(
    model: &ApiModel,
    target: SdkTarget,
) -> Result<SdkBundle, HarflowError> {
    generate_sdk(model, target, &SdkGenerationOptions::default())
}

pub(crate) fn to_snake_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_sep = true;
    let mut prev_lower = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !prev_sep {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
            prev_lower = false;
        }
    }

    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "item".to_string()
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("v_{trimmed}")
    } else {
        trimmed
    }
}

pub(crate) fn to_camel_case(raw: &str) -> String {
    let snake = to_snake_case(raw);
    let mut out = String::with_capacity(snake.len());
    let mut cap_next = false;
    for (idx, ch) in snake.chars().enumerate() {
        if ch == '_' {
            cap_next = true;
        } else if idx == 0 {
            out.push(ch.to_ascii_lowercase());
            cap_next = false;
        } else if cap_next {
            out.push(ch.to_ascii_uppercase());
            cap_next = false;
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "item".to_string()
    } else {
        out
    }
}

pub(crate) fn to_pascal_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut cap_next = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap_next {
                out.push(ch.to_ascii_uppercase());
                cap_next = false;
            } else {
                out.push(ch);
            }
        } else {
            cap_next = true;
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("Model{out}")
    } else {
        out
    }
}

pub(crate) fn derive_method_base(ep: &Endpoint) -> String {
    if let Some(ref existing) = ep.operation_id {
        let cleaned = to_snake_case(existing);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let method = ep.method.to_ascii_lowercase();
    let segments: Vec<String> = ep
        .path_template
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            let inner = s.trim_matches(|c| c == '{' || c == '}');
            let clean = to_snake_case(inner);
            if s.starts_with('{') && s.ends_with('}') {
                format!("by_{clean}")
            } else {
                clean
            }
        })
        .filter(|s| !s.is_empty())
        .collect();

    if segments.is_empty() {
        format!("{method}_root")
    } else {
        format!("{method}_{}", segments.join("_"))
    }
}

pub(crate) fn make_unique(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

pub(crate) fn default_base_url(model: &ApiModel) -> String {
    model
        .endpoints
        .iter()
        .find(|e| !e.host.trim().is_empty())
        .map_or_else(
            || "https://api.example.test".to_string(),
            |e| format!("https://{}", e.host),
        )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use harflow_model::{
        EndpointParameter, PaginationInfo, PaginationStyle, ParameterLocation, SchemaDefinition,
        SchemaField,
    };

    use super::*;

    fn sample_model() -> ApiModel {
        let mut model = ApiModel::empty("p1", "Orders API");
        model.schemas.push(SchemaDefinition {
            id: "sch-create-req".into(),
            name: "CreateOrderRequest".into(),
            root_type: "object".into(),
            item_type: None,
            observation_count: 2,
            fields: vec![
                SchemaField {
                    name: "sku".into(),
                    inferred_type: "string".into(),
                    required: true,
                    nullable: false,
                    observed_count: 2,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
                SchemaField {
                    name: "qty".into(),
                    inferred_type: "integer".into(),
                    required: true,
                    nullable: false,
                    observed_count: 2,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
            ],
        });
        model.schemas.push(SchemaDefinition {
            id: "sch-order-resp".into(),
            name: "OrderResponse".into(),
            root_type: "object".into(),
            item_type: None,
            observation_count: 3,
            fields: vec![
                SchemaField {
                    name: "orderId".into(),
                    inferred_type: "string".into(),
                    required: true,
                    nullable: false,
                    observed_count: 3,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
                SchemaField {
                    name: "status".into(),
                    inferred_type: "string".into(),
                    required: true,
                    nullable: false,
                    observed_count: 3,
                    union_types: vec![],
                    enum_values: vec!["created".into(), "paid".into()],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
                SchemaField {
                    name: "notes".into(),
                    inferred_type: "string".into(),
                    required: false,
                    nullable: true,
                    observed_count: 1,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
            ],
        });
        model.endpoints.push(Endpoint {
            id: "ep-create".into(),
            operation_id: Some("create_order".into()),
            method: "POST".into(),
            host: "api.example.test".into(),
            path_template: "/v1/orders".into(),
            parameters: vec![],
            request_schema_id: Some("sch-create-req".into()),
            response_schema_id: Some("sch-order-resp".into()),
            status_codes: vec![201],
            status_distribution: BTreeMap::new(),
            pagination: None,
            confidence: 0.96,
            category: "api".into(),
            observed_request_ids: vec!["r1".into()],
        });
        model.endpoints.push(Endpoint {
            id: "ep-list".into(),
            operation_id: Some("list_orders".into()),
            method: "GET".into(),
            host: "api.example.test".into(),
            path_template: "/v1/orders".into(),
            parameters: vec![EndpointParameter {
                name: "cursor".into(),
                location: ParameterLocation::Query,
                inferred_type: "string".into(),
                required: false,
                observed_count: 2,
            }],
            request_schema_id: None,
            response_schema_id: Some("sch-order-resp".into()),
            status_codes: vec![200],
            status_distribution: BTreeMap::new(),
            pagination: Some(PaginationInfo {
                style: PaginationStyle::Cursor,
                query_params: vec!["cursor".into()],
                response_next_field: Some("nextCursor".into()),
            }),
            confidence: 0.94,
            category: "api".into(),
            observed_request_ids: vec!["r2".into()],
        });
        model
    }

    #[test]
    fn rejects_bundle_with_unredacted_secret_header() {
        let bundle = SdkBundle {
            target: SdkTarget::PythonHttpx,
            files: vec![GeneratedFile {
                path: "bad.py".into(),
                content: "Authorization: Bearer hf_synthetic_unredacted_secret_value".into(),
            }],
        };
        let err = validate_bundle_no_secrets(&bundle).unwrap_err();
        assert_eq!(err.exit_code().as_i32(), 7);
    }

    #[test]
    fn generates_full_python_and_typescript_sdk_bundles() {
        let model = sample_model();
        let py = generate_sdk_preview(&model, SdkTarget::PythonHttpx).expect("py bundle");
        let ts = generate_sdk_preview(&model, SdkTarget::TypeScriptFetch).expect("ts bundle");

        for expected in [
            "pyproject.toml",
            "README.md",
            "harflow_sdk/__init__.py",
            "harflow_sdk/auth.py",
            "harflow_sdk/errors.py",
            "harflow_sdk/models.py",
            "harflow_sdk/pagination.py",
            "harflow_sdk/client.py",
            "tests/test_client.py",
        ] {
            assert!(
                py.files.iter().any(|f| f.path == expected),
                "missing Python file: {expected}"
            );
        }

        for expected in [
            "package.json",
            "tsconfig.json",
            "README.md",
            "src/index.ts",
            "src/auth.ts",
            "src/errors.ts",
            "src/models.ts",
            "src/client.ts",
            "tests/client.test.ts",
        ] {
            assert!(
                ts.files.iter().any(|f| f.path == expected),
                "missing TypeScript file: {expected}"
            );
        }
    }
}
