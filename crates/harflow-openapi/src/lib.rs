use std::collections::{BTreeMap, BTreeSet};

use harflow_core::HarflowError;
use harflow_model::{
    ApiModel, AuthScheme, Diagnostic, DiagnosticSeverity, Endpoint, EndpointParameter,
    ParameterLocation, SchemaDefinition, SchemaField,
};
use harflow_security::contains_unredacted_secret_marker;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Full OpenAPI 3.1.0 specification generated from `ApiModel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiDocument {
    pub openapi: String,
    pub info: OpenApiInfo,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<OpenApiServer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<OpenApiTag>,
    pub paths: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "OpenApiComponents::is_empty")]
    pub components: OpenApiComponents,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security: Vec<BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiInfo {
    pub title: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiServer {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiTag {
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiComponents {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schemas: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub security_schemes: BTreeMap<String, Value>,
}

impl OpenApiComponents {
    fn is_empty(&self) -> bool {
        self.schemas.is_empty() && self.security_schemes.is_empty()
    }
}

/// Output of OpenAPI 3.1 generation including explicit missing-information diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiGenerationResult {
    pub document: OpenApiDocument,
    pub diagnostics: Vec<Diagnostic>,
}

/// Builds an OpenAPI 3.1.0 specification from discovered endpoints, schemas, and auth flows.
#[must_use]
pub fn build_openapi_document(model: &ApiModel) -> OpenApiDocument {
    build_openapi_with_diagnostics(model).document
}

/// Builds an OpenAPI 3.1.0 specification along with explicit missing-information diagnostics.
#[must_use]
pub fn build_openapi_with_diagnostics(model: &ApiModel) -> OpenApiGenerationResult {
    let mut diagnostics = Vec::new();
    let mut schema_name_by_id: BTreeMap<String, String> = BTreeMap::new();
    let mut used_schema_names: BTreeSet<String> = BTreeSet::new();
    let mut component_schemas: BTreeMap<String, Value> = BTreeMap::new();

    for schema in &model.schemas {
        let base_name = sanitize_component_name(&schema.name);
        let unique_name = make_unique_name(&base_name, &mut used_schema_names);
        schema_name_by_id.insert(schema.id.clone(), unique_name.clone());
        component_schemas.insert(unique_name, schema_definition_to_openapi(schema));
    }

    let mut security_schemes: BTreeMap<String, Value> = BTreeMap::new();
    let mut global_security: Vec<BTreeMap<String, Vec<String>>> = Vec::new();
    let mut seen_scheme_keys: BTreeSet<String> = BTreeSet::new();

    for flow in &model.auth_flows {
        let (key, scheme_val) = match flow.scheme {
            AuthScheme::Bearer => (
                "bearerAuth".to_string(),
                json!({
                    "type": "http",
                    "scheme": "bearer",
                    "description": flow.description,
                }),
            ),
            AuthScheme::OauthLike => (
                "oauth2Bearer".to_string(),
                json!({
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                    "description": flow.description,
                }),
            ),
            AuthScheme::ApiKey => (
                "apiKeyAuth".to_string(),
                json!({
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key",
                    "description": flow.description,
                }),
            ),
            AuthScheme::CookieSession => (
                "cookieSessionAuth".to_string(),
                json!({
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "session",
                    "description": flow.description,
                }),
            ),
            AuthScheme::Csrf => (
                "csrfTokenHeader".to_string(),
                json!({
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-CSRF-Token",
                    "description": flow.description,
                }),
            ),
            AuthScheme::Unknown => {
                diagnostics.push(Diagnostic {
                    code: "OPENAPI_UNKNOWN_AUTH_SCHEME".to_string(),
                    severity: DiagnosticSeverity::Warning,
                    message: format!(
                        "Auth flow '{}' has an unknown scheme and was omitted from securitySchemes",
                        flow.id
                    ),
                    related_entity_ids: vec![flow.id.clone()],
                });
                continue;
            }
        };

        if seen_scheme_keys.insert(key.clone()) {
            security_schemes.insert(key.clone(), scheme_val);
            let mut req = BTreeMap::new();
            req.insert(key, Vec::new());
            global_security.push(req);
        }
    }

    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut tag_names: BTreeSet<String> = BTreeSet::new();
    let mut used_operation_ids: BTreeSet<String> = BTreeSet::new();
    let mut paths: BTreeMap<String, Value> = BTreeMap::new();

    if model.endpoints.is_empty() {
        diagnostics.push(Diagnostic {
            code: "OPENAPI_NO_ENDPOINTS".to_string(),
            severity: DiagnosticSeverity::Warning,
            message: "No API endpoints were discovered; generated paths object is empty"
                .to_string(),
            related_entity_ids: vec![model.project_id.clone()],
        });
    }

    for ep in &model.endpoints {
        if !ep.host.trim().is_empty() {
            hosts.insert(ep.host.clone());
        }
        let tag = if ep.category.trim().is_empty() {
            "api".to_string()
        } else {
            ep.category.clone()
        };
        tag_names.insert(tag.clone());

        let op_id = make_unique_name(&derive_operation_id(ep), &mut used_operation_ids);
        let entry = paths
            .entry(ep.path_template.clone())
            .or_insert_with(|| json!({}));
        if let Some(path_obj) = entry.as_object_mut() {
            let method_key = ep.method.to_ascii_lowercase();
            let mut op = Map::new();
            op.insert("operationId".to_string(), json!(op_id));
            op.insert(
                "summary".to_string(),
                json!(format!("{} {}", ep.method, ep.path_template)),
            );
            op.insert("tags".to_string(), json!([tag]));

            let params: Vec<Value> = ep.parameters.iter().map(parameter_to_openapi).collect();
            if !params.is_empty() {
                op.insert("parameters".to_string(), Value::Array(params));
            }

            if let Some(req_schema_id) = &ep.request_schema_id {
                if let Some(schema_name) = schema_name_by_id.get(req_schema_id) {
                    op.insert(
                        "requestBody".to_string(),
                        json!({
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": format!("#/components/schemas/{schema_name}") }
                                }
                            }
                        }),
                    );
                } else {
                    diagnostics.push(Diagnostic {
                        code: "OPENAPI_MISSING_REQUEST_SCHEMA".to_string(),
                        severity: DiagnosticSeverity::Warning,
                        message: format!(
                            "Endpoint '{}' references missing request schema '{}'",
                            ep.id, req_schema_id
                        ),
                        related_entity_ids: vec![ep.id.clone(), req_schema_id.clone()],
                    });
                }
            } else if matches!(ep.method.as_str(), "POST" | "PUT" | "PATCH") {
                diagnostics.push(Diagnostic {
                    code: "OPENAPI_UNINFERRED_REQUEST_BODY".to_string(),
                    severity: DiagnosticSeverity::Info,
                    message: format!(
                        "Mutating endpoint {} {} has no inferred JSON request body schema",
                        ep.method, ep.path_template
                    ),
                    related_entity_ids: vec![ep.id.clone()],
                });
            }

            let resp_schema_ref = ep
                .response_schema_id
                .as_ref()
                .and_then(|id| schema_name_by_id.get(id))
                .map(|name| format!("#/components/schemas/{name}"));

            if let Some(resp_id) = &ep.response_schema_id {
                if !schema_name_by_id.contains_key(resp_id) {
                    diagnostics.push(Diagnostic {
                        code: "OPENAPI_MISSING_RESPONSE_SCHEMA".to_string(),
                        severity: DiagnosticSeverity::Warning,
                        message: format!(
                            "Endpoint '{}' references missing response schema '{}'",
                            ep.id, resp_id
                        ),
                        related_entity_ids: vec![ep.id.clone(), resp_id.clone()],
                    });
                }
            }

            let mut responses = Map::new();
            let codes: Vec<u16> = if ep.status_codes.is_empty() {
                vec![200]
            } else {
                ep.status_codes.clone()
            };

            for code in codes {
                let mut resp_obj = Map::new();
                resp_obj.insert("description".to_string(), json!(status_description(code)));
                if (200..300).contains(&code) && code != 204 {
                    if let Some(ref schema_ref) = resp_schema_ref {
                        resp_obj.insert(
                            "content".to_string(),
                            json!({
                                "application/json": {
                                    "schema": { "$ref": schema_ref }
                                }
                            }),
                        );
                    }
                }
                responses.insert(code.to_string(), Value::Object(resp_obj));
            }
            op.insert("responses".to_string(), Value::Object(responses));

            path_obj.insert(method_key, Value::Object(op));
        }
    }

    let servers = hosts
        .into_iter()
        .map(|host| OpenApiServer {
            url: format!("https://{host}"),
            description: Some("Discovered API host".to_string()),
        })
        .collect();

    let tags = tag_names
        .into_iter()
        .map(|name| OpenApiTag { name })
        .collect();

    let document = OpenApiDocument {
        openapi: "3.1.0".to_string(),
        info: OpenApiInfo {
            title: model.metadata.project_name.clone(),
            version: model.schema_version.clone(),
            description: Some(
                "Generated deterministically by HARFlow from sanitized local HAR captures. Credentials are never embedded."
                    .to_string(),
            ),
        },
        servers,
        tags,
        paths,
        components: OpenApiComponents {
            schemas: component_schemas,
            security_schemes,
        },
        security: global_security,
    };

    OpenApiGenerationResult {
        document,
        diagnostics,
    }
}

/// Renders an OpenAPI 3.1.0 document as pretty-printed JSON after running a mandatory secret scan.
pub fn render_openapi_json(doc: &OpenApiDocument) -> Result<String, HarflowError> {
    let rendered =
        serde_json::to_string_pretty(doc).map_err(|e| HarflowError::Generation(e.to_string()))?;
    if contains_unredacted_secret_marker(&rendered) {
        return Err(HarflowError::SecurityViolation(
            "generated OpenAPI JSON contains an unredacted secret marker".to_string(),
        ));
    }
    Ok(rendered)
}

/// Renders an OpenAPI 3.1.0 document as deterministic YAML after running a mandatory secret scan.
pub fn render_openapi_yaml(doc: &OpenApiDocument) -> Result<String, HarflowError> {
    let value = serde_json::to_value(doc).map_err(|e| HarflowError::Generation(e.to_string()))?;
    let mut out = String::new();
    write_yaml_value(&value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if contains_unredacted_secret_marker(&out) {
        return Err(HarflowError::SecurityViolation(
            "generated OpenAPI YAML contains an unredacted secret marker".to_string(),
        ));
    }
    Ok(out)
}

fn schema_definition_to_openapi(schema: &SchemaDefinition) -> Value {
    match schema.root_type.as_str() {
        "array" => {
            let item_schema = if !schema.fields.is_empty() {
                fields_to_object_schema(&schema.fields)
            } else {
                primitive_to_openapi_schema(schema.item_type.as_deref().unwrap_or("unknown"), false)
            };
            json!({
                "type": "array",
                "items": item_schema,
            })
        }
        "object" => fields_to_object_schema(&schema.fields),
        other => primitive_to_openapi_schema(other, false),
    }
}

fn fields_to_object_schema(fields: &[SchemaField]) -> Value {
    let mut props = Map::new();
    let mut required = Vec::new();
    for field in fields {
        props.insert(field.name.clone(), schema_field_to_openapi(field));
        if field.required {
            required.push(Value::String(field.name.clone()));
        }
    }
    let mut obj = Map::new();
    obj.insert("type".to_string(), json!("object"));
    obj.insert("properties".to_string(), Value::Object(props));
    if !required.is_empty() {
        obj.insert("required".to_string(), Value::Array(required));
    }
    Value::Object(obj)
}

fn schema_field_to_openapi(field: &SchemaField) -> Value {
    if field.union_types.len() > 1 {
        let mut variants: Vec<Value> = field
            .union_types
            .iter()
            .map(|ty| primitive_to_openapi_schema(ty, false))
            .collect();
        if field.nullable && !field.union_types.iter().any(|t| t == "null") {
            variants.push(json!({ "type": "null" }));
        }
        return json!({ "anyOf": variants });
    }

    if field.inferred_type == "object" && !field.nested_fields.is_empty() {
        let mut obj = match fields_to_object_schema(&field.nested_fields) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        if field.nullable {
            obj.insert("type".to_string(), json!(["object", "null"]));
        }
        return Value::Object(obj);
    }

    if field.inferred_type == "array" {
        let items = if !field.nested_fields.is_empty() {
            fields_to_object_schema(&field.nested_fields)
        } else {
            primitive_to_openapi_schema(field.item_type.as_deref().unwrap_or("unknown"), false)
        };
        let mut obj = Map::new();
        if field.nullable {
            obj.insert("type".to_string(), json!(["array", "null"]));
        } else {
            obj.insert("type".to_string(), json!("array"));
        }
        obj.insert("items".to_string(), items);
        return Value::Object(obj);
    }

    let mut base = primitive_to_openapi_schema(&field.inferred_type, field.nullable);
    if !field.enum_values.is_empty() {
        if let Some(map) = base.as_object_mut() {
            let mut vals: Vec<Value> = field
                .enum_values
                .iter()
                .map(|v| Value::String(v.clone()))
                .collect();
            if field.nullable {
                vals.push(Value::Null);
            }
            map.insert("enum".to_string(), Value::Array(vals));
        }
    }
    base
}

fn primitive_to_openapi_schema(inferred_type: &str, nullable: bool) -> Value {
    let (json_type, format): (Option<&str>, Option<&str>) = match inferred_type {
        "integer" => (Some("integer"), None),
        "number" => (Some("number"), None),
        "boolean" => (Some("boolean"), None),
        "string" => (Some("string"), None),
        "uuid" => (Some("string"), Some("uuid")),
        "datetime" | "date-time" => (Some("string"), Some("date-time")),
        "email" => (Some("string"), Some("email")),
        "uri" | "url" => (Some("string"), Some("uri")),
        "object" => (Some("object"), None),
        "array" => (Some("array"), None),
        "null" => (Some("null"), None),
        _ => (None, None),
    };

    let mut map = Map::new();
    match (json_type, nullable) {
        (Some("null"), _) => {
            map.insert("type".to_string(), json!("null"));
        }
        (Some(ty), true) => {
            map.insert("type".to_string(), json!([ty, "null"]));
        }
        (Some(ty), false) => {
            map.insert("type".to_string(), json!(ty));
        }
        (None, _) => {}
    }
    if let Some(fmt) = format {
        map.insert("format".to_string(), json!(fmt));
    }
    Value::Object(map)
}

fn parameter_to_openapi(param: &EndpointParameter) -> Value {
    let location = match param.location {
        ParameterLocation::Path => "path",
        ParameterLocation::Query => "query",
        ParameterLocation::Header => "header",
        ParameterLocation::Cookie => "cookie",
    };

    let schema = primitive_to_openapi_schema(&param.inferred_type, false);

    json!({
        "name": param.name,
        "in": location,
        "required": param.required || param.location == ParameterLocation::Path,
        "schema": if schema.as_object().is_some_and(Map::is_empty) {
            json!({ "type": "string" })
        } else {
            schema
        },
    })
}

fn derive_operation_id(ep: &Endpoint) -> String {
    if let Some(ref existing) = ep.operation_id {
        let cleaned = sanitize_identifier(existing);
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
            let trimmed = s.trim_matches(|c| c == '{' || c == '}');
            let clean = sanitize_identifier(trimmed);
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

fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn sanitize_component_name(raw: &str) -> String {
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
        format!("Schema{out}")
    } else {
        out
    }
}

fn make_unique_name(base: &str, used: &mut BTreeSet<String>) -> String {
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

fn status_description(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 | 302 | 304 => "Redirect / Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500..=599 => "Server Error",
        _ => "Observed status response",
    }
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&yaml_quote_string(s)),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push('-');
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push('\n');
                        write_yaml_value(item, indent + 2, out);
                    }
                    Value::Array(arr) if !arr.is_empty() => {
                        out.push('\n');
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push(' ');
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str(&yaml_key(k));
                out.push(':');
                match v {
                    Value::Object(child) if !child.is_empty() => {
                        out.push('\n');
                        write_yaml_value(v, indent + 2, out);
                    }
                    Value::Array(arr) if !arr.is_empty() => {
                        out.push('\n');
                        write_yaml_value(v, indent + 2, out);
                    }
                    _ => {
                        out.push(' ');
                        write_yaml_value(v, indent + 2, out);
                    }
                }
            }
        }
    }
}

fn yaml_key(k: &str) -> String {
    let safe = !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '$')
        && !matches!(
            k,
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n"
        );
    if safe && !k.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        k.to_string()
    } else {
        yaml_quote_string(k)
    }
}

fn yaml_quote_string(s: &str) -> String {
    let needs_quotes = s.is_empty()
        || s.contains('\n')
        || s.contains('\r')
        || s.contains(':')
        || s.contains('#')
        || s.contains('"')
        || s.contains('\'')
        || s.starts_with(' ')
        || s.ends_with(' ')
        || s.starts_with('{')
        || s.starts_with('[')
        || s.starts_with('*')
        || s.starts_with('&')
        || s.starts_with('!')
        || s.starts_with('@')
        || s.starts_with('%')
        || s.starts_with('-')
        || s.starts_with('?')
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "~"
        )
        || s.parse::<f64>().is_ok();
    if !needs_quotes {
        return s.to_string();
    }
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// Structural or security conformance issue found when validating an OpenAPI 3.1 document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenApiValidationIssue {
    pub code: String,
    pub path: String,
    pub message: String,
}

/// Validates an emitted `OpenApiDocument` against core OpenAPI 3.1.0 structural and security invariants.
#[must_use]
pub fn validate_openapi_document(doc: &OpenApiDocument) -> Vec<OpenApiValidationIssue> {
    let mut issues = Vec::new();

    if !doc.openapi.starts_with("3.1.") {
        issues.push(OpenApiValidationIssue {
            code: "OPENAPI_INVALID_VERSION".to_string(),
            path: "$.openapi".to_string(),
            message: format!("expected OpenAPI 3.1.x version, got '{}'", doc.openapi),
        });
    }
    if doc.info.title.trim().is_empty() {
        issues.push(OpenApiValidationIssue {
            code: "OPENAPI_MISSING_TITLE".to_string(),
            path: "$.info.title".to_string(),
            message: "info.title must not be empty".to_string(),
        });
    }
    if doc.info.version.trim().is_empty() {
        issues.push(OpenApiValidationIssue {
            code: "OPENAPI_MISSING_VERSION".to_string(),
            path: "$.info.version".to_string(),
            message: "info.version must not be empty".to_string(),
        });
    }

    for (idx, req) in doc.security.iter().enumerate() {
        for scheme_name in req.keys() {
            if !doc.components.security_schemes.contains_key(scheme_name) {
                issues.push(OpenApiValidationIssue {
                    code: "OPENAPI_UNRESOLVED_SECURITY_SCHEME".to_string(),
                    path: format!("$.security[{idx}].{scheme_name}"),
                    message: format!(
                        "security requirement references unknown scheme '{scheme_name}'"
                    ),
                });
            }
        }
    }

    let mut seen_operation_ids: BTreeSet<String> = BTreeSet::new();
    const HTTP_METHODS: &[&str] = &[
        "get", "post", "put", "patch", "delete", "head", "options", "trace",
    ];

    for (path_key, path_item) in &doc.paths {
        if !path_key.starts_with('/') {
            issues.push(OpenApiValidationIssue {
                code: "OPENAPI_INVALID_PATH_KEY".to_string(),
                path: format!("$.paths.{path_key}"),
                message: format!("path key '{path_key}' must start with '/'"),
            });
        }

        let template_params = match extract_path_template_params(path_key) {
            Ok(params) => params,
            Err(err) => {
                issues.push(OpenApiValidationIssue {
                    code: "OPENAPI_MALFORMED_PATH_TEMPLATE".to_string(),
                    path: format!("$.paths.{path_key}"),
                    message: err,
                });
                Vec::new()
            }
        };

        if let Some(path_obj) = path_item.as_object() {
            for (method, op_val) in path_obj {
                if !HTTP_METHODS.contains(&method.as_str()) {
                    continue;
                }
                let op_path = format!("$.paths.{path_key}.{method}");
                let Some(op_obj) = op_val.as_object() else {
                    issues.push(OpenApiValidationIssue {
                        code: "OPENAPI_INVALID_OPERATION".to_string(),
                        path: op_path,
                        message: "operation must be a JSON object".to_string(),
                    });
                    continue;
                };

                if let Some(op_id) = op_obj.get("operationId").and_then(Value::as_str) {
                    if !seen_operation_ids.insert(op_id.to_string()) {
                        issues.push(OpenApiValidationIssue {
                            code: "OPENAPI_DUPLICATE_OPERATION_ID".to_string(),
                            path: format!("{op_path}.operationId"),
                            message: format!("duplicate operationId '{op_id}'"),
                        });
                    }
                }

                let responses_ok = op_obj
                    .get("responses")
                    .and_then(Value::as_object)
                    .is_some_and(|r| !r.is_empty());
                if !responses_ok {
                    issues.push(OpenApiValidationIssue {
                        code: "OPENAPI_MISSING_RESPONSES".to_string(),
                        path: format!("{op_path}.responses"),
                        message: "operation must declare at least one response".to_string(),
                    });
                }

                let declared_path_params: BTreeMap<String, bool> = op_obj
                    .get("parameters")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|param| {
                        let p = param.as_object()?;
                        if p.get("in").and_then(Value::as_str) != Some("path") {
                            return None;
                        }
                        let name = p.get("name").and_then(Value::as_str)?.to_string();
                        let required = p.get("required").and_then(Value::as_bool).unwrap_or(false);
                        Some((name, required))
                    })
                    .collect();

                for param_name in &template_params {
                    match declared_path_params.get(param_name) {
                        None => issues.push(OpenApiValidationIssue {
                            code: "OPENAPI_MISSING_PATH_PARAMETER".to_string(),
                            path: format!("{op_path}.parameters"),
                            message: format!(
                                "path template parameter '{{{param_name}}}' is not declared in parameters"
                            ),
                        }),
                        Some(false) => issues.push(OpenApiValidationIssue {
                            code: "OPENAPI_PATH_PARAMETER_NOT_REQUIRED".to_string(),
                            path: format!("{op_path}.parameters"),
                            message: format!(
                                "path parameter '{param_name}' must have required: true"
                            ),
                        }),
                        Some(true) => {}
                    }
                }
            }
        }

        collect_unresolved_refs(
            path_item,
            &format!("$.paths.{path_key}"),
            &doc.components.schemas,
            &mut issues,
        );
    }

    for (schema_name, schema_val) in &doc.components.schemas {
        collect_unresolved_refs(
            schema_val,
            &format!("$.components.schemas.{schema_name}"),
            &doc.components.schemas,
            &mut issues,
        );
    }

    if let Ok(rendered) = serde_json::to_string(doc) {
        if contains_unredacted_secret_marker(&rendered) {
            issues.push(OpenApiValidationIssue {
                code: "OPENAPI_UNREDACTED_SECRET".to_string(),
                path: "$".to_string(),
                message: "OpenAPI document contains an unredacted secret marker".to_string(),
            });
        }
    }

    issues
}

fn extract_path_template_params(path: &str) -> Result<Vec<String>, String> {
    let mut params = Vec::new();
    let mut current: Option<String> = None;
    for ch in path.chars() {
        match ch {
            '{' => {
                if current.is_some() {
                    return Err(format!("nested '{{' in path template '{path}'"));
                }
                current = Some(String::new());
            }
            '}' => {
                let Some(name) = current.take() else {
                    return Err(format!("unmatched '}}' in path template '{path}'"));
                };
                if name.trim().is_empty() {
                    return Err(format!(
                        "empty '{{}}' placeholder in path template '{path}'"
                    ));
                }
                params.push(name);
            }
            _ => {
                if let Some(buf) = current.as_mut() {
                    buf.push(ch);
                }
            }
        }
    }
    if current.is_some() {
        return Err(format!("unclosed '{{' in path template '{path}'"));
    }
    Ok(params)
}

fn collect_unresolved_refs(
    value: &Value,
    json_path: &str,
    schemas: &BTreeMap<String, Value>,
    issues: &mut Vec<OpenApiValidationIssue>,
) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get("$ref") {
                if let Some(name) = reference.strip_prefix("#/components/schemas/") {
                    if !schemas.contains_key(name) {
                        issues.push(OpenApiValidationIssue {
                            code: "OPENAPI_UNRESOLVED_SCHEMA_REF".to_string(),
                            path: format!("{json_path}.$ref"),
                            message: format!("unresolved schema reference '{reference}'"),
                        });
                    }
                }
            }
            for (k, v) in map {
                collect_unresolved_refs(v, &format!("{json_path}.{k}"), schemas, issues);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_unresolved_refs(item, &format!("{json_path}[{idx}]"), schemas, issues);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use harflow_model::{AuthFlow, Endpoint, SchemaDefinition, SchemaField};

    use super::*;

    #[test]
    fn builds_openapi_31_document_with_paths_parameters_refs_and_security() {
        let mut model = ApiModel::empty("p1", "Orders API");
        model.auth_flows.push(AuthFlow {
            id: "auth-1".into(),
            scheme: AuthScheme::Bearer,
            description: "Bearer token observed in Authorization header".into(),
            request_ids: vec!["r1".into()],
            confidence: 0.95,
        });
        model.schemas.push(SchemaDefinition {
            id: "sch-order-resp".into(),
            name: "OrderResponse".into(),
            root_type: "object".into(),
            item_type: None,
            observation_count: 3,
            fields: vec![
                SchemaField {
                    name: "id".into(),
                    inferred_type: "integer".into(),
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
                    name: "notes".into(),
                    inferred_type: "string".into(),
                    required: false,
                    nullable: true,
                    observed_count: 2,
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
                    enum_values: vec!["pending".into(), "paid".into()],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
            ],
        });
        model.endpoints.push(Endpoint {
            id: "ep-1".into(),
            operation_id: Some("get_order".into()),
            method: "GET".into(),
            host: "api.example.test".into(),
            path_template: "/v1/orders/{order_id}".into(),
            parameters: vec![
                EndpointParameter {
                    name: "order_id".into(),
                    location: ParameterLocation::Path,
                    inferred_type: "integer".into(),
                    required: true,
                    observed_count: 2,
                },
                EndpointParameter {
                    name: "include".into(),
                    location: ParameterLocation::Query,
                    inferred_type: "string".into(),
                    required: false,
                    observed_count: 1,
                },
            ],
            request_schema_id: None,
            response_schema_id: Some("sch-order-resp".into()),
            status_codes: vec![200, 404],
            status_distribution: BTreeMap::new(),
            pagination: None,
            confidence: 0.95,
            category: "api".into(),
            observed_request_ids: vec!["r1".into()],
        });

        let result = build_openapi_with_diagnostics(&model);
        let doc = result.document;
        assert_eq!(doc.openapi, "3.1.0");
        assert_eq!(doc.servers[0].url, "https://api.example.test");
        assert!(doc.components.schemas.contains_key("OrderResponse"));
        assert!(doc.components.security_schemes.contains_key("bearerAuth"));

        let get_op = &doc.paths["/v1/orders/{order_id}"]["get"];
        assert_eq!(get_op["parameters"].as_array().unwrap().len(), 2);
        assert_eq!(get_op["parameters"][0]["schema"]["type"], "integer");
        assert_eq!(get_op["parameters"][1]["required"], false);
        assert_eq!(
            get_op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/OrderResponse"
        );
        assert_eq!(
            doc.components.schemas["OrderResponse"]["properties"]["notes"]["type"],
            json!(["string", "null"])
        );

        let yaml = render_openapi_yaml(&doc).expect("yaml render");
        assert!(yaml.contains("openapi: 3.1.0"));
        assert!(yaml.contains("$ref: \"#/components/schemas/OrderResponse\""));
        assert!(yaml.contains("bearerAuth:"));
    }

    #[test]
    fn emits_diagnostics_for_empty_model_and_unknown_auth() {
        let mut model = ApiModel::empty("p-empty", "Empty");
        model.auth_flows.push(AuthFlow {
            id: "auth-unk".into(),
            scheme: AuthScheme::Unknown,
            description: "Unknown auth".into(),
            request_ids: vec![],
            confidence: 0.4,
        });
        let result = build_openapi_with_diagnostics(&model);
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.code == "OPENAPI_NO_ENDPOINTS"));
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.code == "OPENAPI_UNKNOWN_AUTH_SCHEME"));
    }
}
