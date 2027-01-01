use std::collections::BTreeMap;

use harflow_model::{
    ApiModel, AuthFlow, AuthScheme, Endpoint, EndpointParameter, ParameterLocation,
    SchemaDefinition, SchemaField,
};
use harflow_openapi::{
    build_openapi_with_diagnostics, render_openapi_json, render_openapi_yaml,
    validate_openapi_document,
};
use serde_json::json;

fn rich_api_model() -> ApiModel {
    let mut model = ApiModel::empty("proj-conformance", "Payments & Auth API");
    model.auth_flows = vec![
        AuthFlow {
            id: "auth-bearer".into(),
            scheme: AuthScheme::Bearer,
            description: "Bearer token".into(),
            request_ids: vec!["r1".into()],
            confidence: 0.95,
        },
        AuthFlow {
            id: "auth-oauth".into(),
            scheme: AuthScheme::OauthLike,
            description: "OAuth2 JWT".into(),
            request_ids: vec!["r2".into()],
            confidence: 0.9,
        },
        AuthFlow {
            id: "auth-apikey".into(),
            scheme: AuthScheme::ApiKey,
            description: "Header API key".into(),
            request_ids: vec!["r2".into()],
            confidence: 0.88,
        },
        AuthFlow {
            id: "auth-cookie".into(),
            scheme: AuthScheme::CookieSession,
            description: "Session cookie".into(),
            request_ids: vec!["r3".into()],
            confidence: 0.85,
        },
        AuthFlow {
            id: "auth-csrf".into(),
            scheme: AuthScheme::Csrf,
            description: "CSRF header".into(),
            request_ids: vec!["r3".into()],
            confidence: 0.85,
        },
    ];

    model.schemas = vec![
        SchemaDefinition {
            id: "sch-payment-req".into(),
            name: "CreatePaymentRequest".into(),
            root_type: "object".into(),
            item_type: None,
            observation_count: 4,
            fields: vec![
                SchemaField {
                    name: "amount".into(),
                    inferred_type: "number".into(),
                    required: true,
                    nullable: false,
                    observed_count: 4,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
                SchemaField {
                    name: "metadata".into(),
                    inferred_type: "string".into(),
                    required: false,
                    nullable: true,
                    observed_count: 2,
                    union_types: vec!["string".into(), "integer".into()],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
            ],
        },
        SchemaDefinition {
            id: "sch-payment-resp".into(),
            name: "PaymentResponse".into(),
            root_type: "object".into(),
            item_type: None,
            observation_count: 4,
            fields: vec![SchemaField {
                name: "id".into(),
                inferred_type: "string".into(),
                required: true,
                nullable: false,
                observed_count: 4,
                union_types: vec![],
                enum_values: vec![],
                item_type: None,
                nested_fields: vec![],
                type_counts: BTreeMap::new(),
            }],
        },
    ];

    model.endpoints = vec![Endpoint {
        id: "ep-create-payment".into(),
        operation_id: Some("create_payment".into()),
        method: "POST".into(),
        host: "api.example.test".into(),
        path_template: "/v1/accounts/{accountId}/payments".into(),
        parameters: vec![
            EndpointParameter {
                name: "accountId".into(),
                location: ParameterLocation::Path,
                inferred_type: "string".into(),
                required: true,
                observed_count: 4,
            },
            EndpointParameter {
                name: "dryRun".into(),
                location: ParameterLocation::Query,
                inferred_type: "boolean".into(),
                required: false,
                observed_count: 1,
            },
        ],
        request_schema_id: Some("sch-payment-req".into()),
        response_schema_id: Some("sch-payment-resp".into()),
        status_codes: vec![201, 400],
        status_distribution: BTreeMap::new(),
        pagination: None,
        confidence: 0.96,
        category: "payments".into(),
        observed_request_ids: vec!["r1".into(), "r2".into()],
    }];

    model
}

#[test]
fn generated_document_passes_openapi_31_conformance_gate() {
    let result = build_openapi_with_diagnostics(&rich_api_model());
    let issues = validate_openapi_document(&result.document);
    assert!(
        issues.is_empty(),
        "expected zero OpenAPI 3.1 validation issues, got: {issues:#?}"
    );

    let json_text = render_openapi_json(&result.document).expect("render openapi json");
    let yaml_text = render_openapi_yaml(&result.document).expect("render openapi yaml");
    assert!(json_text.contains("\"openapi\": \"3.1.0\""));
    assert!(yaml_text.contains("openapi: 3.1.0") || yaml_text.contains("openapi: \"3.1.0\""));
    assert_eq!(result.document.components.security_schemes.len(), 5);
}

#[test]
fn validator_catches_broken_refs_missing_path_params_and_unknown_security() {
    let mut doc = build_openapi_with_diagnostics(&rich_api_model()).document;
    doc.openapi = "3.0.3".into();
    doc.security
        .push(BTreeMap::from([("ghostAuth".into(), vec![])]));
    doc.paths.insert(
        "missing-slash/{id}".into(),
        json!({
            "get": {
                "operationId": "dupOp",
                "responses": {}
            },
            "post": {
                "operationId": "dupOp",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/DoesNotExist" }
                        }
                    }
                },
                "responses": { "200": { "description": "ok" } }
            }
        }),
    );

    let issues = validate_openapi_document(&doc);
    let codes: Vec<&str> = issues.iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"OPENAPI_INVALID_VERSION"));
    assert!(codes.contains(&"OPENAPI_UNRESOLVED_SECURITY_SCHEME"));
    assert!(codes.contains(&"OPENAPI_INVALID_PATH_KEY"));
    assert!(codes.contains(&"OPENAPI_DUPLICATE_OPERATION_ID"));
    assert!(codes.contains(&"OPENAPI_MISSING_RESPONSES"));
    assert!(codes.contains(&"OPENAPI_MISSING_PATH_PARAMETER"));
    assert!(codes.contains(&"OPENAPI_UNRESOLVED_SCHEMA_REF"));
}
