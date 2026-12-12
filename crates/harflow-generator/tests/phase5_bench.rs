use std::collections::BTreeMap;
use std::time::Instant;

use harflow_generator::{generate_sdk_preview, SdkTarget};
use harflow_model::{
    ApiModel, AuthFlow, AuthScheme, Endpoint, EndpointParameter, ParameterLocation,
    SchemaDefinition, SchemaField,
};

fn build_100_endpoint_model() -> ApiModel {
    let mut model = ApiModel::empty("bench-100", "Benchmark 100 API");
    model.auth_flows.push(AuthFlow {
        id: "auth-bearer".into(),
        scheme: AuthScheme::Bearer,
        description: "Bearer token".into(),
        request_ids: vec!["r0".into()],
        confidence: 0.99,
    });

    for idx in 0..100usize {
        let req_id = format!("sch-req-{idx}");
        let resp_id = format!("sch-resp-{idx}");
        model.schemas.push(SchemaDefinition {
            id: req_id.clone(),
            name: format!("Resource{idx}Request"),
            root_type: "object".into(),
            item_type: None,
            observation_count: 5,
            fields: vec![
                SchemaField {
                    name: "name".into(),
                    inferred_type: "string".into(),
                    required: true,
                    nullable: false,
                    observed_count: 5,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
                SchemaField {
                    name: "count".into(),
                    inferred_type: "integer".into(),
                    required: false,
                    nullable: true,
                    observed_count: 3,
                    union_types: vec![],
                    enum_values: vec![],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
            ],
        });
        model.schemas.push(SchemaDefinition {
            id: resp_id.clone(),
            name: format!("Resource{idx}Response"),
            root_type: "object".into(),
            item_type: None,
            observation_count: 5,
            fields: vec![
                SchemaField {
                    name: "id".into(),
                    inferred_type: "string".into(),
                    required: true,
                    nullable: false,
                    observed_count: 5,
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
                    observed_count: 5,
                    union_types: vec![],
                    enum_values: vec!["active".into(), "archived".into()],
                    item_type: None,
                    nested_fields: vec![],
                    type_counts: BTreeMap::new(),
                },
            ],
        });

        let method = if idx % 2 == 0 { "GET" } else { "POST" };
        model.endpoints.push(Endpoint {
            id: format!("ep-{idx}"),
            operation_id: Some(format!("{}_resource_{idx}", method.to_ascii_lowercase())),
            method: method.into(),
            host: "api.bench.test".into(),
            path_template: format!("/v1/resources/{idx}/{{item_id}}"),
            parameters: vec![
                EndpointParameter {
                    name: "item_id".into(),
                    location: ParameterLocation::Path,
                    inferred_type: "string".into(),
                    required: true,
                    observed_count: 5,
                },
                EndpointParameter {
                    name: "limit".into(),
                    location: ParameterLocation::Query,
                    inferred_type: "integer".into(),
                    required: false,
                    observed_count: 2,
                },
            ],
            request_schema_id: if method == "POST" { Some(req_id) } else { None },
            response_schema_id: Some(resp_id),
            status_codes: vec![200],
            status_distribution: BTreeMap::new(),
            pagination: None,
            confidence: 0.95,
            category: "api".into(),
            observed_request_ids: vec![format!("r-{idx}")],
        });
    }

    model
}

#[test]
fn generates_100_endpoint_python_and_typescript_sdks_under_2s_budget() {
    let model = build_100_endpoint_model();
    let start = Instant::now();
    let py = generate_sdk_preview(&model, SdkTarget::PythonHttpx).expect("python sdk");
    let ts = generate_sdk_preview(&model, SdkTarget::TypeScriptFetch).expect("typescript sdk");
    let elapsed_ms = start.elapsed().as_millis();

    assert_eq!(py.files.len(), 9);
    assert_eq!(ts.files.len(), 9);
    assert!(
        elapsed_ms < 2_000,
        "100-endpoint Python+TS SDK generation exceeded 2000ms budget: {elapsed_ms}ms"
    );
}
