//! Hardening tests for the contract model (Lane B).
//!
//! Covers duplicate/referential validation plus a read-only
//! schema-consistency check against
//! `schemas/documentation.contract.schema.json`.

use documentation_contract::validate_contract;
use serde_json::Value;

fn valid_contract() -> documentation_contract::Contract {
    serde_json::from_value(serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{
            "name": "adr",
            "paths": ["docs/adr/*.md"]
        }],
        "protected": { "paths": [] }
    }))
    .unwrap()
}

#[test]
fn rejects_duplicate_document_type_names() {
    let mut contract = valid_contract();
    contract
        .document_types
        .push(contract.document_types[0].clone());
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("duplicate documentType"), "{err}");
}

#[test]
fn rejects_duplicate_change_requirement_ids() {
    let mut contract = valid_contract();
    let requirement: documentation_contract::ChangeRequirement =
        serde_json::from_value(serde_json::json!({
            "id": "code-change-needs-adr",
            "when": { "paths": ["src/**/*.rs"] },
            "require": { "documentType": "adr", "change": "added" }
        }))
        .unwrap();
    contract.change_requirements = vec![requirement.clone(), requirement];
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("duplicate changeRequirement"), "{err}");
}

#[test]
fn rejects_unknown_change_require_document_type() {
    let mut contract = valid_contract();
    contract.change_requirements = vec![serde_json::from_value(serde_json::json!({
        "id": "code-change-needs-adr",
        "when": { "paths": ["src/**/*.rs"] },
        "require": { "documentType": "no-such-type", "change": "added" }
    }))
    .unwrap()];
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("unknown documentType"), "{err}");
}

#[test]
fn rejects_unknown_allowed_document_type() {
    let mut contract = valid_contract();
    contract.over_documentation = Some(
        serde_json::from_value(serde_json::json!({
            "allowedDocumentTypes": ["no-such-type"]
        }))
        .unwrap(),
    );
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("allowedDocumentTypes"), "{err}");
}

#[test]
fn rejects_duplicate_protected_paths() {
    let mut contract = valid_contract();
    contract.protected.paths = vec!["docs/locked.md".to_string(), "docs/locked.md".to_string()];
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("duplicate protected.paths"), "{err}");
}

fn trace_contract(trace_patch: serde_json::Value) -> documentation_contract::Contract {
    let mut trace = serde_json::json!({
        "id": "trace",
        "definitions": { "table": "defs", "column": "ID" },
        "references": [{ "table": "refs", "column": "ID" }]
    });
    for (k, v) in trace_patch.as_object().expect("object") {
        trace[k] = v.clone();
    }
    serde_json::from_value(serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
        "markdownTables": [
            {"id": "defs", "documentType": "guide", "heading": "Defs"},
            {"id": "refs", "documentType": "guide", "heading": "Refs"}
        ],
        "idTraceability": [trace]
    }))
    .unwrap()
}

#[test]
fn old_id_traceability_contract_loads_with_new_settings_absent() {
    let contract = trace_contract(serde_json::json!({}));
    validate_contract(&contract).unwrap();
    assert!(contract.id_traceability[0].reference_parsing.is_none());
    assert!(contract.id_traceability[0].prefix_scope.is_none());
}

#[test]
fn accepts_opt_in_reference_parsing_and_scope() {
    let contract = trace_contract(serde_json::json!({
        "referenceParsing": { "mode": "extract", "expandRanges": true },
        "prefixScope": { "include": ["X"], "exclude": ["Y"] }
    }));
    validate_contract(&contract).unwrap();
}

#[test]
fn rejects_same_prefix_in_include_and_exclude() {
    let contract = trace_contract(serde_json::json!({
        "prefixScope": { "include": ["X"], "exclude": ["X"] }
    }));
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("both include and exclude"), "{err}");
}

#[test]
fn rejects_empty_or_invalid_or_duplicate_prefixes() {
    for (scope, needle) in [
        (
            serde_json::json!({"include": [], "exclude": []}),
            "must not be empty",
        ),
        (serde_json::json!({"include": ["X-"]}), "invalid prefix"),
        (serde_json::json!({"include": ["1X"]}), "invalid prefix"),
        (serde_json::json!({"include": ["X", "X"]}), "repeats prefix"),
    ] {
        let contract = trace_contract(serde_json::json!({ "prefixScope": scope }));
        let err = validate_contract(&contract).unwrap_err().to_string();
        assert!(err.contains(needle), "expected '{needle}', got: {err}");
    }
}

#[test]
fn rejects_unknown_reference_mode_and_fields() {
    let bad_mode = serde_json::from_value::<documentation_contract::Contract>(serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
        "idTraceability": [{
            "id": "t",
            "definitions": {"table": "x", "column": "ID"},
            "references": [{"table": "x", "column": "ID"}],
            "referenceParsing": {"mode": "guess"}
        }]
    }));
    assert!(bad_mode.is_err());
    let unknown_field =
        serde_json::from_value::<documentation_contract::Contract>(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
            "idTraceability": [{
                "id": "t",
                "definitions": {"table": "x", "column": "ID"},
                "references": [{"table": "x", "column": "ID"}],
                "referenceParsing": {"unknown": true}
            }]
        }));
    assert!(unknown_field.is_err());
}

#[test]
fn schema_document_type_properties_match_serde_fields() {
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/documentation.contract.schema.json");
    let text = std::fs::read_to_string(&schema_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", schema_path.display()));
    let schema: Value = serde_json::from_str(&text).expect("schema must be valid JSON");

    let properties = schema
        .pointer("/properties/documentTypes/items/properties")
        .expect("schema must define documentTypes items properties");
    let schema_keys: Vec<&str> = properties
        .as_object()
        .expect("documentTypes properties must be an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        !schema_keys.is_empty(),
        "schema lists no documentTypes properties"
    );

    // Derive the serde (JSON) field names from the model itself so the
    // assertion tracks `#[serde(rename = ...)]` attributes automatically.
    let document_type: documentation_contract::DocumentType =
        serde_json::from_value(serde_json::json!({
            "name": "adr",
            "paths": ["docs/adr/*.md"]
        }))
        .unwrap();
    let serialized = serde_json::to_value(&document_type).expect("DocumentType serializes");
    let serde_keys: Vec<&str> = serialized
        .as_object()
        .expect("DocumentType serializes to an object")
        .keys()
        .map(String::as_str)
        .collect();

    // Spot-check camelCase renames so a silent rename regression is caught.
    for expected in [
        "filenamePattern",
        "requiredSections",
        "allowedSections",
        "sectionOrder",
        "requiredMetadata",
        "allowedStatuses",
        "statusTransitions",
        "uniqueIds",
        "allowEmptySections",
        "sectionAliases",
        "bannedPlaceholders",
        "idPattern",
    ] {
        assert!(
            serde_keys.contains(&expected),
            "serde fields missing spot-checked key '{expected}': {serde_keys:?}"
        );
    }

    for key in &schema_keys {
        assert!(
            serde_keys.contains(key),
            "schema documentTypes property '{key}' has no matching serde field in DocumentType: {serde_keys:?}"
        );
    }
}

#[test]
fn schema_id_traceability_properties_match_serde_fields() {
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/documentation.contract.schema.json");
    let text = std::fs::read_to_string(&schema_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", schema_path.display()));
    let schema: Value = serde_json::from_str(&text).expect("schema must be valid JSON");
    let schema_keys: Vec<&str> = schema
        .pointer("/properties/idTraceability/items/properties")
        .expect("schema must define idTraceability item properties")
        .as_object()
        .expect("properties object")
        .keys()
        .map(String::as_str)
        .collect();

    let trace: documentation_contract::IdTraceability = serde_json::from_value(serde_json::json!({
        "id": "trace",
        "definitions": { "table": "defs", "column": "ID" },
        "references": [{ "table": "refs", "column": "ID" }],
        "requireComplete": true,
        "referenceParsing": { "mode": "extract", "expandRanges": true },
        "prefixScope": { "include": ["X"], "exclude": ["Y"] }
    }))
    .unwrap();
    let serialized = serde_json::to_value(&trace).expect("IdTraceability serializes");
    let serde_keys: Vec<&str> = serialized
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();

    for key in &schema_keys {
        assert!(
            serde_keys.contains(key),
            "schema idTraceability property '{key}' has no matching serde field: {serde_keys:?}"
        );
    }
    for key in &serde_keys {
        assert!(
            schema_keys.contains(key),
            "serde field '{key}' is missing from the idTraceability schema: {schema_keys:?}"
        );
    }
}
