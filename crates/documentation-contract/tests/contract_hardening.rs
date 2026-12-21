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

// ---- Ordered state semantics and planned/actual dates (Issue #21) ----

fn state_contract(
    columns: serde_json::Value,
    comparison: serde_json::Value,
) -> documentation_contract::Contract {
    let mut tables = vec![
        serde_json::json!({
            "id": "canon", "documentType": "guide", "heading": "Canonical",
            "keyColumn": "ID", "columns": columns
        }),
        serde_json::json!({
            "id": "trans", "documentType": "guide", "heading": "Transcription",
            "keyColumn": "ID", "columns": columns
        }),
    ];
    // The caller may override the canonical column constraints by passing an
    // object with a "canonical"/"transcription" split.
    if let Some(split) = columns.get("canonical") {
        tables[0]["columns"] = split.clone();
        tables[1]["columns"] = columns.get("transcription").cloned().unwrap_or_default();
    }
    let mut value = serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
        "markdownTables": tables,
    });
    if !comparison.is_null() {
        value["tableComparisons"] = serde_json::json!([{
            "id": "state",
            "canonical": {"table": "canon"},
            "transcription": {"table": "trans"},
            "columns": {"Status": "Status"},
            "compare": comparison
        }]);
    }
    serde_json::from_value(value).expect("state contract deserializes")
}

#[test]
fn old_table_contract_loads_with_state_fields_absent() {
    let contract = state_contract(
        serde_json::json!({"Status": {"enum": ["OK"]}}),
        serde_json::Value::Null,
    );
    validate_contract(&contract).unwrap();
    assert!(contract.markdown_tables[0].columns["Status"]
        .state_rank
        .is_none());
    assert!(contract.markdown_tables[0].planned_column.is_none());
    assert!(contract.table_comparisons.is_empty());
}

#[test]
fn accepts_ranked_columns_and_at_least_comparison() {
    let contract = state_contract(
        serde_json::json!({"Status": {
            "enum": ["DRAFT", "VERIFIED"],
            "stateRank": ["DRAFT", "VERIFIED"]
        }}),
        serde_json::json!({"Status": "at-least"}),
    );
    validate_contract(&contract).unwrap();
}

#[test]
fn rejects_invalid_state_rank_lists() {
    for (rank, needle) in [
        (serde_json::json!([]), "must not be empty"),
        (serde_json::json!([""]), "empty state"),
        (serde_json::json!(["A", "A"]), "repeats state"),
    ] {
        let contract = state_contract(
            serde_json::json!({"Status": {"stateRank": rank}}),
            serde_json::Value::Null,
        );
        let err = validate_contract(&contract).unwrap_err().to_string();
        assert!(err.contains(needle), "expected '{needle}', got: {err}");
    }
}

#[test]
fn rejects_enum_state_missing_from_state_rank() {
    let contract = state_contract(
        serde_json::json!({"Status": {
            "enum": ["DRAFT", "VERIFIED"],
            "stateRank": ["DRAFT"]
        }}),
        serde_json::Value::Null,
    );
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("is not listed in stateRank"), "{err}");
}

#[test]
fn rejects_at_least_without_state_rank_on_both_sides() {
    // Canonical ranked, transcription not.
    let contract = state_contract(
        serde_json::json!({
            "canonical": {"Status": {"stateRank": ["A", "B"]}},
            "transcription": {"Status": {"enum": ["A", "B"]}}
        }),
        serde_json::json!({"Status": "at-least"}),
    );
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("stateRank is not declared on both"), "{err}");

    // Exact needs no rank at all.
    let exact = state_contract(
        serde_json::json!({"Status": {"enum": ["A", "B"]}}),
        serde_json::json!({"Status": "exact"}),
    );
    validate_contract(&exact).unwrap();
}

#[test]
fn rejects_at_least_with_different_rank_vocabularies() {
    // Ranks are positions: ["A","B"] vs ["B","A"] would make canonical A and
    // transcription B compare as the same rank, a false pass.
    let contract = state_contract(
        serde_json::json!({
            "canonical": {"Status": {"stateRank": ["A", "B"]}},
            "transcription": {"Status": {"stateRank": ["B", "A"]}}
        }),
        serde_json::json!({"Status": "at-least"}),
    );
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("stateRank vocabularies differ"), "{err}");

    // Identical lists remain accepted.
    let same = state_contract(
        serde_json::json!({"Status": {"stateRank": ["A", "B"]}}),
        serde_json::json!({"Status": "at-least"}),
    );
    validate_contract(&same).unwrap();
}

#[test]
fn rejects_compare_for_an_unmapped_column() {
    let contract = state_contract(
        serde_json::json!({"Status": {"stateRank": ["A", "B"]}}),
        serde_json::json!({"Other": "at-least"}),
    );
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("is not mapped in columns"), "{err}");
}

#[test]
fn rejects_half_a_planned_actual_pair() {
    let contract: documentation_contract::Contract = serde_json::from_value(serde_json::json!({
        "schemaVersion": 1,
        "documentTypes": [{"name": "guide", "paths": ["docs/*.md"]}],
        "markdownTables": [{
            "id": "dates", "documentType": "guide", "heading": "Milestones",
            "plannedColumn": "Planned"
        }]
    }))
    .unwrap();
    let err = validate_contract(&contract).unwrap_err().to_string();
    assert!(err.contains("together"), "{err}");
}

#[test]
fn schema_markdown_table_properties_match_serde_fields() {
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/documentation.contract.schema.json");
    let schema: Value =
        serde_json::from_str(&std::fs::read_to_string(&schema_path).unwrap()).unwrap();
    let schema_keys: Vec<&str> = schema
        .pointer("/properties/markdownTables/items/properties")
        .expect("markdownTables item properties")
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let table: documentation_contract::MarkdownTable = serde_json::from_value(serde_json::json!({
        "id": "t", "documentType": "guide", "heading": "H",
        "keyColumn": "ID", "requiredColumns": ["ID"], "document": "docs/a.md",
        "plannedColumn": "Planned", "actualColumn": "Actual",
        "columns": {"Status": {"stateRank": ["A", "B"]}}
    }))
    .unwrap();
    let table_value = serde_json::to_value(&table).unwrap();
    let serde_keys: Vec<&str> = table_value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for key in &schema_keys {
        assert!(
            serde_keys.contains(key),
            "schema key '{key}' missing from serde: {serde_keys:?}"
        );
    }
    for key in &serde_keys {
        assert!(
            schema_keys.contains(key),
            "serde key '{key}' missing from schema: {schema_keys:?}"
        );
    }
}

#[test]
fn schema_table_comparison_properties_match_serde_fields() {
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/documentation.contract.schema.json");
    let schema: Value =
        serde_json::from_str(&std::fs::read_to_string(&schema_path).unwrap()).unwrap();
    let schema_keys: Vec<&str> = schema
        .pointer("/properties/tableComparisons/items/properties")
        .expect("tableComparisons item properties")
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let comparison: documentation_contract::TableComparison =
        serde_json::from_value(serde_json::json!({
            "id": "c",
            "canonical": {"table": "a"},
            "transcription": {"table": "b"},
            "columns": {"Status": "Status"},
            "requireValue": true,
            "compare": {"Status": "at-least"}
        }))
        .unwrap();
    let comparison_value = serde_json::to_value(&comparison).unwrap();
    let serde_keys: Vec<&str> = comparison_value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for key in &schema_keys {
        assert!(
            serde_keys.contains(key),
            "schema key '{key}' missing from serde: {serde_keys:?}"
        );
    }
    for key in &serde_keys {
        assert!(
            schema_keys.contains(key),
            "serde key '{key}' missing from schema: {schema_keys:?}"
        );
    }
}
