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
