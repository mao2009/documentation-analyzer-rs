//! Contract model for `documentation.contract.json`.
//!
//! The contract file is the Single Source of Truth. Unknown or invalid
//! settings are never silently ignored: loading fails loudly.

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ContractError {
    #[error("failed to read contract file {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to parse contract JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("invalid contract: {0}")]
    Invalid(String),
}

/// Top-level documentation contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "documentTypes", default)]
    pub document_types: Vec<DocumentType>,
    #[serde(rename = "changeRequirements", default)]
    pub change_requirements: Vec<ChangeRequirement>,
    #[serde(default)]
    pub protected: ProtectedConfig,
    #[serde(default)]
    pub exceptions: Vec<ExceptionEntry>,
    #[serde(rename = "overDocumentation", default)]
    pub over_documentation: Option<OverDocumentationConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentType {
    pub name: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(rename = "filenamePattern", default)]
    pub filename_pattern: Option<String>,
    #[serde(rename = "requiredSections", default)]
    pub required_sections: Vec<String>,
    #[serde(rename = "allowedSections", default)]
    pub allowed_sections: Option<Vec<String>>,
    #[serde(rename = "sectionOrder", default)]
    pub section_order: Option<Vec<String>>,
    #[serde(rename = "requiredMetadata", default)]
    pub required_metadata: Vec<String>,
    #[serde(rename = "allowedStatuses", default)]
    pub allowed_statuses: Option<Vec<String>>,
    #[serde(rename = "statusTransitions", default)]
    pub status_transitions: Option<std::collections::BTreeMap<String, Vec<String>>>,
    #[serde(rename = "uniqueIds", default)]
    pub unique_ids: bool,
    #[serde(rename = "allowEmptySections", default = "default_true")]
    pub allow_empty_sections: bool,
    #[serde(rename = "sectionAliases", default)]
    pub section_aliases: std::collections::BTreeMap<String, Vec<String>>,
    /// Banned placeholder tokens. `None` (missing/null) means the built-in
    /// defaults; `Some([])` explicitly disables the check. This distinction
    /// keeps "unset" from silently meaning the same as "disabled".
    #[serde(rename = "bannedPlaceholders", default)]
    pub banned_placeholders: Option<Vec<String>>,
    #[serde(rename = "idPattern", default)]
    pub id_pattern: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequirement {
    pub id: String,
    pub when: ChangeWhen,
    pub require: ChangeRequire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeWhen {
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequire {
    #[serde(rename = "documentType", default)]
    pub document_type: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub change: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedConfig {
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionEntry {
    #[serde(rename = "diagnosticId")]
    pub diagnostic_id: String,
    pub path: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverDocumentationConfig {
    #[serde(rename = "maxBytesPerDocument", default)]
    pub max_bytes_per_document: Option<u64>,
    #[serde(rename = "maxSectionsPerDocument", default)]
    pub max_sections_per_document: Option<usize>,
    #[serde(rename = "maxAddedDocuments", default)]
    pub max_added_documents: Option<usize>,
    #[serde(rename = "allowedDocumentTypes", default)]
    pub allowed_document_types: Option<Vec<String>>,
}

/// Reject globs that could escape the repository root.
fn reject_unsafe_pattern(where_: &str, p: &str) -> Result<(), ContractError> {
    if p.contains("..") || p.starts_with('/') || p.starts_with("\\") {
        return Err(ContractError::Invalid(format!(
            "{where_} pattern '{p}' must be relative and must not contain '..'"
        )));
    }
    if Path::new(p).is_absolute() {
        return Err(ContractError::Invalid(format!(
            "{where_} pattern '{p}' must be a relative glob"
        )));
    }
    Ok(())
}

impl Contract {
    pub fn document_type(&self, name: &str) -> Option<&DocumentType> {
        self.document_types.iter().find(|d| d.name == name)
    }
}

/// Load a contract file from disk.
pub fn load_contract(path: &Path) -> Result<Contract, ContractError> {
    let text = std::fs::read_to_string(path).map_err(|source| ContractError::Read {
        path: path.display().to_string(),
        source,
    })?;
    let contract: Contract = serde_json::from_str(&text)?;
    validate_contract(&contract)?;
    Ok(contract)
}

/// Validate semantic constraints. Never silently ignore bad config.
pub fn validate_contract(contract: &Contract) -> Result<(), ContractError> {
    if contract.schema_version == 0 || contract.schema_version > 1 {
        return Err(ContractError::Invalid(format!(
            "unsupported schemaVersion {} (expected 1)",
            contract.schema_version
        )));
    }
    if contract.document_types.is_empty() {
        return Err(ContractError::Invalid(
            "documentTypes must not be empty".to_string(),
        ));
    }
    {
        let mut seen = std::collections::HashSet::new();
        for dt in &contract.document_types {
            if !seen.insert(dt.name.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate documentType name '{}'",
                    dt.name
                )));
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for cr in &contract.change_requirements {
            if !seen.insert(cr.id.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate changeRequirement id '{}'",
                    cr.id
                )));
            }
        }
    }
    for dt in &contract.document_types {
        if dt.name.trim().is_empty() {
            return Err(ContractError::Invalid(
                "documentType.name must not be empty".to_string(),
            ));
        }
        if dt.paths.is_empty() {
            return Err(ContractError::Invalid(format!(
                "documentType '{}' must declare at least one paths entry",
                dt.name
            )));
        }
        for p in dt.paths.iter().chain(dt.exclude.iter()) {
            if p.trim().is_empty() {
                return Err(ContractError::Invalid(format!(
                    "documentType '{}' contains an empty glob pattern",
                    dt.name
                )));
            }
            reject_unsafe_pattern(&format!("documentType '{}'", dt.name), p)?;
            glob::Pattern::new(p).map_err(|e| {
                ContractError::Invalid(format!(
                    "documentType '{}' has invalid glob '{p}': {e}",
                    dt.name
                ))
            })?;
        }
        for key in ["filenamePattern", "idPattern"] {
            let pat = if key == "filenamePattern" {
                dt.filename_pattern.as_ref()
            } else {
                dt.id_pattern.as_ref()
            };
            if let Some(pat) = pat {
                regex::Regex::new(pat).map_err(|e| {
                    ContractError::Invalid(format!(
                        "documentType '{}' has invalid {key} '{pat}': {e}",
                        dt.name
                    ))
                })?;
            }
        }
        if let Some(order) = &dt.section_order {
            for s in order {
                let known = dt.required_sections.iter().any(|r| r == s)
                    || dt.allowed_sections.as_ref().is_some_and(|a| a.contains(s));
                if !known && dt.allowed_sections.is_some() {
                    return Err(ContractError::Invalid(format!(
                        "documentType '{}' sectionOrder entry '{s}' is not in requiredSections/allowedSections",
                        dt.name
                    )));
                }
            }
        }
        if let Some(transitions) = &dt.status_transitions {
            if let Some(allowed) = &dt.allowed_statuses {
                for (from, tos) in transitions {
                    if !allowed.contains(from) {
                        return Err(ContractError::Invalid(format!(
                            "documentType '{}' transition source '{from}' is not an allowedStatus",
                            dt.name
                        )));
                    }
                    for to in tos {
                        if !allowed.contains(to) {
                            return Err(ContractError::Invalid(format!(
                                "documentType '{}' transition target '{to}' is not an allowedStatus",
                                dt.name
                            )));
                        }
                    }
                }
            }
        }
    }
    for cr in &contract.change_requirements {
        if cr.id.trim().is_empty() {
            return Err(ContractError::Invalid(
                "changeRequirements[].id must not be empty".to_string(),
            ));
        }
        if cr.when.paths.is_empty() {
            return Err(ContractError::Invalid(format!(
                "changeRequirement '{}' must declare when.paths",
                cr.id
            )));
        }
        for p in cr.when.paths.iter().chain(cr.require.paths.iter()) {
            if p.trim().is_empty() {
                return Err(ContractError::Invalid(format!(
                    "changeRequirement '{}' has invalid path pattern '{p}'",
                    cr.id
                )));
            }
            reject_unsafe_pattern(&format!("changeRequirement '{}'", cr.id), p)?;
            glob::Pattern::new(p).map_err(|e| {
                ContractError::Invalid(format!(
                    "changeRequirement '{}' has invalid glob '{p}': {e}",
                    cr.id
                ))
            })?;
        }
        if cr.require.document_type.is_none() && cr.require.paths.is_empty() {
            return Err(ContractError::Invalid(format!(
                "changeRequirement '{}' must declare require.documentType or require.paths",
                cr.id
            )));
        }
        match cr.require.change.as_str() {
            "added" | "modified" | "added-or-modified" => {}
            other => {
                return Err(ContractError::Invalid(format!(
                    "changeRequirement '{}' has invalid change '{other}'",
                    cr.id
                )));
            }
        }
        if let Some(name) = &cr.require.document_type {
            if contract.document_type(name).is_none() {
                return Err(ContractError::Invalid(format!(
                    "changeRequirement '{}' references unknown documentType '{name}'",
                    cr.id
                )));
            }
        }
    }
    for p in &contract.protected.paths {
        if p.trim().is_empty() {
            return Err(ContractError::Invalid(format!(
                "protected.paths contains invalid pattern '{p}'"
            )));
        }
        reject_unsafe_pattern("protected.paths", p)?;
        glob::Pattern::new(p)
            .map_err(|e| ContractError::Invalid(format!("invalid protected glob '{p}': {e}")))?;
    }
    {
        let mut seen = std::collections::HashSet::new();
        for p in &contract.protected.paths {
            if !seen.insert(p.as_str()) {
                return Err(ContractError::Invalid(format!(
                    "duplicate protected.paths entry '{p}'"
                )));
            }
        }
    }
    if let Some(over_doc) = &contract.over_documentation {
        if let Some(allowed) = &over_doc.allowed_document_types {
            for name in allowed {
                if contract.document_type(name).is_none() {
                    return Err(ContractError::Invalid(format!(
                        "overDocumentation.allowedDocumentTypes references unknown documentType '{name}'"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Contract {
        serde_json::from_value(serde_json::json!({
            "schemaVersion": 1,
            "documentTypes": [{
                "name": "adr",
                "paths": ["docs/adr/*.md"],
                "filenamePattern": "^[0-9]{4}-[a-z0-9-]+\\.md$",
                "requiredMetadata": ["id", "status", "date"],
                "requiredSections": ["Context", "Decision"],
                "allowedStatuses": ["proposed", "accepted"],
                "uniqueIds": true,
                "allowEmptySections": false
            }]
        }))
        .unwrap()
    }

    #[test]
    fn accepts_valid_contract() {
        assert!(validate_contract(&sample()).is_ok());
    }

    #[test]
    fn rejects_unknown_fields() {
        let err: Result<Contract, _> =
            serde_json::from_str(r#"{"schemaVersion":1,"documentTypes":[],"bogusField":1}"#);
        assert!(err.is_err());
    }

    #[test]
    fn rejects_bad_regex() {
        let mut c = sample();
        c.document_types[0].filename_pattern = Some("([".to_string());
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn rejects_path_traversal_pattern() {
        let mut c = sample();
        c.document_types[0].paths = vec!["../secret/*.md".to_string()];
        assert!(validate_contract(&c).is_err());
    }

    #[test]
    fn rejects_duplicate_document_type_names() {
        let mut c = sample();
        c.document_types.push(c.document_types[0].clone());
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("duplicate documentType"), "unexpected: {err}");
    }

    #[test]
    fn rejects_duplicate_change_requirement_ids() {
        let mut c = sample();
        c.change_requirements = vec![
            serde_json::from_value(serde_json::json!({
                "id": "req",
                "when": { "paths": ["src/*.rs"] },
                "require": { "documentType": "adr", "change": "added" }
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "id": "req",
                "when": { "paths": ["src/*.rs"] },
                "require": { "documentType": "adr", "change": "added" }
            }))
            .unwrap(),
        ];
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(
            err.contains("duplicate changeRequirement"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn rejects_unknown_change_require_document_type() {
        let mut c = sample();
        c.change_requirements = vec![serde_json::from_value(serde_json::json!({
            "id": "req",
            "when": { "paths": ["src/*.rs"] },
            "require": { "documentType": "missing", "change": "added" }
        }))
        .unwrap()];
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("unknown documentType"), "unexpected: {err}");
    }

    #[test]
    fn rejects_unknown_over_documentation_document_type() {
        let mut c = sample();
        c.over_documentation = Some(
            serde_json::from_value(serde_json::json!({
                "allowedDocumentTypes": ["missing"]
            }))
            .unwrap(),
        );
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(err.contains("allowedDocumentTypes"), "unexpected: {err}");
    }

    #[test]
    fn rejects_duplicate_protected_paths() {
        let mut c = sample();
        c.protected.paths = vec!["docs/locked.md".to_string(), "docs/locked.md".to_string()];
        let err = validate_contract(&c).unwrap_err().to_string();
        assert!(
            err.contains("duplicate protected.paths"),
            "unexpected: {err}"
        );
    }
}
