use serde::{Deserialize, Serialize};

/// OSV.dev vulnerability query for a single dependency
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub package: OsvPackage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvBatchQuery {
    pub queries: Vec<OsvQuery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvBatchResponse {
    #[serde(default)]
    pub results: Vec<OsvResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvPackage {
    pub name: String,
    pub ecosystem: String, // "crates.io", "npm", "PyPI", "Go", "Maven"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvResponse {
    #[serde(default)]
    pub vulns: Vec<OsvVulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvVulnerability {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    pub details: Option<String>,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub modified: Option<String>,
}
