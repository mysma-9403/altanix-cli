use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Kategoria źródła niesanitaryzowanych danych (Taint Source)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TaintSourceKind {
    HttpBodyOrParam,
    CliArgument,
    EnvironmentVariable,
    NetworkSocket,
    FileSystemInput,
}

/// Kategoria niebezpiecznego ujścia danych (Taint Sink)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TaintSinkKind {
    SqlExecution,
    CommandExecution,
    PathTraversal,
    EvalOrDynamicCode,
    UnescapedHtmlOutput,
}

/// Wykryta luka przepływu skażonych danych (Taint Vulnerability)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintVulnerability {
    pub file_path: String,
    pub line_number: usize,
    pub source_variable: String,
    pub source_kind: TaintSourceKind,
    pub sink_kind: TaintSinkKind,
    pub sink_expression: String,
    pub propagation_trace: Vec<String>,
    pub severity: String,
    pub description: String,
    pub suggested_sanitizer: String,
}

static SOURCE_PATTERNS: LazyLock<Vec<(TaintSourceKind, Regex)>> = LazyLock::new(|| {
    vec![
        (
            TaintSourceKind::HttpBodyOrParam,
            Regex::new(r"(?i)(?:req|request)\.(?:body|query|param|params|headers?|text|json)\b|Path\(|Query\(|Json\(|FormData\(").unwrap(),
        ),
        (
            TaintSourceKind::CliArgument,
            Regex::new(r"std::env::args|env::args|process\.argv|sys\.argv|clap::|structopt").unwrap(),
        ),
        (
            TaintSourceKind::EnvironmentVariable,
            Regex::new(r"std::env::var|env::var|os\.environ|process\.env").unwrap(),
        ),
        (
            TaintSourceKind::FileSystemInput,
            Regex::new(r"fs::read_to_string|std::fs::read|open\(.+?\.read").unwrap(),
        ),
    ]
});

static SINK_PATTERNS: LazyLock<Vec<(TaintSinkKind, Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            TaintSinkKind::SqlExecution,
            Regex::new(r"(?i)(?:sqlx::query|conn\.execute|db\.query|cursor\.execute|session\.execute|raw_query)\s*\(").unwrap(),
            "Użyj sparametryzowanych zapytań ($1, ?) lub ORM zamiast formatowania stringów SQL",
        ),
        (
            TaintSinkKind::CommandExecution,
            Regex::new(r"(?i)(?:Command::new|std::process::Command|exec\(|system\(|popen\()\s*").unwrap(),
            "Zwaliduj wejście z białą listą dozwolonych argumentów i unikaj powłoki sh/bash",
        ),
        (
            TaintSinkKind::PathTraversal,
            Regex::new(r"(?i)(?:fs::read|fs::write|std::fs::|File::open|File::create)\s*\(").unwrap(),
            "Oczyść ścieżkę z sekwencji '../' i zweryfikuj czy znajduje się w dozwolonym katalogu bazowym",
        ),
        (
            TaintSinkKind::EvalOrDynamicCode,
            Regex::new(r"(?i)\b(?:eval|exec|vm\.runInThisContext)\s*\(").unwrap(),
            "Unikaj dynamicznej ewaluacji kodu na niezaufanych danych wejściowych",
        ),
    ]
});

static SANITIZER_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"(?i)sanitize|validate|escape|encode|parse::<|clean_|whitelist|verify_").unwrap(),
    ]
});

static ASSIGNMENT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:let\s+(?:mut\s+)?|const\s+|var\s+)?([a-zA-Z0-9_]+)\s*=\s*(.+?);?$").unwrap()
});

pub struct TaintAnalyzer;

impl TaintAnalyzer {
    /// Analizuje pojedynczy plik diff lub kod źródłowy w poszukiwaniu niechronionego przepływu danych
    pub fn analyze_file(file_diff: &FileDiff) -> Vec<TaintVulnerability> {
        let mut vulnerabilities = Vec::new();
        let mut tainted_vars: HashMap<String, (TaintSourceKind, usize, Vec<String>)> = HashMap::new();
        let mut sanitized_vars: HashSet<String> = HashSet::new();

        // Zbieramy wszystkie dodane/zmienione linie
        for hunk in &file_diff.hunks {
            for line in &hunk.lines {
                if line.origin != '+' {
                    continue;
                }
                let line_num = line.new_lineno.unwrap_or(hunk.new_start);
                let content = line.content.trim();

                // 1. Sprawdzamy czy linia definiuje nowe źródło skażenia (Taint Source)
                if let Some(caps) = ASSIGNMENT_REGEX.captures(content) {
                    let var_name = caps[1].to_string();
                    let expr = caps[2].to_string();

                    let mut is_source = false;
                    for (src_kind, pat) in SOURCE_PATTERNS.iter() {
                        if pat.is_match(&expr) {
                            tainted_vars.insert(
                                var_name.clone(),
                                (src_kind.clone(), line_num, vec![format!("L{}: inicjalizacja z niezaufanego źródła `{}`", line_num, expr)]),
                            );
                            is_source = true;
                            break;
                        }
                    }

                    // 2. Propagacja: let b = a (jeśli a jest skażone)
                    if !is_source {
                        for (tainted, (src_kind, orig_line, history)) in tainted_vars.clone() {
                            if expr.contains(&tainted) {
                                // Sprawdź czy nastąpiła sanityzacja
                                let is_sanitized = SANITIZER_PATTERNS.iter().any(|pat| pat.is_match(&expr));
                                if is_sanitized {
                                    sanitized_vars.insert(var_name.clone());
                                } else {
                                    let mut new_hist = history;
                                    new_hist.push(format!("L{}: przypisanie ze skażonej zmiennej `{}`", line_num, tainted));
                                    tainted_vars.insert(var_name.clone(), (src_kind, orig_line, new_hist));
                                }
                            }
                        }
                    }
                }

                // 3. Sprawdzamy czy linia wywołuje niebezpieczne ujście (Taint Sink)
                for (sink_kind, sink_pat, suggestion) in SINK_PATTERNS.iter() {
                    if sink_pat.is_match(content) {
                        for (tainted_var, (src_kind, _orig_line, history)) in &tainted_vars {
                            if content.contains(tainted_var) && !sanitized_vars.contains(tainted_var) {
                                vulnerabilities.push(TaintVulnerability {
                                    file_path: file_diff.new_path.clone(),
                                    line_number: line_num,
                                    source_variable: tainted_var.clone(),
                                    source_kind: src_kind.clone(),
                                    sink_kind: sink_kind.clone(),
                                    sink_expression: content.to_string(),
                                    propagation_trace: history.clone(),
                                    severity: "CRITICAL".to_string(),
                                    description: format!(
                                        "Niezaufane dane z `{}` trafiają bezpośrednio do krytycznego ujścia `{:?}` bez wymaganej sanityzacji.",
                                        tainted_var, sink_kind
                                    ),
                                    suggested_sanitizer: suggestion.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }

        vulnerabilities
    }

    /// Analizuje zestaw plików w całym PR
    pub fn analyze_diff(files: &[FileDiff]) -> Vec<TaintVulnerability> {
        let mut results = Vec::new();
        for file in files {
            results.extend(Self::analyze_file(file));
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    #[test]
    fn test_taint_flow_to_sql_injection() {
        let diff_sample = r#"diff --git a/src/api.rs b/src/api.rs
--- a/src/api.rs
+++ b/src/api.rs
@@ -10,4 +10,6 @@ pub async fn handle(req: Request) {
+    let user_input = req.query("user_id");
+    let query = format!("SELECT * FROM users WHERE id = '{}'", user_input);
+    db.query(&query).await;
 }
"#;
        let files = DiffParser::parse(diff_sample);
        assert_eq!(files.len(), 1);
        let vulns = TaintAnalyzer::analyze_diff(&files);
        assert!(!vulns.is_empty(), "Oczekiwano wykrycia luki skażonego przepływu");
        let v = &vulns[0];
        assert_eq!(v.sink_kind, TaintSinkKind::SqlExecution);
        assert_eq!(v.source_kind, TaintSourceKind::HttpBodyOrParam);
        assert_eq!(v.severity, "CRITICAL");
    }

    #[test]
    fn test_taint_flow_with_sanitizer_suppressed() {
        let diff_sample = r#"diff --git a/src/api.rs b/src/api.rs
--- a/src/api.rs
+++ b/src/api.rs
@@ -10,4 +10,6 @@ pub async fn handle(req: Request) {
+    let raw_input = req.query("file");
+    let safe_input = sanitize_path(raw_input);
+    fs::read_to_string(&safe_input);
 }
"#;
        let files = DiffParser::parse(diff_sample);
        let vulns = TaintAnalyzer::analyze_diff(&files);
        assert!(vulns.is_empty(), "Sanityzowane wejście nie powinno generować fałszywego alarmu");
    }
}
