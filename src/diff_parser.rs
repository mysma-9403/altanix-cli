use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

static HUNK_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)").unwrap()
});

static CARGO_PACKAGE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\+name = "([^"]+)"\s*\n\+version = "([^"]+)""#).unwrap()
});

static NPM_PACKAGE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""node_modules/([^"]+)":\s*\{\s*"version":\s*"([^"]+)""#).unwrap()
});

/// Pojedyncza zmiana w pliku wyciągnięta z diffa
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FileDiff {
    pub old_path: String,
    pub new_path: String,
    pub hunks: Vec<DiffHunk>,
    pub is_deleted: bool,
    pub is_new: bool,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub header_comment: String,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone)]
pub struct DiffLine {
    pub origin: char, // ' ', '+', '-'
    pub content: String,
    pub old_lineno: Option<usize>,
    pub new_lineno: Option<usize>,
}

pub struct DiffParser;

impl DiffParser {
    /// Parsuje surowy tekst git diff (np. z git diff -U10 lub GitHub PR diff API)
    pub fn parse(diff_text: &str) -> Vec<FileDiff> {
        let mut files = Vec::new();
        let mut current_file: Option<FileDiff> = None;
        let mut current_hunk: Option<DiffHunk> = None;

        let mut old_line_counter = 0;
        let mut new_line_counter = 0;

        for line in diff_text.lines() {
            if line.starts_with("diff --git ") {
                if let Some(hunk) = current_hunk.take() {
                    if let Some(f) = current_file.as_mut() {
                        f.hunks.push(hunk);
                    }
                }
                if let Some(f) = current_file.take() {
                    files.push(f);
                }

                // Parsuj ścieżki a/ i b/
                let parts: Vec<&str> = line.split_whitespace().collect();
                let old_path = parts.get(2).unwrap_or(&"a/unknown").trim_start_matches("a/").to_string();
                let new_path = parts.get(3).unwrap_or(&"b/unknown").trim_start_matches("b/").to_string();

                current_file = Some(FileDiff {
                    old_path,
                    new_path,
                    hunks: Vec::new(),
                    is_deleted: false,
                    is_new: false,
                });
                continue;
            }

            if line.starts_with("deleted file mode") {
                if let Some(f) = current_file.as_mut() {
                    f.is_deleted = true;
                }
                continue;
            }

            if line.starts_with("new file mode") {
                if let Some(f) = current_file.as_mut() {
                    f.is_new = true;
                }
                continue;
            }

            if let Some(caps) = HUNK_HEADER_REGEX.captures(line) {
                if let Some(hunk) = current_hunk.take() {
                    if let Some(f) = current_file.as_mut() {
                        f.hunks.push(hunk);
                    }
                }

                let old_start: usize = caps.get(1).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                let old_lines: usize = caps.get(2).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                let new_start: usize = caps.get(3).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                let new_lines: usize = caps.get(4).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                let header_comment = caps.get(5).map_or("", |m| m.as_str().trim()).to_string();

                old_line_counter = old_start;
                new_line_counter = new_start;

                current_hunk = Some(DiffHunk {
                    old_start,
                    old_lines,
                    new_start,
                    new_lines,
                    header_comment,
                    lines: Vec::new(),
                });
                continue;
            }

            if let Some(hunk) = current_hunk.as_mut() {
                if line.starts_with('+') && !line.starts_with("+++") {
                    hunk.lines.push(DiffLine {
                        origin: '+',
                        content: line[1..].to_string(),
                        old_lineno: None,
                        new_lineno: Some(new_line_counter),
                    });
                    new_line_counter += 1;
                } else if line.starts_with('-') && !line.starts_with("---") {
                    hunk.lines.push(DiffLine {
                        origin: '-',
                        content: line[1..].to_string(),
                        old_lineno: Some(old_line_counter),
                        new_lineno: None,
                    });
                    old_line_counter += 1;
                } else if line.starts_with(' ') || line.is_empty() {
                    let content = if line.is_empty() { "" } else { &line[1..] };
                    hunk.lines.push(DiffLine {
                        origin: ' ',
                        content: content.to_string(),
                        old_lineno: Some(old_line_counter),
                        new_lineno: Some(new_line_counter),
                    });
                    old_line_counter += 1;
                    new_line_counter += 1;
                }
            }
        }

        if let Some(hunk) = current_hunk.take() {
            if let Some(f) = current_file.as_mut() {
                f.hunks.push(hunk);
            }
        }
        if let Some(f) = current_file.take() {
            files.push(f);
        }

        files
    }

    /// Dekoruje diff dokładnymi numerami linii z pliku docelowego (LineMapper)
    /// Zapobiega off-by-one errors w komentarzach GitHub API
    pub fn format_decorated_diff(files: &[FileDiff]) -> String {
        let mut out = String::new();

        for file in files {
            out.push_str(&format!("\n=== File: {} ===\n", file.new_path));
            for hunk in &file.hunks {
                if !hunk.header_comment.is_empty() {
                    out.push_str(&format!("  [Scope: {}]\n", hunk.header_comment));
                }
                for line in &hunk.lines {
                    match line.origin {
                        '+' => {
                            let lineno = line.new_lineno.unwrap_or(0);
                            out.push_str(&format!("+ {:4} | {}\n", lineno, line.content));
                        }
                        '-' => {
                            let lineno = line.old_lineno.unwrap_or(0);
                            out.push_str(&format!("- {:4} | {}\n", lineno, line.content));
                        }
                        _ => {
                            let lineno = line.new_lineno.unwrap_or(0);
                            out.push_str(&format!("  {:4} | {}\n", lineno, line.content));
                        }
                    }
                }
            }
        }

        out
    }

    /// Ekstrahuje zmodyfikowane pakiety z plików lock (np. Cargo.lock, package-lock.json)
    /// zwracając wektor: (ekosystem, nazwa_pakiety, opcjonalna_wersja)
    pub fn extract_modified_dependencies(diff_text: &str) -> Vec<(String, String, Option<String>)> {
        let mut results = HashSet::new();

        // 1. Cargo.lock (Rust)
        for caps in CARGO_PACKAGE_REGEX.captures_iter(diff_text) {
            let name = caps[1].to_string();
            let version = caps[2].to_string();
            results.insert(("crates.io".to_string(), name, Some(version)));
        }

        // 2. npm / package.json / package-lock.json
        for caps in NPM_PACKAGE_REGEX.captures_iter(diff_text) {
            let name = caps[1].to_string();
            let version = caps[2].to_string();
            results.insert(("npm".to_string(), name, Some(version)));
        }

        results.into_iter().collect()
    }

    /// Parsuje całą zawartość Cargo.lock wyciągając wszystkie zależności
    pub fn parse_cargo_lock_content(content: &str) -> Vec<(String, String)> {
        let regex = Regex::new(r#"(?m)^name = "([^"]+)"\s*\nversion = "([^"]+)""#).unwrap();
        let mut list = Vec::new();
        for caps in regex.captures_iter(content) {
            list.push((caps[1].to_string(), caps[2].to_string()));
        }
        list
    }

    /// Parsuje całą zawartość package-lock.json wyciągając wszystkie zależności npm
    pub fn parse_package_lock_content(content: &str) -> Vec<(String, String)> {
        let regex = Regex::new(r#""node_modules/([^"]+)":\s*\{\s*"version":\s*"([^"]+)""#).unwrap();
        let mut list = Vec::new();
        for caps in regex.captures_iter(content) {
            list.push((caps[1].to_string(), caps[2].to_string()));
        }
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_diff_parser_and_line_mapper() {
        let diff_sample = r#"diff --git a/src/auth.rs b/src/auth.rs
index 83a01a3..b1e7c4f 100644
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -10,4 +10,5 @@ pub fn verify(token: &str) -> bool {
     let secret = get_secret();
-    validate(token, secret)
+    let validation = Validation::default();
+    validate(token, secret, &validation)
 }
"#;
        let files = DiffParser::parse(diff_sample);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].new_path, "src/auth.rs");
        assert_eq!(files[0].hunks.len(), 1);

        let decorated = DiffParser::format_decorated_diff(&files);
        assert!(decorated.contains("+   11 |     let validation = Validation::default();"));
        assert!(decorated.contains("+   12 |     validate(token, secret, &validation)"));
    }

    #[test]
    fn test_extract_dependencies_from_lock() {
        let cargo_diff = r#"diff --git a/Cargo.lock b/Cargo.lock
index 111111..222222 100644
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -50,2 +50,5 @@
+name = "vulnerable-crate"
+version = "0.1.2"
"#;
        let deps = DiffParser::extract_modified_dependencies(cargo_diff);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].0, "crates.io");
        assert_eq!(deps[0].1, "vulnerable-crate");
        assert_eq!(deps[0].2, Some("0.1.2".to_string()));
    }
}
