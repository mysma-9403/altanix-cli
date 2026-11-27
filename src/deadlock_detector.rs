use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Rodzaj zagrożenia współbieżności i zakleszczenia
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConcurrencyHazardKind {
    /// Inwersja kolejności przejmowania blokad (A -> B oraz B -> A)
    LockOrderInversion,
    /// Trzymanie blokady synchronicznej (std::sync::Mutex) ponad punktem .await w Tokio
    SyncMutexAcrossAwait,
    /// Podwójne blokowanie tej samej zmiennej w jednym wątku bez wcześniejszego dropa
    DoubleLockingSelf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcurrencyHazard {
    pub file_path: String,
    pub line_number: usize,
    pub hazard_kind: ConcurrencyHazardKind,
    pub locks_involved: Vec<String>,
    pub severity: String,
    pub description: String,
    pub remediation: String,
}

static LOCK_ACQUIRE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([a-zA-Z0-9_]+)\.(?:lock|write|read)\s*\(\s*\)").unwrap()
});

static ASYNC_FN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:pub\s+)?async\s+fn\s+([a-zA-Z0-9_]+)").unwrap()
});

pub struct DeadlockDetector;

impl DeadlockDetector {
    /// Analizuje zestaw plików w poszukiwaniu ryzyk zakleszczeń i błędów asynchroniczności
    pub fn analyze_diff(files: &[FileDiff]) -> Vec<ConcurrencyHazard> {
        let mut hazards = Vec::new();
        let mut function_lock_sequences: HashMap<String, Vec<(String, usize, String)>> = HashMap::new();

        for file in files {
            let mut current_fn = "global".to_string();
            let mut in_async_fn = false;
            let mut active_lock_guard_var: Option<(String, usize)> = None;

            for hunk in &file.hunks {
                if let Some(caps) = ASYNC_FN_REGEX.captures(&hunk.header_comment) {
                    current_fn = caps[1].to_string();
                    in_async_fn = true;
                    active_lock_guard_var = None;
                } else if hunk.header_comment.contains("async fn ") {
                    in_async_fn = true;
                }

                for line in &hunk.lines {
                    let line_num = line.new_lineno.unwrap_or(hunk.new_start);
                    let content = line.content.trim();

                    // 1. Śledź początek funkcji
                    if let Some(caps) = ASYNC_FN_REGEX.captures(content) {
                        current_fn = caps[1].to_string();
                        in_async_fn = true;
                        active_lock_guard_var = None;
                    } else if content.starts_with("fn ") || content.starts_with("pub fn ") {
                        current_fn = content.split('(').next().unwrap_or("").replace("pub ", "").replace("fn ", "").trim().to_string();
                        in_async_fn = false;
                        active_lock_guard_var = None;
                    }

                    if line.origin != '+' {
                        continue;
                    }

                    // 2. Wykrywanie przejmowania blokad
                    for caps in LOCK_ACQUIRE_REGEX.captures_iter(content) {
                        let lock_name = caps[1].to_string();

                        // Sprawdź czy to podwójne blokowanie w tej samej funkcji
                        if let Some((prev_lock, prev_line)) = &active_lock_guard_var {
                            if prev_lock == &lock_name {
                                hazards.push(ConcurrencyHazard {
                                    file_path: file.new_path.clone(),
                                    line_number: line_num,
                                    hazard_kind: ConcurrencyHazardKind::DoubleLockingSelf,
                                    locks_involved: vec![lock_name.clone()],
                                    severity: "CRITICAL".to_string(),
                                    description: format!(
                                        "Zmienna `{}` została zablokowana ponownie w linii {}, podczas gdy poprzednia blokada z linii {} może nie być jeszcze zwolniona.",
                                        lock_name, line_num, prev_line
                                    ),
                                    remediation: "Upewnij się, że poprzedni guard blokady został jawnie upuszczony przez `drop(guard)` lub zamknij blokadę w osobnym bloku `{}`.".to_string(),
                                });
                            }
                        }

                        active_lock_guard_var = Some((lock_name.clone(), line_num));

                        function_lock_sequences
                            .entry(format!("{}:{}", file.new_path, current_fn))
                            .or_default()
                            .push((lock_name, line_num, file.new_path.clone()));
                    }

                    // 3. Wykrywanie trzymania synchronicznej blokady ponad `.await`
                    if in_async_fn && content.contains(".await") {
                        if let Some((lock_var, lock_line)) = &active_lock_guard_var {
                            hazards.push(ConcurrencyHazard {
                                file_path: file.new_path.clone(),
                                line_number: line_num,
                                hazard_kind: ConcurrencyHazardKind::SyncMutexAcrossAwait,
                                locks_involved: vec![lock_var.clone()],
                                severity: "CRITICAL".to_string(),
                                description: format!(
                                    "Punkt asynchroniczny `.await` w linii {} jest wywoływany podczas trzymania blokady `{}` z linii {}. Może to zagłodzić pętlę roboczą Tokio i wywołać nieodwracalny Deadlock!",
                                    line_num, lock_var, lock_line
                                ),
                                remediation: "Zastąp `std::sync::Mutex` asynchronicznym `tokio::sync::Mutex` lub upuść `guard` przed wywołaniem `.await`.".to_string(),
                            });
                        }
                    }

                    // Reset guarda na końcu bloku
                    if content == "}" {
                        active_lock_guard_var = None;
                    }
                }
            }
        }

        // 4. Wykrywanie inwersji blokad (A -> B vs B -> A)
        let mut recorded_pairs: Vec<(String, String, String, usize)> = Vec::new();
        for (_fn_key, seq) in &function_lock_sequences {
            if seq.len() >= 2 {
                for i in 0..seq.len() - 1 {
                    let first = &seq[i].0;
                    let second = &seq[i + 1].0;
                    if first != second {
                        let path = &seq[i].2;
                        let line = seq[i].1;
                        recorded_pairs.push((first.clone(), second.clone(), path.clone(), line));
                    }
                }
            }
        }

        let mut checked_pairs = HashSet::new();
        for (a1, b1, path1, line1) in &recorded_pairs {
            for (a2, b2, _path2, line2) in &recorded_pairs {
                if a1 == b2 && b1 == a2 {
                    let pair_key = if a1 < b1 { format!("{}:{}", a1, b1) } else { format!("{}:{}", b1, a1) };
                    if !checked_pairs.contains(&pair_key) {
                        checked_pairs.insert(pair_key);
                        hazards.push(ConcurrencyHazard {
                            file_path: path1.clone(),
                            line_number: *line1,
                            hazard_kind: ConcurrencyHazardKind::LockOrderInversion,
                            locks_involved: vec![a1.clone(), b1.clone()],
                            severity: "CRITICAL".to_string(),
                            description: format!(
                                "Wykryto inwersję kolejności przejmowania blokad (AB-BA Deadlock): jedno miejsce blokuje `{}` -> `{}`, podczas gdy inne miejsce (linia {}) blokuje `{}` -> `{}`.",
                                a1, b1, line2, a2, b2
                            ),
                            remediation: "Ustal globalną i spójną kolejność akwizycji blokad w całym projekcie (np. zawsze blokuj najpierw A, potem B).".to_string(),
                        });
                    }
                }
            }
        }

        hazards
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    #[test]
    fn test_detects_sync_mutex_across_await() {
        let diff_sample = r#"diff --git a/src/worker.rs b/src/worker.rs
--- a/src/worker.rs
+++ b/src/worker.rs
@@ -10,5 +10,6 @@ pub async fn process_job(pool: &Pool) {
+    let guard = pool.lock();
+    fetch_remote_data().await;
 }
"#;
        let files = DiffParser::parse(diff_sample);
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert!(!hazards.is_empty());
        assert_eq!(hazards[0].hazard_kind, ConcurrencyHazardKind::SyncMutexAcrossAwait);
        assert_eq!(hazards[0].severity, "CRITICAL");
    }

    #[test]
    fn test_detects_lock_order_inversion() {
        let diff_sample = r#"diff --git a/src/concurrency.rs b/src/concurrency.rs
--- a/src/concurrency.rs
+++ b/src/concurrency.rs
@@ -5,6 +5,14 @@ fn transfer_a() {
+    account_a.lock();
+    account_b.lock();
+}
+fn transfer_b() {
+    account_b.lock();
+    account_a.lock();
+}
"#;
        let files = DiffParser::parse(diff_sample);
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert!(!hazards.is_empty());
        assert!(hazards.iter().any(|h| h.hazard_kind == ConcurrencyHazardKind::LockOrderInversion));
    }
}
