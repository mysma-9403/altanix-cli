mod ai_guard;
mod compliance;
mod cve_sentinel;
mod deadlock_detector;
mod diff_parser;
mod mcp_server;
mod models;
mod semver_guard;
mod taint_analysis;
mod vuln_client;

use crate::ai_guard::{AiCodeGuard, AiGuardKind};
use crate::compliance::{evaluate_compliance, ComplianceSummaryInput};
use crate::cve_sentinel::CveSentinel;
use crate::deadlock_detector::DeadlockDetector;
use crate::diff_parser::DiffParser;
use crate::taint_analysis::TaintAnalyzer;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tokio::process::Command;

#[derive(Parser, Debug)]
#[command(
    name = "altanix",
    version,
    about = "Altanix open-source Rust MCP server and static security code analyzer"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the stdio JSON-RPC 2.0 MCP server (default)
    Mcp,
    /// Run AI-code and slopsquatting static guard on a git diff
    AiGuard {
        /// Local repository path
        #[arg(long, default_value = ".")]
        repo_path: String,
        /// Git base ref to diff against
        #[arg(long, default_value = "HEAD")]
        base: String,
    },
    /// Scan repository lockfiles against OSV.dev and CISA KEV with reachability analysis
    VulnCheck {
        /// Local repository path
        #[arg(long, default_value = ".")]
        path: String,
    },
    /// Generate EU CRA / NIS2 / DORA compliance evidence report for a git diff
    ComplianceReport {
        /// Local repository path
        #[arg(long, default_value = ".")]
        path: String,
        /// Git base ref to diff against
        #[arg(long, default_value = "HEAD")]
        base: String,
        /// Optional target name for the compliance report
        #[arg(long, default_value = "local-changes")]
        target_name: String,
    },
}

async fn read_git_diff(repo_path: &str, base: &str) -> anyhow::Result<String> {
    let out = Command::new("git")
        .current_dir(repo_path)
        .args(["diff", "-U10", base])
        .output()
        .await?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Write logs strictly to stderr so stdio MCP stdout remains clean JSON-RPC 2.0.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Mcp) {
        Commands::Mcp => {
            mcp_server::run_stdio_server().await?;
        }
        Commands::AiGuard { repo_path, base } => {
            let diff = read_git_diff(&repo_path, &base).await?;
            let files = DiffParser::parse(&diff);
            let report = AiCodeGuard::analyze_diff(&files);
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::VulnCheck { path } => {
            let sentinel = CveSentinel::new();
            let report = sentinel.scan_repository(PathBuf::from(path)).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::ComplianceReport {
            path,
            base,
            target_name,
        } => {
            let diff = read_git_diff(&path, &base).await?;
            let files = DiffParser::parse(&diff);
            let taints = TaintAnalyzer::analyze_diff(&files);
            let deadlocks = DeadlockDetector::analyze_diff(&files);
            let ai_guard = AiCodeGuard::analyze_diff(&files);
            let secret_count = ai_guard
                .findings
                .iter()
                .filter(|f| f.kind == AiGuardKind::HardcodedSecret)
                .count();
            let report = evaluate_compliance(&ComplianceSummaryInput {
                target: &target_name,
                taint_count: taints.len(),
                deadlock_count: deadlocks.len(),
                slopsquatting_count: ai_guard.slopsquatting_alerts,
                vacuous_test_count: ai_guard.vacuous_tests,
                secret_count,
                hot_path_count: 0,
                cve_count: 0,
                breaking_semver_count: 0,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
