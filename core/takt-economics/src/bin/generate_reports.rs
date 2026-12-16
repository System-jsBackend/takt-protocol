//! Generates all 7 Phase 8 economic reports, JSON, and CSV outputs via real simulation runs.

use std::path::PathBuf;
use takt_economics::{run_full_simulation_suite, write_all_reports};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let repo_root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
        });

    let suite = run_full_simulation_suite()?;
    let written = write_all_reports(&repo_root, &suite)?;

    println!(
        "TAKT Phase 8 Economics: recommended = {} ({})",
        suite.recommended_model.code(),
        suite.recommended_model.short_name()
    );
    for s in &suite.model_summaries {
        println!(
            "  {} | pass={:.1}% ({}/{}) | 1y_circ={:.0} | 20y_circ={:.0} | low_fee_20y_sec=${:.0} | score={:.2}",
            s.model_code,
            s.pass_rate_pct,
            s.passed_runs,
            s.total_runs,
            s.baseline_1y_circulating_takt,
            s.baseline_20y_circulating_takt,
            s.low_fee_20y_security_budget_usd,
            s.composite_score
        );
    }
    println!("Written {} report files:", written.len());
    for p in written {
        println!("  - {p}");
    }
    Ok(())
}
