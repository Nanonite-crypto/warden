//! `warden scan`.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::Args;
use warden_engine::{CancelToken, Scanner};
pub use warden_layers::LayerArgs;
use warden_layers::Layers;

use crate::EXIT_FOUND;
use crate::render::{self, ProgressLine};

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files or folders to scan
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,

    #[command(flatten)]
    layers: LayerArgs,

    /// Worker threads (default: one per logical CPU, up to 16)
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Path to leave out; may be given more than once
    #[arg(long, value_name = "PATH")]
    exclude: Vec<PathBuf>,

    /// Print the full report as JSON on standard output
    #[arg(long)]
    json: bool,

    /// Also write the full JSON report to this file
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,

    /// List every skipped and partially scanned file instead of only
    /// counting them
    #[arg(long)]
    show_skipped: bool,

    /// Do not draw the progress line
    #[arg(long)]
    no_progress: bool,
}

/// Builds a scanner with the layers the options ask for: hash matching
/// always, YARA rules and the heuristics unless switched off, and the
/// check of who signed a file unless that is switched off too. The
/// service builds its scanner with the same function, see `warden_layers`.
pub fn build_scanner(
    layers: &LayerArgs,
    threads: Option<usize>,
    exclude: Vec<PathBuf>,
) -> anyhow::Result<Scanner> {
    Ok(warden_layers::scanner(
        &Layers::from(layers),
        threads.unwrap_or(0),
        exclude,
    )?)
}

/// Installs a Ctrl-C handler: the first press cancels the scan and lets it
/// report what it has; the second press ends the program at once.
pub fn cancel_on_ctrl_c() -> CancelToken {
    let token = CancelToken::new();
    let handler_token = token.clone();
    let installed = ctrlc::set_handler(move || {
        if handler_token.is_cancelled() {
            std::process::exit(130);
        }
        handler_token.cancel();
        errln!("\nCancelling. Press Ctrl-C again to stop immediately.");
    });
    if let Err(error) = installed {
        errln!("warning: Ctrl-C will not cancel cleanly ({error})");
    }
    token
}

pub fn run(args: &ScanArgs) -> anyhow::Result<ExitCode> {
    let scanner = build_scanner(&args.layers, args.threads, args.exclude.clone())?;
    let cancel = cancel_on_ctrl_c();

    let mut progress = ProgressLine::new(!args.json && !args.no_progress);
    let outcome = scanner.scan(&args.paths, &mut progress, &cancel);
    progress.clear();
    let report = outcome?;

    if let Some(path) = &args.report {
        let json = serde_json::to_string_pretty(&report)?;
        std::fs::write(path, json)
            .with_context(|| format!("cannot write the report to {}", path.display()))?;
    }
    if args.json {
        outln!("{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        out!("{}", render::report_text(&report, args.show_skipped))?;
    }

    Ok(if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FOUND)
    })
}
