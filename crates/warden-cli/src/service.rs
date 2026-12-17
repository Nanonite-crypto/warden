//! `warden service`: the command line as a caller of Warden's service.
//!
//! `warden scan` scans in its own process. `warden service scan` asks the
//! service to, shows how the scan goes while it runs, and prints the same
//! report at its end. Ctrl-C cancels the scan in the service.
//!
//! The program at the other end is taken for a stranger, as the service
//! takes its callers: whoever has the endpoint's name first serves it.
//! What it sends is printed only after it was made safe to print.

use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use clap::{Args, Subcommand};
use warden_engine::{Progress, REPORT_SCHEMA, ScanObserver, ScanReport};
use warden_ipc::transport::nobody_listens;
use warden_ipc::{Client, ClientError, Endpoint, ScanEvent, Stream};

use crate::EXIT_FOUND;
use crate::render::{self, ProgressLine, shown};
use crate::scan::cancel_on_ctrl_c;

/// What this program calls itself when it says `hello`.
const CALLER: &str = concat!("warden ", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Scan files and folders through the service
    ///
    /// The scan runs in the service, with the service's signatures and
    /// rules. This command shows how it goes and prints the report, as
    /// `warden scan` does for a scan of its own. Ctrl-C cancels the scan.
    Scan(ScanArgs),

    /// Show how the service is doing
    Status(StatusArgs),
}

/// Where the service is.
#[derive(Debug, Args)]
struct Reach {
    /// Where the service listens: the name of a pipe on Windows, the path
    /// of a socket elsewhere. Without it, where a service listens that
    /// was started in a terminal with `warden-service run --console`
    #[arg(long, value_name = "NAME", env = "WARDEN_ENDPOINT")]
    endpoint: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files or folders to scan
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,

    #[command(flatten)]
    reach: Reach,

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

#[derive(Debug, Args)]
pub struct StatusArgs {
    #[command(flatten)]
    reach: Reach,

    /// Print the answer as JSON
    #[arg(long)]
    json: bool,
}

pub fn run(command: &ServiceCommand) -> anyhow::Result<ExitCode> {
    match command {
        ServiceCommand::Scan(args) => scan(args),
        ServiceCommand::Status(args) => status(args),
    }
}

impl Reach {
    fn endpoint(&self) -> anyhow::Result<Endpoint> {
        Ok(match &self.endpoint {
            Some(name) => Endpoint::new(name)?,
            None => Endpoint::console()?,
        })
    }
}

/// Connects to the service and says `hello`.
fn call(endpoint: &Endpoint) -> anyhow::Result<Client<Stream>> {
    let stream = endpoint.connect().map_err(|error| {
        if nobody_listens(&error) {
            anyhow!(
                "no service listens at {endpoint}. Start one in another terminal: warden-service run --console"
            )
        } else if error.kind() == std::io::ErrorKind::PermissionDenied {
            anyhow!(
                "the service at {endpoint} does not take this caller: it runs as another user, or with an administrator's rights that this terminal does not have"
            )
        } else {
            anyhow!(error).context(format!("cannot connect to the service at {endpoint}"))
        }
    })?;
    Client::connect(stream, CALLER).map_err(|error| from_service(&error))
}

/// An error of a conversation, with what the other end said made safe to
/// print.
fn from_service(error: &ClientError) -> anyhow::Error {
    anyhow!("{}", shown(&error.to_string()))
}

/// A path as the service takes it: a full path, as text.
fn for_the_service(path: &Path) -> anyhow::Result<String> {
    let mut full = std::path::absolute(path)
        .with_context(|| format!("{} cannot be made a full path", path.display()))?;
    // The service takes no `..`: where that leads depends on links along
    // the way. Here, where the path means what the user meant, it can be
    // followed.
    if full.components().any(|part| part == Component::ParentDir) {
        full = std::fs::canonicalize(&full)
            .with_context(|| format!("cannot scan {}", path.display()))?;
    }
    match full.to_str() {
        Some(text) => Ok(text.to_owned()),
        None => bail!(
            "{} has a name that is not valid Unicode, and the service is asked in text. `warden scan` can scan it",
            path.display()
        ),
    }
}

fn scan(args: &ScanArgs) -> anyhow::Result<ExitCode> {
    let endpoint = args.reach.endpoint()?;
    let roots = args
        .paths
        .iter()
        .map(|path| for_the_service(path))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut client = call(&endpoint)?;
    let ctrl_c = cancel_on_ctrl_c();

    let mut progress = ProgressLine::new(!args.json && !args.no_progress);
    let mut job = None;
    let mut asked_to_stop = false;
    let outcome = client.scan(roots, &mut |event| {
        match event {
            ScanEvent::Accepted { job: number } => job = Some(number),
            ScanEvent::Progress(numbers) => progress.on_progress(&Progress {
                files_scanned: numbers.files_scanned,
                bytes_scanned: numbers.bytes_scanned,
                files_skipped: numbers.files_skipped,
                detections: numbers.detections,
                elapsed: Duration::from_millis(numbers.elapsed_ms),
            }),
            // The report lists them at the end, as `warden scan` does.
            ScanEvent::Detection(_) => {}
        }
        // The service says something a few times a second, so Ctrl-C is
        // seen here soon after it was pressed. The scan's own connection
        // is busy with the scan; the request to stop goes over a second.
        if ctrl_c.is_cancelled()
            && !asked_to_stop
            && let Some(job) = job
        {
            asked_to_stop = true;
            let stopped = call(&endpoint)
                .and_then(|mut second| second.cancel(job).map_err(|error| from_service(&error)));
            if let Err(error) = stopped {
                errln!(
                    "warning: the service could not be asked to stop the scan ({error:#}). Press Ctrl-C again to leave it running and end this program."
                );
            }
        }
    });
    progress.clear();
    let result = outcome.map_err(|error| from_service(&error))?;

    // A report is read with the engine's own types, and those are of one
    // layout.
    let schema = result
        .report
        .get("schema")
        .and_then(serde_json::Value::as_u64);
    if schema != Some(u64::from(REPORT_SCHEMA)) {
        bail!(
            "the service writes its reports in layout {}, and this program reads layout {REPORT_SCHEMA}: use the `warden` that came with the service",
            schema.map_or_else(|| "?".to_owned(), |schema| schema.to_string())
        );
    }
    let report: ScanReport = serde_json::from_value(result.report).map_err(|error| {
        anyhow!(
            "the service's report cannot be read: {}",
            shown(&error.to_string())
        )
    })?;
    if result.omitted > 0 {
        errln!(
            "warning: {} entries of the report were too large for the service to send, and are missing from its lists",
            render::group_digits(result.omitted)
        );
    }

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

fn status(args: &StatusArgs) -> anyhow::Result<ExitCode> {
    let endpoint = args.reach.endpoint()?;
    let mut client = call(&endpoint)?;
    let status = client.status().map_err(|error| from_service(&error))?;
    if args.json {
        outln!("{}", serde_json::to_string_pretty(&status)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    outln!(
        "Warden service {} (engine {}) at {endpoint}",
        shown(&status.service),
        shown(&status.engine)
    )?;
    outln!(
        "Running for     {}",
        render::human_uptime(status.uptime_seconds)
    )?;
    let jobs: Vec<String> = status.jobs.iter().map(u64::to_string).collect();
    outln!(
        "Scans running   {}",
        if jobs.is_empty() {
            "none".to_owned()
        } else {
            format!("{} (job {})", jobs.len(), jobs.join(", "))
        }
    )?;
    outln!(
        "Scans finished  {}",
        render::group_digits(status.scans_finished)
    )?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_made_full_before_it_is_sent() {
        let sent = for_the_service(Path::new("some-folder")).unwrap();
        assert!(Path::new(&sent).is_absolute(), "{sent}");
        assert!(sent.ends_with("some-folder"), "{sent}");
    }

    #[test]
    fn a_path_that_goes_back_up_is_followed_here() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let sent = for_the_service(&dir.path().join("a").join("..").join("b")).unwrap();
        assert!(!sent.contains(".."), "{sent}");
        assert!(Path::new(&sent).ends_with("b"), "{sent}");

        // What is not there. Windows takes a `..` out of the text of a
        // path without looking at the disk, so the path comes out full
        // and the service is the one to say that nothing is there.
        // Elsewhere the `..` has to be followed, and what is not there
        // cannot be: the error says which path it was.
        let missing = dir.path().join("a").join("..").join("not-there");
        if cfg!(windows) {
            let sent = for_the_service(&missing).unwrap();
            assert!(!sent.contains(".."), "{sent}");
            assert!(Path::new(&sent).ends_with("not-there"), "{sent}");
        } else {
            let error = for_the_service(&missing).unwrap_err();
            assert!(format!("{error:#}").contains("not-there"), "{error:#}");
        }
    }
}
