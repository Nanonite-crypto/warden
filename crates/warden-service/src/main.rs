//! `warden-service`: Warden's service as a program.
//!
//! It is started in one of two ways. In a terminal, by a user:
//! `warden-service run --console` listens for callers until Ctrl-C,
//! with the rights of the user who started it and for callers that have
//! them. With `--state <folder>` it keeps its settings and the history
//! of its scans there from one run to the next; without, it keeps
//! nothing. And by Windows' service
//! manager, once it is installed, as
//! `warden-service service`: with the system's rights, for every user
//! of the computer, and with nothing on its command line or in its
//! environment that changes what it does. See the library's
//! documentation for both.
//!
//! Exit codes: `0` after it was stopped, `2` if it could not run.

#![forbid(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use warden_ipc::Endpoint;
use warden_layers::{LayerArgs, Layers};
use warden_service::packages::ByWhereItIs;
use warden_service::{Config, Listener, Server, Stopper, places, serve};

/// Exit code for errors.
const EXIT_ERROR: u8 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "warden-service",
    version,
    about = "Warden's service: keeps the scan engine and answers the programs that ask it",
    long_about = "Warden's service: keeps the scan engine and answers the programs that ask it.\n\n\
        In a terminal it runs as the user who starts it and for that user: \
        `warden-service run --console`. Then, in a second terminal, `warden service scan <folder>`. \
        Nothing is installed that way, and nothing is kept when it ends, unless it is given a \
        folder for that with --state.\n\n\
        On Windows, `warden service install` installs it for all users of the computer. Windows \
        then starts it by itself."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the service until it is stopped
    Run(RunArgs),

    /// Run as the installed service. Only Windows' service manager can
    /// start the program this way; in a terminal it ends at once
    ///
    /// It takes no options and reads none from the environment: where
    /// it listens, what it reads and what it lets its callers do are
    /// fixed.
    Service,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Run in this terminal, as the user who started it, until Ctrl-C.
    /// The only way to run it for now
    #[arg(long)]
    console: bool,

    /// Where to listen: the name of a pipe on Windows, the path of a
    /// socket elsewhere. Callers name the same with their --endpoint
    #[arg(long, value_name = "NAME", env = "WARDEN_ENDPOINT")]
    endpoint: Option<String>,

    #[command(flatten)]
    layers: LayerArgs,

    /// Worker threads of each scan (default: one per logical CPU, up to 16)
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// How many scans may run at the same time
    #[arg(long, value_name = "N", default_value_t = Config::default().max_scans)]
    max_scans: usize,

    /// Keep the service's settings and the history of its scans in
    /// this folder, from one run to the next. It is made if it is not
    /// there. Without this the service keeps nothing, and its settings
    /// cannot be changed.
    ///
    /// The folder is yours to keep closed: whoever can write there can
    /// change what the service is set to, and what its history says
    #[arg(long, value_name = "FOLDER")]
    state: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Run(args) => run(&args),
        Command::Service => under_the_service_manager(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(&format!("error: {error:#}"));
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Writes a line to standard error. If that fails there is nowhere left to
/// say so.
fn say(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// The service as Windows' service manager runs it.
#[cfg(windows)]
fn under_the_service_manager() -> anyhow::Result<()> {
    /// What Windows says to a program that asks for the service manager
    /// and was not started by it.
    const NOT_STARTED_BY_THE_MANAGER: i32 = 1063;
    warden_service::installed::run().map_err(|error| {
        if error.raw_os_error() == Some(NOT_STARTED_BY_THE_MANAGER) {
            anyhow::anyhow!(
                "this is how Windows' service manager starts the installed service, and it was \
                 not the manager that started this program. To run the service in a terminal: \
                 warden-service run --console. To install it: warden service install"
            )
        } else {
            anyhow::Error::new(error).context("cannot run under Windows' service manager")
        }
    })
}

/// There is a service manager of this kind on Windows only.
#[cfg(not(windows))]
fn under_the_service_manager() -> anyhow::Result<()> {
    bail!(
        "only Windows has the service manager that starts the program this way. Here the \
         service runs in a terminal: warden-service run --console"
    )
}

fn run(args: &RunArgs) -> anyhow::Result<()> {
    if !args.console {
        bail!(
            "in a terminal the service runs with --console. Without it, it is Windows' service \
             manager that runs it, once it is installed: warden service install"
        );
    }
    if args.max_scans == 0 {
        bail!("--max-scans is at least 1");
    }
    let endpoint = match &args.endpoint {
        Some(name) => Endpoint::new(name)?,
        None => Endpoint::console()?,
    };
    // A scan on a schedule reads with the service's own rights and
    // goes by no name, so its check of who signed a file is given the
    // way to a file's package that goes by where the open file is. No
    // other scan asks it.
    let way = Arc::new(ByWhereItIs::new(places::of_this_computer()).telling(Arc::new(say)));
    let scanner = warden_layers::scanner_with_packages_by_place(
        &Layers::from(&args.layers),
        args.threads.unwrap_or(0),
        Vec::new(),
        way.clone(),
    )?;
    let config = Config {
        max_scans: args.max_scans,
        ..Config::default()
    };
    // The guards of the quarantine: a file that the computer may not
    // start without stays where it is.
    let guards =
        warden_service::quarantine::guards::of_this_computer().map_err(anyhow::Error::msg)?;
    let server = Server::new(scanner, config, Box::new(say))
        .counting_on(way)
        .guarded_by(guards);
    let server = Arc::new(match &args.state {
        Some(folder) => {
            folder_for_state(folder)?;
            server.keeping_state_in(folder)
        }
        None => server,
    });
    let listener =
        Listener::bind(&endpoint).with_context(|| format!("cannot listen at {endpoint}"))?;

    let stopper = Stopper::new(&server, &endpoint);
    let stopping = Arc::clone(&server);
    let installed = ctrlc::set_handler(move || {
        if stopping.is_stopping() {
            // The second time: at once.
            std::process::exit(130);
        }
        say("\nStopping: scans that run are told to end. Press Ctrl-C again to stop at once.");
        stopper.stop();
    });
    if let Err(error) = installed {
        say(&format!(
            "warning: Ctrl-C will not stop the service cleanly ({error})"
        ));
    }

    // On standard output, and at once: a program that started the service
    // waits for this line to know that callers are taken.
    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "listening at {endpoint}");
        let _ = out.flush();
    }
    say(
        "Warden's service runs in this terminal, with the rights of the user who started it. Ctrl-C stops it.",
    );
    if args.state.is_some() {
        // A scan on a schedule is nobody's, so it is among the scans of
        // the administrators in the history, also at this service:
        // whoever runs it without an administrator's rights reads such
        // a scan here.
        say(
            "Scans that it runs on a schedule are written here, and to the history among the scans of the administrators.",
        );
    }

    // Beside the callers, and not before them: the look at the list,
    // and the looks at the clock that the schedules go by.
    server.look_at_the_list_beside_the_callers();
    server.look_at_the_clock_beside_the_callers();
    serve(&server, &listener).context("the service stopped taking callers")?;
    say("Stopped.");
    Ok(())
}

/// Makes sure that `folder` is there and is a folder that this program
/// can write to, so that a service which was asked to keep its state
/// does not start and then keep nothing.
fn folder_for_state(folder: &Path) -> anyhow::Result<()> {
    make_private(folder)
        .with_context(|| format!("cannot make the folder for the state, {}", folder.display()))?;
    // A file is made and removed: on every system that is the one
    // question whose answer is what the service needs to know.
    let probe = folder.join(format!(".warden-probe-{}", std::process::id()));
    std::fs::write(&probe, b"")
        .and_then(|()| std::fs::remove_file(&probe))
        .with_context(|| {
            format!(
                "cannot write to the folder for the state, {}",
                folder.display()
            )
        })
}

/// Makes `folder` and what is missing above it. A folder that this
/// makes is the user's alone where the system has such a thing to say
/// when a folder is made; one that is there is left as it is.
fn make_private(folder: &Path) -> std::io::Result<()> {
    if folder.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(folder)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn command_line_definition_is_consistent() {
        super::Cli::command().debug_assert();
    }
}
