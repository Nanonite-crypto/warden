//! `warden-service`: Warden's service as a program.
//!
//! For now it runs in a terminal only: `warden-service run --console`
//! listens for callers until Ctrl-C, with the rights of the user who
//! started it and for callers that have them. See the library's
//! documentation for what that includes.
//!
//! Exit codes: `0` after it was stopped, `2` if it could not run.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use warden_ipc::Endpoint;
use warden_layers::{LayerArgs, Layers};
use warden_service::{Config, Listener, Server, Stopper, serve};

/// Exit code for errors.
const EXIT_ERROR: u8 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "warden-service",
    version,
    about = "Warden's service: keeps the scan engine and answers the programs that ask it",
    long_about = "Warden's service: keeps the scan engine and answers the programs that ask it.\n\n\
        For now it runs in a terminal only, as the user who starts it and for that user: \
        `warden-service run --console`. Then, in a second terminal, `warden service scan <folder>`. \
        Nothing is installed, and nothing is kept when it ends."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the service until it is stopped
    Run(RunArgs),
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Run(args) => run(&args),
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

fn run(args: &RunArgs) -> anyhow::Result<()> {
    if !args.console {
        bail!(
            "this version runs in a terminal only: add --console. \
             Running as a Windows service comes with a later version"
        );
    }
    if args.max_scans == 0 {
        bail!("--max-scans is at least 1");
    }
    let endpoint = match &args.endpoint {
        Some(name) => Endpoint::new(name)?,
        None => Endpoint::console()?,
    };
    let scanner = warden_layers::scanner(
        &Layers::from(&args.layers),
        args.threads.unwrap_or(0),
        Vec::new(),
    )?;
    let config = Config {
        max_scans: args.max_scans,
        ..Config::default()
    };
    let server = Arc::new(Server::new(scanner, config, Box::new(say)));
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

    serve(&server, &listener).context("the service stopped taking callers")?;
    say("Stopped.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn command_line_definition_is_consistent() {
        super::Cli::command().debug_assert();
    }
}
