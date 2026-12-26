//! `warden service`: the command line as a caller of Warden's service,
//! and as what installs it.
//!
//! `warden scan` scans in its own process. `warden service scan` asks the
//! service to, shows how the scan goes while it runs, and prints the same
//! report at its end. Ctrl-C cancels the scan in the service.
//!
//! Which service: the one that is installed on the computer, if one is,
//! and otherwise one that runs in a terminal. Windows' service manager
//! says whether one is installed, and no user can make it say otherwise.
//! If the installed one does not run, that is an error, and the command
//! does not go looking for another: where the service in a terminal
//! listens, any program can.
//!
//! Nothing but an `--endpoint` that was typed on the command line
//! names another service while one is installed. The variable
//! `WARDEN_ENDPOINT` does not: any program of a user's can write a
//! variable into that user's environment for good, the user's next
//! terminal has it, also one that is started as administrator, and a
//! scan would then be asked of a stranger and its "nothing found"
//! printed. The variable is for a computer without an installed
//! service, where a terminal's service is all there is.
//!
//! `warden service settings` shows what the service is set to, to
//! every user. `warden service set` changes one setting and `warden
//! service changes` shows who changed what; at a service that is
//! installed for all users these two take an administrator's rights,
//! and the service is what refuses, not this program: whether the
//! caller has the rights is Windows' word about the caller's end of the
//! pipe, and nothing that a program could say about itself.
//!
//! `warden service history` shows the scans that the service ran: to a
//! user those that the same user asked for without an administrator's
//! rights, and to a terminal with those rights everybody's. Which of the
//! two an answer is, the service says with it.
//!
//! `warden service schedules` shows the scans that are set for a time
//! of day, to every user: when each runs and how much it scans. Which
//! folders one names is told to whoever may set one, and `add` and
//! `remove` are for those callers too. All of that is the service's to
//! decide and to refuse.
//!
//! The program at the other end is taken for a stranger, as the service
//! takes its callers. What it sends is printed only after it was made
//! safe to print. The installed service is the one exception to "a
//! stranger": its pipe is where only the system and administrators can
//! listen, and the command makes sure that the system owns it before it
//! says a word.

use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use clap::{Args, Subcommand};
use warden_engine::{Progress, REPORT_SCHEMA, ScanObserver, ScanReport};
use warden_ipc::transport::nobody_listens;
use warden_ipc::{
    Asked, By, Client, ClientError, Days, Ending, Endpoint, ErrorCode, Exclusion, PassedOver, Past,
    PastScan, Quarantined, RunEnd, Runs, ScanEvent, Scheduled, Setting, Settings, Stands, Stream,
    TimeOfDay, ToScan,
};

use crate::render::{self, ProgressLine, group_digits, shown};
use crate::scan::cancel_on_ctrl_c;
use crate::{EXIT_ERROR, EXIT_FOUND, EXIT_NOTHING_SCANNED, EXIT_OTHER_NAMES};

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

    /// Show what the service is set to
    ///
    /// Every user may read the settings.
    Settings(SettingsArgs),

    /// Change one of the service's settings: `warden service set
    /// archives off`
    ///
    /// A scan goes by the settings as they are when it starts. The
    /// service keeps them from one run to the next. At a service that
    /// is installed for all users of a computer this takes an
    /// administrator's rights: a setting that is switched off weakens
    /// what the service does for everybody.
    Set(SetArgs),

    /// Show who changed the service's settings, and when
    ///
    /// At a service that is installed for all users of a computer this
    /// takes an administrator's rights.
    Changes(ChangesArgs),

    /// Show the scans that the service ran, the newest last
    ///
    /// A user is shown the scans that the same user asked for without
    /// administrator rights. A terminal with administrator rights is
    /// shown everybody's. A scan that the end of the service cut off is
    /// there as one that did not finish.
    History(HistoryArgs),

    /// Show the folders that scans through the service leave out, name
    /// one (`add`), or take one back (`remove`)
    ///
    /// A folder is left out as that folder and for where it really is,
    /// whatever path a scan reaches it by, and every user's scans
    /// through the service leave it out. Whoever can put a file into
    /// such a folder can hide a file there, so the list says for every
    /// folder what the service sees about that. At a service that is
    /// installed for all users of a computer, the list and every change
    /// of it take an administrator's rights. `warden service status`
    /// tells every user how many folders there are.
    Exclusions(ExclusionsArgs),

    /// Show the scans that are set for a time of day, set one (`add`),
    /// or take one back (`remove`)
    ///
    /// A schedule is a time of day by the clock of the computer that
    /// the service runs on, every day or on one day of the week, and
    /// what to scan: everything, or up to 16 folders. Every user is
    /// shown when each schedule runs and how much it scans. Which
    /// folders it names is shown to whoever may set one. At a service
    /// that is installed for all users of a computer, setting one and
    /// taking one back take an administrator's rights. A schedule is
    /// not changed: take it back, and set another.
    Schedules(SchedulesArgs),

    /// Have the service take a file into the quarantine that it keeps
    /// for the whole computer (`add`), show its entries (`list`,
    /// `info`), put a file back (`restore`) or remove an entry for
    /// good (`delete`)
    ///
    /// The service opens the file with the rights of whoever asks, so
    /// it takes a file that this user could delete, and no other. An
    /// entry is shown to the user who asked for it, and to a terminal
    /// with administrator rights, which is shown every entry. Putting
    /// a file back and removing an entry take administrator rights,
    /// whoever asked for the entry. Your own quarantine, which `warden
    /// quarantine` keeps in a folder of yours, is another one and
    /// stays as it is.
    Quarantine(QuarantineArgs),

    /// Install the service for all users of this computer (Windows,
    /// with an administrator's rights)
    ///
    /// Copies the programs into the folder that Windows has for
    /// programs, registers the service with Windows and starts it. It
    /// runs with the system's rights, starts with Windows, and scans for
    /// each user with that user's own rights.
    Install(InstallArgs),

    /// Stop the installed service and remove it (Windows, with an
    /// administrator's rights)
    Uninstall(UninstallArgs),
}

/// Where the service is.
#[derive(Debug, Args)]
struct Reach {
    /// Where a service in a terminal listens: the name of a pipe on
    /// Windows, the path of a socket elsewhere. Without it, the service
    /// that is installed on this computer, or, if none is, the one that
    /// was started in a terminal with `warden-service run --console`,
    /// where the variable WARDEN_ENDPOINT says if it is set
    #[arg(long, value_name = "NAME")]
    endpoint: Option<String>,
}

/// The variable that names the endpoint of a service in a terminal,
/// for both programs. The command line goes by it only on a computer
/// that has no installed service.
const ENDPOINT_VARIABLE: &str = "WARDEN_ENDPOINT";

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Rule bundle for the service to use instead of only the built-in
    /// YARA rules. It is copied next to the service's program
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,

    /// Signature database for the service to use on top of the built-in
    /// signatures. It is copied next to the service's program
    #[arg(long, value_name = "FILE")]
    sigdb: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Also remove what the service kept: its log, its settings, the
    /// folders that scans leave out, the record of who changed them and
    /// the history of its scans
    #[arg(long)]
    remove_state: bool,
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

    /// List every skipped and partially scanned file, and what was
    /// left out, instead of only counting them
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

#[derive(Debug, Args)]
pub struct SettingsArgs {
    #[command(flatten)]
    reach: Reach,

    /// Print the answer as JSON
    #[arg(long)]
    json: bool,
}

/// A setting by the name that the command line has for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SettingName {
    /// Whether scans look inside zip archives. Switched off, a scan
    /// says nothing about what is in an archive, and its report says so
    Archives,
}

/// On or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Switch {
    On,
    Off,
}

#[derive(Debug, Args)]
pub struct SetArgs {
    /// The setting
    #[arg(value_enum, value_name = "SETTING")]
    setting: SettingName,

    /// What it is to be
    #[arg(value_enum, value_name = "VALUE")]
    value: Switch,

    #[command(flatten)]
    reach: Reach,

    /// Print the answer as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct ChangesArgs {
    #[command(flatten)]
    reach: Reach,

    /// Show this many changes, the newest. 0 for as many as the
    /// service gives in one answer
    #[arg(long, value_name = "N", default_value_t = 20)]
    limit: u32,

    /// Print the answer as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    #[command(flatten)]
    reach: Reach,

    /// Show this many scans, the newest. 0 for as many as the service
    /// gives in one answer
    #[arg(long, value_name = "N", default_value_t = 20)]
    limit: u32,

    /// Print the answer as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ExclusionsArgs {
    #[command(subcommand)]
    change: Option<ExclusionsChange>,

    #[command(flatten)]
    to: ToTheList,
}

/// Where the list is, and how it is printed.
#[derive(Debug, Args)]
struct ToTheList {
    #[command(flatten)]
    reach: Reach,

    /// Print the answer as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum ExclusionsChange {
    /// Leave a folder out of every scan through the service from now on
    ///
    /// The folder has to be there. It is left out as that folder: if it
    /// is removed and another is made under its name, that one is
    /// scanned.
    Add {
        /// The folder
        #[arg(value_name = "FOLDER")]
        folder: PathBuf,

        #[command(flatten)]
        to: ToTheList,
    },

    /// Take a folder back, by its number in the list: scans read it
    /// again
    Remove {
        /// The number that the folder has in the list
        #[arg(value_name = "NUMBER")]
        number: u64,

        #[command(flatten)]
        to: ToTheList,
    },
}

#[derive(Debug, Args)]
pub struct QuarantineArgs {
    #[command(subcommand)]
    what: QuarantineCommand,
}

#[derive(Debug, Subcommand)]
enum QuarantineCommand {
    /// Take files into the service's quarantine
    ///
    /// Each file is gone from its place afterwards and lies in the
    /// quarantine in a form that cannot be run. A file that has more
    /// names than the one given keeps the others, and the command says
    /// so and ends with the exit code 4.
    Add {
        /// The files
        #[arg(value_name = "FILE", required = true)]
        files: Vec<PathBuf>,

        /// Anything about why, kept with the entries
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,

        /// Take a file even if it is part of the operating system, by
        /// its signature. Without such a file the system may not start
        #[arg(long)]
        even_if_signed_by_windows: bool,

        /// Take a file even if Windows loads it as a driver while it
        /// starts. Without such a file Windows may not start
        #[arg(long)]
        even_if_loaded_at_boot: bool,

        #[command(flatten)]
        to: ToTheList,
    },

    /// Show the entries of the service's quarantine that are yours to
    /// see: those that you asked for, or all of them in a terminal
    /// with administrator rights
    List {
        #[command(flatten)]
        to: ToTheList,
    },

    /// Show one entry, by its identifier or the beginning of it
    ///
    /// For an entry whose taking or putting back was cut off, a
    /// terminal with administrator rights is also told what is at the
    /// file's place at this moment: the service looks, and changes
    /// nothing.
    Info {
        /// The entry
        #[arg(value_name = "ENTRY")]
        entry: String,

        #[command(flatten)]
        to: ToTheList,
    },

    /// Put the file of an entry back, with administrator rights
    ///
    /// The file returns to where it really was, with the content, the
    /// times, the attributes and the access rights that it had, and its
    /// entry is removed. The content is checked against the SHA-256
    /// that was recorded when it was taken; a file that does not pass
    /// is not put back.
    ///
    /// The service opens the folder with the rights of this terminal,
    /// from the top of its drive down and through no link: a link
    /// where a folder was is refused and named. It never puts the
    /// file in the place of a folder or of a link.
    Restore {
        /// The entry, by its identifier or the beginning of it
        #[arg(value_name = "ENTRY")]
        entry: String,

        /// Put the file here instead of where it was: the path of the
        /// file itself, in a folder that is there
        #[arg(long, value_name = "PATH")]
        to: Option<PathBuf>,

        /// Replace a file that is already there
        #[arg(long)]
        overwrite: bool,

        #[command(flatten)]
        to_the_list: ToTheList,
    },

    /// Remove entries for good, with administrator rights
    ///
    /// The files that they hold cannot be brought back afterwards.
    Delete {
        /// The entries, each by its identifier or the beginning of it.
        /// An entry file that cannot be used is named by its
        /// identifier in full
        #[arg(required = true, value_name = "ENTRY")]
        entries: Vec<String>,

        #[command(flatten)]
        to: ToTheList,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct SchedulesArgs {
    #[command(subcommand)]
    change: Option<SchedulesChange>,

    #[command(flatten)]
    to: ToTheList,
}

#[derive(Debug, Subcommand)]
enum SchedulesChange {
    /// Set a scan for a time of day: `warden service schedules add
    /// sunday 03:00 D:\Games`, or `... add daily 03:00 --everything`
    ///
    /// The time is by the clock of the computer that the service runs
    /// on. A folder has to be there. The schedule keeps where the
    /// folder really is, and a scan at its time reads what is at that
    /// place then: if the folder is given another name, nothing is at
    /// its place, and the schedule says so.
    Add {
        /// `daily`, or a day of the week: `sunday`
        #[arg(value_name = "DAYS")]
        days: Days,

        /// The time of day, with two digits each: `03:00`
        #[arg(value_name = "TIME")]
        at: TimeOfDay,

        /// The folders to scan, 16 at the most
        #[arg(value_name = "FOLDER", conflicts_with = "everything")]
        folders: Vec<PathBuf>,

        /// Scan every drive that is built into the computer
        #[arg(long)]
        everything: bool,

        #[command(flatten)]
        to: ToTheList,
    },

    /// Take a schedule back, by its number
    Remove {
        /// The number that the schedule has
        #[arg(value_name = "NUMBER")]
        number: u64,

        #[command(flatten)]
        to: ToTheList,
    },
}

pub fn run(command: &ServiceCommand) -> anyhow::Result<ExitCode> {
    match command {
        ServiceCommand::Scan(args) => scan(args),
        ServiceCommand::Status(args) => status(args),
        ServiceCommand::Settings(args) => settings(args),
        ServiceCommand::Set(args) => set(args),
        ServiceCommand::Changes(args) => changes(args),
        ServiceCommand::History(args) => history(args),
        ServiceCommand::Exclusions(args) => exclusions(args),
        ServiceCommand::Schedules(args) => schedules(args),
        ServiceCommand::Quarantine(args) => quarantine(args),
        ServiceCommand::Install(args) => install(args),
        ServiceCommand::Uninstall(args) => uninstall(args),
    }
}

/// The service that a command talks to.
struct Reached {
    endpoint: Endpoint,
    /// Whether it is the one that is installed on this computer.
    installed: bool,
}

/// Whether Warden's service is installed on this computer, as Windows'
/// service manager says. Other systems have no installed service.
fn a_service_is_installed() -> anyhow::Result<bool> {
    #[cfg(windows)]
    {
        Ok(warden_service::installed::registered()
            .context("cannot ask Windows whether Warden's service is installed")?
            .is_some())
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

impl Reach {
    fn reached(&self) -> anyhow::Result<Reached> {
        let installed = a_service_is_installed()?;
        // Typed on the command line: whoever typed it meant it, and is
        // told what that means on a computer with an installed service.
        if let Some(name) = &self.endpoint {
            let endpoint = Endpoint::new(name)?;
            if installed {
                errln!(
                    "note: asking the service at {endpoint}, as --endpoint says, and not the one that is installed on this computer"
                );
            }
            return Ok(Reached {
                endpoint,
                installed: false,
            });
        }
        let variable = std::env::var_os(ENDPOINT_VARIABLE).filter(|name| !name.is_empty());
        if installed {
            if variable.is_some() {
                errln!(
                    "note: {ENDPOINT_VARIABLE} is set and is not used: Warden's service is installed on this computer, and only an --endpoint on the command line names another"
                );
            }
            #[cfg(windows)]
            return Ok(Reached {
                endpoint: Endpoint::installed(),
                installed: true,
            });
        }
        let endpoint = match variable {
            Some(name) => {
                let Some(name) = name.to_str() else {
                    bail!("{ENDPOINT_VARIABLE} is not text that can name an endpoint");
                };
                Endpoint::new(name)?
            }
            None => Endpoint::console()?,
        };
        Ok(Reached {
            endpoint,
            installed: false,
        })
    }
}

/// Why the installed service does not answer, as Windows' service
/// manager has it.
#[cfg(windows)]
fn why_it_does_not_run() -> String {
    use warden_service::installed::{SERVICE_NAME, State, exit, registered};
    let how = match registered() {
        Ok(Some(service)) => match (service.state, service.stopped_with) {
            (State::Stopped, Some(number)) if number != 0 => format!(
                "it stopped with its number {number}: {}",
                exit::meaning(number)
            ),
            (State::Stopped, _) => "it is stopped (if it was just uninstalled, Windows forgets it once every program has let go of it)".to_owned(),
            (State::Starting, _) => "it is starting; try again in a moment".to_owned(),
            (State::Stopping, _) => "it is stopping".to_owned(),
            (State::Running | State::Unknown, _) => {
                "Windows has it as running, and it does not listen".to_owned()
            }
        },
        Ok(None) => "it is not installed any more".to_owned(),
        Err(error) => format!("Windows' service manager cannot be asked ({error})"),
    };
    format!(
        "Warden's service is installed on this computer and does not answer: {how}. An \
         administrator starts it with: sc start {SERVICE_NAME}"
    )
}

/// Connects to the service and says `hello`.
fn call(reached: &Reached) -> anyhow::Result<Client<Stream>> {
    let endpoint = &reached.endpoint;
    let stream = endpoint.connect().map_err(|error| {
        if nobody_listens(&error) {
            #[cfg(windows)]
            if reached.installed {
                return anyhow!(why_it_does_not_run());
            }
            anyhow!(
                "no service listens at {endpoint}. Start one in another terminal: warden-service run --console"
            )
        } else if error.kind() == std::io::ErrorKind::PermissionDenied
            && error.raw_os_error().is_some()
        {
            // Windows' own refusal at the opening. A refusal of this
            // program's own, which has no number of Windows', says what
            // it is about itself and is passed on below.
            if reached.installed {
                anyhow!(
                    "the service at {endpoint} does not take this caller: it takes users who are logged on at this computer, and administrators"
                )
            } else {
                anyhow!(
                    "the service at {endpoint} does not take this caller: it runs as another user, or with an administrator's rights that this terminal does not have"
                )
            }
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
    let reached = args.reach.reached()?;
    let roots = args
        .paths
        .iter()
        .map(|path| for_the_service(path))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut client = call(&reached)?;
    let ctrl_c = cancel_on_ctrl_c();

    let mut progress = ProgressLine::new(!args.json && !args.no_progress);
    let mut job = None;
    let mut asked_to_stop = false;
    let outcome = with_a_voice(
        |say| match say {
            Say::Numbers(numbers) => progress.on_progress(&numbers),
            Say::Warning(text) => errln!("{text}"),
        },
        |voice| {
            client.scan(roots, &mut |event| {
                match event {
                    ScanEvent::Accepted { job: number } => job = Some(number),
                    ScanEvent::Progress(numbers) => say(
                        voice,
                        Say::Numbers(Progress {
                            files_scanned: numbers.files_scanned,
                            bytes_scanned: numbers.bytes_scanned,
                            files_skipped: numbers.files_skipped,
                            detections: numbers.detections,
                            elapsed: Duration::from_millis(numbers.elapsed_ms),
                        }),
                    ),
                    // The report lists them at the end, as `warden scan`
                    // does.
                    ScanEvent::Detection(_) => {}
                }
                // The service says something a few times a second, so
                // Ctrl-C is seen here soon after it was pressed. The
                // scan's own connection is busy with the scan; the
                // request to stop goes over a second.
                if ctrl_c.is_cancelled()
                    && !asked_to_stop
                    && let Some(job) = job
                {
                    asked_to_stop = true;
                    let stopped = call(&reached).and_then(|mut second| {
                        second.cancel(job).map_err(|error| from_service(&error))
                    });
                    if let Err(error) = stopped {
                        say(
                            voice,
                            Say::Warning(format!(
                                "warning: the service could not be asked to stop the scan ({error:#}). Press Ctrl-C again to leave it running and end this program."
                            )),
                        );
                    }
                }
            })
        },
    );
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
    // The report is the engine's and knows nothing of the list. That a
    // folder of the list was scanned after all is the service's to
    // say, and whoever set the list wants to know.
    if let Some(note) = list_note(result.list_resting, result.list_taken_out) {
        errln!("note: {note}");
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

    Ok(if report.nothing_was_scanned() {
        // No file was read, because all of it is left out: that is
        // neither "clean" nor "found something", and a script that goes
        // by the exit code must not take it for either.
        ExitCode::from(EXIT_NOTHING_SCANNED)
    } else if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FOUND)
    })
}

/// What the reading of a scan wants written to the terminal.
enum Say {
    /// How far the scan is.
    Numbers(Progress),
    /// Something the user has to know now.
    Warning(String),
}

/// Hands something to whoever writes to the terminal. If that one is
/// gone, there is no terminal to write to either.
fn say(voice: &Sender<Say>, what: Say) {
    let _ = voice.send(what);
}

/// Runs `read`, which reads what the service says about a scan, and has
/// what it wants written to the terminal written by `show`, on a thread
/// of its own.
///
/// A terminal can stop taking output. In a console window of Windows,
/// text that is selected holds everything that is written up for as long
/// as it stays selected. If the reading waited for the terminal, the
/// service would see a caller that has stopped listening, and when its
/// patience was over it would let the caller go and stop the scan. So
/// the reading never waits for the writing: what is to be written queues
/// up, a few numbers at a time, and is written when the terminal takes
/// it.
fn with_a_voice<T>(mut show: impl FnMut(Say) + Send, read: impl FnOnce(&Sender<Say>) -> T) -> T {
    let (voice, said) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(move || {
            for what in said {
                show(what);
            }
        });
        let result = read(&voice);
        // Nothing more will be said: the thread above writes what is
        // left and ends, and the scope waits for it.
        drop(voice);
        result
    })
}

fn status(args: &StatusArgs) -> anyhow::Result<ExitCode> {
    let reached = args.reach.reached()?;
    let endpoint = &reached.endpoint;
    let mut client = call(&reached)?;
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
    if reached.installed {
        outln!("Installed       for all users of this computer; it runs as the system")?;
    }
    outln!(
        "Running for     {}",
        render::human_uptime(status.uptime_seconds)
    )?;
    // Who the service takes this program for, which decides what it is
    // told: a service older than this says nothing here.
    if let Some(caller) = &status.caller {
        outln!(
            "Calling as      {}{}",
            shown(&caller.user),
            if caller.administrator {
                ", with administrator rights"
            } else {
                ""
            }
        )?;
    }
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
    if status
        .caller
        .as_ref()
        .is_some_and(|caller| !caller.administrator)
    {
        outln!(
            "These are the scans that this user asked for without administrator rights. Others \
             are shown to administrators."
        )?;
    }
    // What a scan through this service scans with, in the words of a
    // scan's report. A service older than this says nothing here.
    if let Some(runs_with) = &status.runs_with {
        match serde_json::from_value::<RunsWith>(runs_with.clone()) {
            Ok(runs_with) => {
                outln!(
                    "Signatures      {}",
                    shown(&render::signature_summary(&runs_with.detectors))
                )?;
                if let Some(rules) = render::rule_summary(&runs_with.detectors) {
                    outln!("Rules           {}", shown(&rules))?;
                }
                if let Some(heuristics) = render::heuristic_summary(&runs_with.detectors) {
                    outln!("Heuristics      {}", shown(&heuristics))?;
                }
                if let Some(trust) = render::trust_summary(runs_with.trust_check.as_ref(), None) {
                    outln!("Trust           {}", shown(&trust))?;
                }
            }
            Err(_) => outln!(
                "Scans with      what the service says here is not in a form that this program reads"
            )?,
        }
    }
    if let Some(settings) = &status.settings {
        setting_lines(settings)?;
    }
    // A service older than this says nothing about the list.
    if let Some(in_the_list) = status.exclusions {
        outln!(
            "Left out        {}",
            left_out_line(
                in_the_list,
                status.exclusions_resting,
                status.exclusions_open
            )
        )?;
    }
    // And a service older than this nothing about schedules.
    if let Some(set) = status.schedules {
        outln!("Scheduled       {}", scheduled_line(set))?;
        // How the scans of each have gone, which is every caller's to
        // know: a scan that passed a place over has not come to the end
        // that anybody counts on.
        for schedule in &status.scheduled {
            outln!(
                "                Number {}: {}",
                schedule.id,
                runs_in_words(&schedule.runs).join(" ")
            )?;
        }
    }
    // What of the quarantine is this caller's to know of. A service
    // that keeps none, or is older than this, says nothing.
    if let Some(entries) = status.quarantine_entries {
        outln!(
            "Quarantine      {}",
            quarantine_line(entries, status.quarantine_marked.unwrap_or(0))
        )?;
    }
    notes(&status.notes)?;
    Ok(ExitCode::SUCCESS)
}

/// What the status says about the quarantine: how many entries are the
/// caller's to see, and how many of them have a mark.
fn quarantine_line(entries: u64, marked: u64) -> String {
    let mut line = match entries {
        0 => "no entry that is yours to see".to_owned(),
        1 => "1 entry that is yours to see".to_owned(),
        more => format!("{more} entries that are yours to see"),
    };
    if marked > 0 {
        line.push_str(&format!(
            "; {marked} of them {} a mark, because a taking or a putting back was cut off: \
             warden service quarantine list shows which",
            if marked == 1 { "has" } else { "have" }
        ));
    }
    line
}

/// What the status says about the scans that are set for a time of
/// day: how many there are, which every caller is told.
fn scheduled_line(set: u64) -> String {
    match set {
        0 => "nothing: no scan is set for a time of day".to_owned(),
        1 => "1 scan is set for a time of day. `warden service schedules` shows it.".to_owned(),
        more => format!(
            "{} scans are set for a time of day. `warden service schedules` shows them.",
            render::group_digits(more)
        ),
    }
}

/// How the scans of a schedule have gone, a sentence for each thing:
/// what every caller is told. That a scan did not scan all that its
/// schedule names is said in words of its own, and with it when a scan
/// last scanned all of it.
///
/// Every word of it is the service's and is made safe to print.
fn runs_in_words(runs: &Runs) -> Vec<String> {
    let Some(last) = &runs.last else {
        return vec!["No scan of it has run yet.".to_owned()];
    };
    let started = shown(&last.started);
    let mut said = vec![match (&last.ended, runs.running) {
        (None, true) => format!("A scan of it has been running since {started}."),
        (None, false) => format!(
            "Its last scan started {started} and has no end: the service ended while it ran."
        ),
        (Some(ended), _) => {
            let ended = shown(ended);
            match last.how {
                Some(RunEnd::Finished) => {
                    format!("Its last scan started {started} and ran to its end, {ended}.")
                }
                Some(RunEnd::Failed) => {
                    format!("Its last scan started {started} and failed, {ended}.")
                }
                Some(RunEnd::Stopped) => format!(
                    "Its last scan started {started} and was stopped by an administrator, \
                     {ended}."
                ),
                Some(RunEnd::GivenUp) => format!(
                    "Its last scan started {started} and was given up as a scan that did not \
                     move, {ended}."
                ),
                Some(RunEnd::WithTheService) => format!(
                    "Its last scan started {started} and was stopped with the service, {ended}."
                ),
                Some(RunEnd::Other) | None => format!(
                    "Its last scan started {started} and ended {ended}, in a way that this \
                     program does not know."
                ),
            }
        }
    }];
    // A schedule that rests gets no scan, whatever its time says: that
    // is said before anything else about the scan that was.
    if let Some(until) = &runs.rests_until {
        said.push(format!(
            "The schedule rests until {}: the service ended under two of its scans in a row. \
             It has one scan after that.",
            shown(until)
        ));
    }
    if last.nothing_scanned {
        said.push("That scan scanned nothing.".to_owned());
    }
    if last.not_scanned > 0 {
        said.push(format!(
            "That scan did not scan {} that the schedule names.",
            counted(last.not_scanned, "place", "places")
        ));
    }
    // A night that went well says by itself when all was scanned.
    let all_of_it =
        last.how == Some(RunEnd::Finished) && last.not_scanned == 0 && !last.nothing_scanned;
    if !all_of_it {
        said.push(match &runs.all_scanned {
            Some(when) => format!(
                "A scan last scanned all that the schedule names {}.",
                shown(when)
            ),
            None => "No scan has scanned all that the schedule names yet.".to_owned(),
        });
    }
    said
}

/// What the status says about the list of folders that scans leave
/// out. How many folders the list has is told to everybody, and it is
/// the caller's own scans that leave them out too. How many of them
/// are left out at this moment, and into how many of those others can
/// write, is told to a caller that may read the list: `resting` and
/// `open` are there for nobody else.
fn left_out_line(in_the_list: u64, resting: Option<u64>, open: Option<u64>) -> String {
    if in_the_list == 0 {
        return "nothing: the list of folders that scans leave out is empty".to_owned();
    }
    let folders = counted(in_the_list, "folder", "folders");
    let Some(resting) = resting else {
        return format!(
            "{folders} in the list of what scans through the service leave out. Which, and \
             whether each is left out at this moment, is told to administrators."
        );
    };
    // What a service says is not taken apart: no more rest than there
    // are.
    let resting = resting.min(in_the_list);
    let left_out = in_the_list - resting;
    let mut line = format!(
        "{folders} in the list of what scans leave out: {} left out of every scan through the \
         service at this moment",
        if left_out == 0 {
            "none".to_owned()
        } else {
            render::group_digits(left_out)
        }
    );
    if resting > 0 {
        line.push_str(&format!(
            ", {} not (not there, or not the folder that was named)",
            render::group_digits(resting)
        ));
    }
    match open {
        Some(open) if open > 0 && left_out > 0 => line.push_str(&format!(
            "; others than administrators can write into {} of the {}",
            render::group_digits(open.min(left_out)),
            render::group_digits(left_out)
        )),
        _ => {}
    }
    line.push_str(&format!(
        ". `warden service exclusions` lists {}.",
        if in_the_list == 1 { "it" } else { "them" }
    ));
    line
}

/// What the service says about the list at the end of a scan, in
/// sentences: how many folders of the list the scan did not leave out,
/// and how many the service took out of the list for what it saw.
/// Nothing, if neither.
fn list_note(resting: u64, taken_out: u64) -> Option<String> {
    const THE_LIST: &str = "the list of what scans leave out";
    let mut said = Vec::new();
    if resting == 1 {
        said.push(format!(
            "1 folder of {THE_LIST} was not left out by this scan: it was not there, was not \
             the folder that was named, or could not be looked at."
        ));
    } else if resting > 1 {
        said.push(format!(
            "{} folders of {THE_LIST} were not left out by this scan: they were not there, \
             were not the folders that were named, or could not be looked at.",
            render::group_digits(resting)
        ));
    }
    if taken_out > 0 {
        let of_which = if said.is_empty() {
            THE_LIST
        } else {
            "that list"
        };
        said.push(if taken_out == 1 {
            format!(
                "The service has taken 1 folder out of {of_which}: the folder that was named is \
                 gone, or something else is at its place. Name the folder again if it is to be \
                 left out."
            )
        } else {
            format!(
                "The service has taken {} folders out of {of_which}: the folders that were \
                 named are gone, or something else is at their places. Name them again if they \
                 are to be left out.",
                render::group_digits(taken_out)
            )
        });
    }
    if said.is_empty() {
        return None;
    }
    said.push(
        "`warden service exclusions` shows the list, and `warden service changes` what was \
         taken out of it, to an administrator."
            .to_owned(),
    );
    Some(said.join(" "))
}

/// What the service says it scans with, as a scan's report has it.
#[derive(Debug, serde::Deserialize)]
struct RunsWith {
    detectors: Vec<warden_engine::DetectorInfo>,
    #[serde(default)]
    trust_check: Option<warden_engine::TrustCheckInfo>,
}

/// One line for each setting.
fn setting_lines(settings: &Settings) -> anyhow::Result<()> {
    outln!(
        "Archives        {}",
        if settings.archives {
            "on: scans look inside zip archives"
        } else {
            "off: scans do not look inside zip archives, and their reports say so"
        }
    )?;
    Ok(())
}

/// What the service has to say about its state, each as a line of its
/// own. They are the service's words, so they are made safe to print.
fn notes(notes: &[String]) -> anyhow::Result<()> {
    for note in notes {
        outln!("Note: {}", shown(note))?;
    }
    Ok(())
}

/// The settings with what there is to know about them, as text or as
/// JSON.
fn show_settings(settings: &Settings, said: &[String], json: bool) -> anyhow::Result<()> {
    if json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "settings": settings,
                "notes": said,
            }))?
        )?;
        return Ok(());
    }
    setting_lines(settings)?;
    notes(said)
}

/// What to say to a caller that the service refused for want of an
/// administrator's rights. The service's own words follow those of this
/// program, which knows what the user can do about it.
fn needs_an_administrator(reached: &Reached, to: &str, error: &ClientError) -> anyhow::Error {
    if reached.installed {
        anyhow!(
            "{to} takes administrator rights at the service that is installed on this computer, \
             and this terminal has none. Open a terminal as administrator and run the command \
             there. (The service: {})",
            shown(&error.to_string())
        )
    } else {
        // A service in a terminal lets its callers do this. One that
        // does not is set up in some other way, and its own words are
        // all there is to say.
        anyhow!(
            "the service at {} refuses: {}",
            reached.endpoint,
            shown(&error.to_string())
        )
    }
}

fn settings(args: &SettingsArgs) -> anyhow::Result<ExitCode> {
    let reached = args.reach.reached()?;
    let mut client = call(&reached)?;
    let (settings, said) = client.settings().map_err(|error| from_service(&error))?;
    show_settings(&settings, &said, args.json)?;
    Ok(ExitCode::SUCCESS)
}

fn set(args: &SetArgs) -> anyhow::Result<ExitCode> {
    let reached = args.reach.reached()?;
    let mut client = call(&reached)?;
    let setting = match args.setting {
        SettingName::Archives => Setting::Archives(args.value == Switch::On),
    };
    let (settings, said) = client.set(setting).map_err(|error| {
        if error.code() == Some(ErrorCode::NeedsAdministrator) {
            needs_an_administrator(&reached, "changing a setting", &error)
        } else {
            from_service(&error)
        }
    })?;
    // The settings as the service has them now: what it answered, and
    // not what was asked for.
    show_settings(&settings, &said, args.json)?;
    Ok(ExitCode::SUCCESS)
}

/// How many characters of a value in the record of changes are printed,
/// and of a reason. Room for what the service writes about a file that
/// it put aside, which is the longest there is so far.
const VALUE_CHARS: usize = 400;

fn changes(args: &ChangesArgs) -> anyhow::Result<ExitCode> {
    let reached = args.reach.reached()?;
    let mut client = call(&reached)?;
    let record = client.changes(args.limit).map_err(|error| {
        if error.code() == Some(ErrorCode::NeedsAdministrator) {
            needs_an_administrator(&reached, "reading who changed the settings", &error)
        } else {
            from_service(&error)
        }
    })?;
    if args.json {
        outln!("{}", serde_json::to_string_pretty(&record)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if record.omitted > 0 {
        outln!(
            "{} older {} in the record and not shown (--limit)",
            render::group_digits(record.omitted),
            if record.omitted == 1 {
                "change is"
            } else {
                "changes are"
            }
        )?;
    }
    if record.changes.is_empty() && record.omitted == 0 {
        outln!("Nothing was changed since the record was begun.")?;
    }
    // A value is JSON in the record, and is printed as that: `false`,
    // `"a text"`. Everything in a line is the service's and is made
    // safe to print, with a bound on each value. A line of the
    // service's own has a reason, and often no values.
    let value =
        |value: &serde_json::Value| warden_engine::text::printable(&value.to_string(), VALUE_CHARS);
    for change in &record.changes {
        let who = match change.by {
            By::User => shown(&change.who),
            By::Service => "the service".to_owned(),
        };
        let mut line = format!("{}  {who}  {}", shown(&change.at), shown(&change.what));
        if !change.from.is_null() || !change.to.is_null() {
            line.push_str(&format!(
                ": {} -> {}",
                value(&change.from),
                value(&change.to)
            ));
        }
        if let Some(reason) = &change.reason {
            line.push_str(&format!(
                ": {}",
                warden_engine::text::printable(reason, VALUE_CHARS)
            ));
        }
        outln!("{line}")?;
    }
    notes(&record.notes)?;
    Ok(ExitCode::SUCCESS)
}

/// One folder of the list as lines of text. Every word of it is the
/// service's and is made safe to print.
fn exclusion_lines(folder: &Exclusion) -> Vec<String> {
    let mut lines = vec![format!("{:>3}  {}", folder.id, shown(&folder.written))];
    // Where the folder really is, if that is not what was written:
    // a link, another spelling, a folder that was moved.
    let same = |one: &str, other: &str| {
        let bare = |text: &str| {
            text.trim_end_matches(std::path::is_separator)
                .trim_start_matches(r"\\?\")
                .to_owned()
        };
        bare(one) == bare(other)
    };
    if !same(&folder.written, &folder.place) {
        lines.push(format!("     really at {}", shown(&folder.place)));
    }
    lines.push(format!(
        "     named {} by {}",
        shown(&folder.at),
        shown(&folder.by)
    ));
    lines.push(format!(
        "     {}",
        match folder.stands {
            Stands::LeftOut => "scans leave it out",
            Stands::NotThere => "NOT LEFT OUT: its folder is not there",
            Stands::AnotherFolder => "NOT LEFT OUT: something else is at its place",
            Stands::NotLookedAt => "NOT LEFT OUT: the service could not look at its folder",
            Stands::Other => "how it stands is not known to this program",
        }
    ));
    for note in &folder.notes {
        lines.push(format!("     Note: {}", shown(note)));
    }
    lines
}

fn exclusions(args: &ExclusionsArgs) -> anyhow::Result<ExitCode> {
    let to = match &args.change {
        Some(ExclusionsChange::Add { to, .. } | ExclusionsChange::Remove { to, .. }) => to,
        None => &args.to,
    };
    let reached = to.reach.reached()?;
    let mut client = call(&reached)?;
    let refused = |doing: &str, error: ClientError| {
        if error.code() == Some(ErrorCode::NeedsAdministrator) {
            needs_an_administrator(&reached, doing, &error)
        } else {
            from_service(&error)
        }
    };
    let list = match &args.change {
        None => client
            .exclusions()
            .map_err(|error| refused("reading which folders scans leave out", error))?,
        Some(ExclusionsChange::Add { folder, .. }) => client
            .exclude(for_the_service(folder)?)
            .map_err(|error| refused("naming a folder that scans leave out", error))?,
        Some(ExclusionsChange::Remove { number, .. }) => client
            .include(*number)
            .map_err(|error| refused("taking back a folder that scans leave out", error))?,
    };
    if to.json {
        outln!("{}", serde_json::to_string_pretty(&list)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(number) = list.added {
        outln!("Left out of every scan through the service from now on, as number {number}.")?;
        outln!()?;
    }
    if let Some(removed) = &list.removed {
        outln!(
            "Taken back: number {}, {}. Scans read it again.",
            removed.id,
            shown(&removed.written)
        )?;
        outln!()?;
    }
    if list.folders.is_empty() {
        outln!("Scans through the service leave no folder out.")?;
    } else {
        outln!(
            "Scans through the service leave out what is in {}:",
            if list.folders.len() == 1 {
                "this folder".to_owned()
            } else {
                format!("these {} folders", list.folders.len())
            }
        )?;
        for folder in &list.folders {
            outln!()?;
            for line in exclusion_lines(folder) {
                outln!("{line}")?;
            }
        }
    }
    if !list.notes.is_empty() {
        outln!()?;
    }
    notes(&list.notes)?;
    Ok(ExitCode::SUCCESS)
}

/// A file's path as the service's quarantine takes it: a full path, as
/// text, that still names the file itself.
///
/// A path with `..` in it is followed here, where it means what the
/// user meant, as for a scan. But only as far as the folder: the last
/// name is left as it was written, so that a link under it is what the
/// service is asked about, and refuses, and not what the link leads
/// to.
fn for_the_quarantine(path: &Path) -> anyhow::Result<String> {
    let mut full = std::path::absolute(path)
        .with_context(|| format!("{} cannot be made a full path", path.display()))?;
    if full.components().any(|part| part == Component::ParentDir) {
        let (Some(folder), Some(name)) = (full.parent(), full.file_name()) else {
            bail!("{} does not name a file", path.display());
        };
        full = std::fs::canonicalize(folder)
            .with_context(|| format!("cannot find the folder of {}", path.display()))?
            .join(name);
    }
    match full.to_str() {
        Some(text) => Ok(text.to_owned()),
        None => bail!(
            "{} has a name that is not valid Unicode, and the service is asked in text. \
             `warden quarantine add` can take it into your own quarantine",
            path.display()
        ),
    }
}

/// The lines about one entry of the service's quarantine.
fn quarantined_lines(entry: &Quarantined) -> Vec<String> {
    let mut lines = vec![
        format!("{}  {}", shown(&entry.entry), shown(&entry.path)),
        format!("  taken      {}", shown(&entry.taken)),
        format!(
            "  sha256     {} ({} bytes)",
            shown(&entry.sha256),
            group_digits(entry.size)
        ),
    ];
    if let Some(place) = &entry.place
        && place != &entry.path
    {
        lines.push(format!("  was at     {}", shown(place)));
    }
    if let Some(asked) = &entry.asked_by {
        lines.push(format!(
            "  asked by   {}{}",
            shown(&asked.user),
            if asked.administrator {
                ", with administrator rights"
            } else {
                ""
            }
        ));
    }
    if let Some(note) = &entry.note {
        lines.push(format!("  reason     {}", shown(note)));
    }
    if entry.other_names > 0 {
        lines.push(format!(
            "  names      {} other {} to its content when it was taken",
            entry.other_names,
            if entry.other_names == 1 {
                "name led"
            } else {
                "names led"
            }
        ));
    }
    for note in &entry.notes {
        lines.push(format!("  note       {}", shown(note)));
    }
    lines
}

/// What to do about a refusal of the service's quarantine, by its
/// code, if there is something to do.
fn what_to_do_about(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::NotWithTheseRights => Some(
            "The service takes a file with the rights of whoever asks. If an administrator \
             may delete it, run the command in a terminal with administrator rights.",
        ),
        ErrorCode::InUse => Some(
            "End the program that uses the file, and ask again. The service does not stop \
             programs yet.",
        ),
        ErrorCode::OnAnotherComputer => Some("Run Warden on the computer that the file is on."),
        ErrorCode::ReadOnlyMedium => {
            Some("Nothing can be removed from such a medium: take the medium out.")
        }
        ErrorCode::NoRoom | ErrorCode::OverALimit => Some(
            "An administrator can make room: warden service quarantine delete removes an \
             entry for good, and warden service quarantine restore puts its file back. There \
             is also your own quarantine: warden quarantine add.",
        ),
        _ => None,
    }
}

/// What to do about a refusal to put a file back, by its code, if
/// there is something to do.
fn what_to_do_about_the_way_back(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::ALinkOnTheWay => Some(
            "Somebody put a link where a folder of the file's place was. Look at where it \
             leads before anything else. --to puts the file in a folder of your choosing.",
        ),
        ErrorCode::SomethingThere => Some(
            "--overwrite replaces a file that is there. --to puts this one elsewhere. A \
             folder or a link is never replaced.",
        ),
        ErrorCode::NeedsAPlace => Some("Name a place for the file with --to."),
        ErrorCode::NotFound => {
            Some("If it is the folder that is gone: --to puts the file in a folder that is there.")
        }
        // The code is also what the service says where Windows refused
        // to put the file in the place of another and nothing told
        // missing rights from a program that uses that file: the
        // service's own words say which it is, and this says what to
        // do in either case.
        ErrorCode::NotWithTheseRights => Some(
            "The service puts a file back with the rights of this terminal. If those do not \
             reach the place, --to puts the file in a folder that they reach. If a program \
             uses the file that is there, end it and ask again.",
        ),
        ErrorCode::InUse => {
            Some("End the program that holds the folder or the file, and ask again.")
        }
        ErrorCode::ReadOnlyMedium | ErrorCode::OnAnotherComputer => {
            Some("--to puts the file in a folder on a disk of this computer.")
        }
        _ => None,
    }
}

fn quarantine(args: &QuarantineArgs) -> anyhow::Result<ExitCode> {
    let to = match &args.what {
        QuarantineCommand::Add { to, .. }
        | QuarantineCommand::List { to }
        | QuarantineCommand::Info { to, .. }
        | QuarantineCommand::Delete { to, .. }
        | QuarantineCommand::Restore {
            to_the_list: to, ..
        } => to,
    };
    let reached = to.reach.reached()?;
    let mut client = call(&reached)?;
    match &args.what {
        QuarantineCommand::Add {
            files,
            reason,
            even_if_signed_by_windows,
            even_if_loaded_at_boot,
            ..
        } => {
            let past = Past {
                system_files: *even_if_signed_by_windows,
                boot_drivers: *even_if_loaded_at_boot,
            };
            let mut failed = false;
            let mut with_other_names = false;
            let mut taken_in_all = Vec::new();
            let mut advice: Vec<&'static str> = Vec::new();
            for file in files {
                let taken = for_the_quarantine(file)
                    .map_err(|error| (None, error))
                    .and_then(|path| {
                        client
                            .quarantine_add(path, past, reason.clone())
                            .map_err(|error| (error.code(), from_service(&error)))
                    });
                match taken {
                    Ok(taken) => {
                        if !to.json {
                            outln!("Quarantined  {}", shown(&taken.entry.path))?;
                            outln!("  entry      {}", shown(&taken.entry.entry))?;
                            for line in quarantined_lines(&taken.entry).iter().skip(1) {
                                outln!("{line}")?;
                            }
                            if taken.entry.other_names > 0 {
                                outln!(
                                    "  still      the content is on the disk under {} other {}: \
                                     only the name that was given is gone",
                                    taken.entry.other_names,
                                    if taken.entry.other_names == 1 {
                                        "name"
                                    } else {
                                        "names"
                                    }
                                )?;
                                for name in &taken.names {
                                    outln!("             {}", shown(name))?;
                                }
                            }
                        }
                        with_other_names |= taken.entry.other_names > 0;
                        taken_in_all.push(taken);
                    }
                    Err((code, error)) => {
                        failed = true;
                        errln!("error: {error:#}");
                        if let Some(what) = code.and_then(what_to_do_about)
                            && !advice.contains(&what)
                        {
                            advice.push(what);
                        }
                    }
                }
            }
            if to.json {
                outln!("{}", serde_json::to_string_pretty(&taken_in_all)?)?;
            }
            for what in advice {
                errln!("{what}");
            }
            Ok(if failed {
                ExitCode::from(EXIT_ERROR)
            } else if with_other_names {
                ExitCode::from(EXIT_OTHER_NAMES)
            } else {
                ExitCode::SUCCESS
            })
        }
        QuarantineCommand::List { .. } => {
            let (entries, said) = client
                .quarantine_list()
                .map_err(|error| from_service(&error))?;
            if to.json {
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "entries": entries,
                        "notes": said,
                    }))?
                )?;
                return Ok(ExitCode::SUCCESS);
            }
            if entries.is_empty() {
                outln!("The service's quarantine has no entry that is yours to see.")?;
            }
            for (number, entry) in entries.iter().enumerate() {
                if number > 0 {
                    outln!()?;
                }
                for line in quarantined_lines(entry) {
                    outln!("{line}")?;
                }
            }
            if !said.is_empty() {
                outln!()?;
            }
            notes(&said)?;
            Ok(ExitCode::SUCCESS)
        }
        QuarantineCommand::Info { entry, .. } => {
            let entry = client
                .quarantine_info(entry.clone())
                .map_err(|error| from_service(&error))?;
            if to.json {
                outln!("{}", serde_json::to_string_pretty(&entry)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            for line in quarantined_lines(&entry) {
                outln!("{line}")?;
            }
            Ok(ExitCode::SUCCESS)
        }
        QuarantineCommand::Restore {
            entry,
            to: place,
            overwrite,
            ..
        } => {
            // A path of this terminal's, made a full one here, where
            // it means what the user meant.
            let place = place.as_deref().map(for_the_quarantine).transpose()?;
            let back = match client.quarantine_restore(entry.clone(), place, *overwrite) {
                Ok(back) => back,
                Err(error) if error.code() == Some(ErrorCode::NeedsAdministrator) => {
                    return Err(needs_an_administrator(
                        &reached,
                        "putting a file back from the service's quarantine",
                        &error,
                    ));
                }
                Err(error) => {
                    errln!("error: {:#}", from_service(&error));
                    if let Some(what) = error.code().and_then(what_to_do_about_the_way_back) {
                        errln!("{what}");
                    }
                    return Ok(ExitCode::from(EXIT_ERROR));
                }
            };
            if to.json {
                outln!("{}", serde_json::to_string_pretty(&back)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            outln!("Restored     {}", shown(&back.path))?;
            outln!(
                "  entry      {}, which is gone from the quarantine",
                shown(&back.entry)
            )?;
            if back.replaced {
                outln!("  replaced   the file that was there")?;
            }
            if back.notes.is_empty() {
                outln!(
                    "  Its content is the one that was taken, and what was kept with it is back."
                )?;
            }
            for note in &back.notes {
                outln!("  note       {}", shown(note))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        QuarantineCommand::Delete { entries, .. } => {
            let mut failed = false;
            let mut removed = Vec::new();
            for entry in entries {
                match client.quarantine_delete(entry.clone()) {
                    Ok((entry, said)) => {
                        if !to.json {
                            outln!(
                                "Removed      entry {}: its file cannot be brought back",
                                shown(&entry)
                            )?;
                            for note in &said {
                                outln!("  note       {}", shown(note))?;
                            }
                        }
                        removed.push(serde_json::json!({ "entry": entry, "notes": said }));
                    }
                    Err(error) if error.code() == Some(ErrorCode::NeedsAdministrator) => {
                        return Err(needs_an_administrator(
                            &reached,
                            "removing an entry of the service's quarantine",
                            &error,
                        ));
                    }
                    Err(error) => {
                        failed = true;
                        errln!("error: {:#}", from_service(&error));
                    }
                }
            }
            if to.json {
                outln!("{}", serde_json::to_string_pretty(&removed)?)?;
            }
            Ok(if failed {
                ExitCode::from(EXIT_ERROR)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

/// When a schedule runs and how much it scans, in one line: "sunday at
/// 03:00: 2 folders".
fn when_and_how_much(schedule: &Scheduled) -> String {
    format!(
        "{} at {}: {}",
        schedule.days,
        schedule.at,
        if schedule.everything {
            "everything".to_owned()
        } else {
            counted(schedule.folders, "folder", "folders")
        }
    )
}

/// One schedule as lines of text. Every word of it is the service's
/// and is made safe to print.
fn schedule_lines(schedule: &Scheduled) -> Vec<String> {
    let mut lines = vec![format!(
        "{:>3}  {}",
        schedule.id,
        when_and_how_much(schedule)
    )];
    // Where a folder really is, if that is not what was written: as
    // for a folder of the list of what scans leave out.
    let same = |one: &str, other: &str| {
        let bare = |text: &str| {
            text.trim_end_matches(std::path::is_separator)
                .trim_start_matches(r"\\?\")
                .to_owned()
        };
        bare(one) == bare(other)
    };
    for folder in schedule.named.iter().flatten() {
        lines.push(format!("       {}", shown(&folder.written)));
        if !same(&folder.written, &folder.place) {
            lines.push(format!("         really at {}", shown(&folder.place)));
        }
    }
    if let (Some(set), Some(by)) = (&schedule.set, &schedule.by) {
        lines.push(format!("     set {} by {}", shown(set), shown(by)));
    }
    // How its scans have gone. A service that runs none says nothing
    // of it.
    for sentence in schedule.runs.iter().flat_map(runs_in_words) {
        lines.push(format!("     {sentence}"));
    }
    lines
}

fn schedules(args: &SchedulesArgs) -> anyhow::Result<ExitCode> {
    let to = match &args.change {
        Some(SchedulesChange::Add { to, .. } | SchedulesChange::Remove { to, .. }) => to,
        None => &args.to,
    };
    // Said here, and before anybody is called: what the argument
    // parser says of a schedule that names nothing does not mention
    // that there is another way.
    if let Some(SchedulesChange::Add {
        folders,
        everything: false,
        ..
    }) = &args.change
        && folders.is_empty()
    {
        bail!(
            "a schedule scans the folders that are named after its time, or everything: name \
             at least one folder, or say --everything"
        );
    }
    let reached = to.reach.reached()?;
    let mut client = call(&reached)?;
    let refused = |doing: &str, error: ClientError| {
        if error.code() == Some(ErrorCode::NeedsAdministrator) {
            needs_an_administrator(&reached, doing, &error)
        } else {
            from_service(&error)
        }
    };
    let told = match &args.change {
        None => client.schedules().map_err(|error| from_service(&error))?,
        Some(SchedulesChange::Add {
            days,
            at,
            folders,
            everything,
            ..
        }) => {
            let what = if *everything {
                ToScan::Everything
            } else {
                ToScan::Folders(
                    folders
                        .iter()
                        .map(|folder| for_the_service(folder))
                        .collect::<anyhow::Result<_>>()?,
                )
            };
            client
                .schedule(*days, *at, what)
                .map_err(|error| refused("setting a scan for a time of day", error))?
        }
        Some(SchedulesChange::Remove { number, .. }) => client
            .unschedule(*number)
            .map_err(|error| refused("taking back a scan that is set for a time of day", error))?,
    };
    if to.json {
        outln!("{}", serde_json::to_string_pretty(&told)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(number) = told.added {
        outln!("Set, as number {number}.")?;
        outln!()?;
    }
    if let Some(removed) = &told.removed {
        outln!(
            "Taken back: number {}, {}.",
            removed.id,
            when_and_how_much(removed)
        )?;
        outln!()?;
    }
    if told.schedules.is_empty() {
        outln!("No scan is set for a time of day.")?;
    } else {
        outln!(
            "{} set for a time of day, by the clock of the computer that the service runs on:",
            if told.schedules.len() == 1 {
                "This scan is".to_owned()
            } else {
                format!("These {} scans are", told.schedules.len())
            }
        )?;
        for schedule in &told.schedules {
            outln!()?;
            for line in schedule_lines(schedule) {
                outln!("{line}")?;
            }
        }
        // A schedule that names folders, shown without them: the
        // service tells them to whoever may set one.
        if told
            .schedules
            .iter()
            .any(|schedule| !schedule.everything && schedule.named.is_none())
        {
            outln!()?;
            outln!("Which folders a schedule names is shown to whoever may set one.")?;
        }
    }
    if !told.notes.is_empty() {
        outln!()?;
    }
    notes(&told.notes)?;
    Ok(ExitCode::SUCCESS)
}

fn history(args: &HistoryArgs) -> anyhow::Result<ExitCode> {
    let reached = args.reach.reached()?;
    let mut client = call(&reached)?;
    let history = client
        .history(args.limit)
        .map_err(|error| from_service(&error))?;
    if args.json {
        outln!("{}", serde_json::to_string_pretty(&history)?)?;
        return Ok(ExitCode::SUCCESS);
    }
    if history.omitted > 0 {
        outln!(
            "{} older {} in the history and not shown{}",
            render::group_digits(history.omitted),
            if history.omitted == 1 {
                "scan is"
            } else {
                "scans are"
            },
            // Fewer than were asked for: the service's answer was full.
            if args.limit > 0 && history.scans.len() >= args.limit as usize {
                " (--limit)"
            } else {
                ": one answer of the service holds no more"
            }
        )?;
    }
    if history.scans.is_empty() && history.omitted == 0 {
        outln!(
            "{}",
            if history.of_everybody {
                "No scan is in the service's history."
            } else {
                "No scan of this user's is in the service's history."
            }
        )?;
    }
    for scan in &history.scans {
        for line in scan_lines(scan, history.of_everybody) {
            outln!("{line}")?;
        }
    }
    if !history.of_everybody {
        outln!(
            "These are the scans that this user asked for without administrator rights. Others \
             are shown to administrators."
        )?;
    }
    notes(&history.notes)?;
    Ok(ExitCode::SUCCESS)
}

/// `count` with the word for what is counted.
fn counted(count: u64, one: &str, many: &str) -> String {
    format!(
        "{} {}",
        render::group_digits(count),
        if count == 1 { one } else { many }
    )
}

/// One scan of the service's history as lines of text: what became of
/// it first, and then, set in, who asked for it if the answer is about
/// everybody's scans, what was scanned, and what was reported.
///
/// Every word of it is the service's and is made safe to print.
fn scan_lines(scan: &PastScan, of_everybody: bool) -> Vec<String> {
    let at = [&scan.started, &scan.ended]
        .into_iter()
        .find(|time| !time.is_empty())
        .map_or_else(|| "at an unknown time".to_owned(), |time| shown(time));
    let mut first = format!(
        "{at}  {}",
        match scan.ending {
            Ending::Running => "running",
            Ending::Finished => "finished",
            Ending::Stopped => "stopped",
            Ending::Failed => "failed",
            Ending::Unfinished => "not finished: the service ended while it ran",
            Ending::EndNotWritten =>
                "ended, and how is not known: the line about its end could not be written",
            Ending::Other => "ended in a way that this program does not know",
        }
    );
    if let Some(end) = &scan.end {
        match &end.why {
            // Nothing ran, or not to an end that has numbers.
            Some(why) => first.push_str(&format!(": {}", shown(why))),
            None => {
                first.push_str(&format!(
                    "  {}, {} detected, {}",
                    counted(end.files, "file", "files"),
                    render::group_digits(end.detected),
                    render::human_duration(Duration::from_millis(end.milliseconds))
                ));
                // What it left out, and never as a number of files in
                // a folder: nobody counted those.
                let left_out: Vec<String> = [
                    (end.folders_left_out, "folder", "folders"),
                    (end.files_left_out, "file", "files"),
                ]
                .into_iter()
                .filter(|(count, ..)| *count > 0)
                .map(|(count, one, many)| counted(count, one, many))
                .collect();
                if !left_out.is_empty() {
                    first.push_str(&format!(", {} left out", left_out.join(" and ")));
                }
                // What it passed over of what its schedule names.
                if end.places_not_scanned > 0 {
                    first.push_str(&format!(
                        ", {} of its schedule not scanned",
                        counted(end.places_not_scanned, "place", "places")
                    ));
                }
                // A scan that read nothing because of that did not find
                // "nothing".
                if end.nothing_was_scanned() {
                    first.push_str(": nothing was scanned");
                }
                // And what it did not leave out, of what the list has.
                if end.list_resting > 0 {
                    first.push_str(&format!(
                        "; {} of the list not left out",
                        counted(end.list_resting, "folder", "folders")
                    ));
                }
            }
        }
    }
    let mut lines = vec![first];
    if of_everybody {
        // A scan on a schedule is nobody's: its schedule started it,
        // and it read with the service's own rights, which is why it
        // went by no name.
        let schedule = scan.start.as_ref().and_then(|start| start.schedule);
        let mut by = match (schedule, scan.who.is_empty()) {
            (Some(schedule), _) => {
                format!("    by schedule {schedule}, with the service's own rights and by no name")
            }
            (None, true) => "    by the service itself".to_owned(),
            (None, false) => {
                let mut by = format!("    by {}", shown(&scan.who));
                if scan.administrator {
                    by.push_str(", with administrator rights");
                }
                by
            }
        };
        if !scan.scan.is_empty() {
            by.push_str(&format!("; scan {}", shown(&scan.scan)));
        }
        lines.push(by);
    }
    match &scan.start {
        Some(start) => {
            for root in &start.roots {
                lines.push(format!("    {}", shown(root)));
            }
            if start.roots_more > 0 {
                lines.push(format!(
                    "    and {}",
                    counted(start.roots_more, "more path", "more paths")
                ));
            }
            if !start.archives {
                lines.push("    archives were not unpacked".to_owned());
            }
            if start.asked == Asked::Other {
                lines.push("    it came to be in a way that this program does not know".to_owned());
            }
        }
        None => lines.push(
            "    what was scanned is not known: the line about its start is not in the history"
                .to_owned(),
        ),
    }
    if let Some(end) = &scan.end {
        for found in &end.found {
            lines.push(format!(
                "    {}  {}  ({})",
                shown(&found.verdict),
                shown(&found.path),
                shown(&found.name)
            ));
        }
        if end.found_more > 0 {
            lines.push(format!(
                "    and {} that the history does not name",
                counted(end.found_more, "more file", "more files")
            ));
        }
        // What it did not look at, as loudly as what it found: the
        // places of its schedule that it did not scan, each with why,
        // and what it passed over inside the others.
        for passed in &end.not_scanned {
            lines.push(format!(
                "    not scanned  {}: {}",
                shown(&passed.place),
                shown(&passed.why)
            ));
        }
        let unnamed = end
            .places_not_scanned
            .saturating_sub(end.not_scanned.len() as u64);
        if unnamed > 0 && !end.not_scanned.is_empty() {
            lines.push(format!(
                "    and {} that the history does not name",
                counted(unnamed, "more place", "more places")
            ));
        }
        for kind in &end.passed_over {
            lines.push(format!("    passed over  {}", passed_over_line(kind)));
        }
        if end.list_taken_out > 0 {
            lines.push(format!(
                "    the service took {} out of the list of what scans leave out: {} gone, \
                 or was not the folder that was named",
                counted(end.list_taken_out, "folder", "folders"),
                if end.list_taken_out == 1 {
                    "it was"
                } else {
                    "each was"
                }
            ));
        }
    }
    lines
}

/// One kind of thing that a scan on a schedule passed over inside the
/// places that it scanned: how many, what, and the first of them.
fn passed_over_line(kind: &PassedOver) -> String {
    let one = kind.count == 1;
    let what = match (kind.why.as_str(), kind.folders) {
        ("too_deep", _) if one => "folder that lay too deep".to_owned(),
        ("too_deep", _) => "folders that lay too deep".to_owned(),
        ("held_back", _) if one => "file that another program held back".to_owned(),
        ("held_back", _) => "files that another program held back".to_owned(),
        ("in_use", true) if one => "folder that another program held".to_owned(),
        ("in_use", true) => "folders that another program held".to_owned(),
        ("in_use", false) if one => "file that is in use".to_owned(),
        ("in_use", false) => "files that are in use".to_owned(),
        ("cloud_placeholder", true) if one => "folder that is not on this disk".to_owned(),
        ("cloud_placeholder", true) => "folders that are not on this disk".to_owned(),
        ("too_large_to_read", false) if one => "file that is larger than a scan reads".to_owned(),
        ("too_large_to_read", false) => "files that are larger than a scan reads".to_owned(),
        // A kind of a later version: its own word for it.
        (other, true) => format!(
            "{} ({})",
            if one { "folder" } else { "folders" },
            shown(other)
        ),
        (other, false) => format!("{} ({})", if one { "file" } else { "files" }, shown(other)),
    };
    let mut line = format!("{} {what}", render::group_digits(kind.count));
    if !kind.paths.is_empty() {
        line.push_str(&format!(
            "{}: {}",
            if one { "" } else { ", the first" },
            kind.paths
                .iter()
                .map(|path| shown(path))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    line
}

/// What is not on Windows: a service manager to install into.
#[cfg(not(windows))]
const ONLY_ON_WINDOWS: &str = "the service is installed on Windows only, where the service manager starts it. Here it runs in a terminal: warden-service run --console";

#[cfg(not(windows))]
fn install(_args: &InstallArgs) -> anyhow::Result<ExitCode> {
    bail!(ONLY_ON_WINDOWS)
}

#[cfg(not(windows))]
fn uninstall(_args: &UninstallArgs) -> anyhow::Result<ExitCode> {
    bail!(ONLY_ON_WINDOWS)
}

#[cfg(windows)]
fn install(args: &InstallArgs) -> anyhow::Result<ExitCode> {
    use warden_service::installed::{SERVICE_NAME, SERVICE_PROGRAM, Source};

    // The service's program is the one that came with this one: it is
    // looked for next to it and nowhere else.
    let itself = std::env::current_exe().context("cannot find out where this program is")?;
    let service = itself.with_file_name(SERVICE_PROGRAM);
    if !service.is_file() {
        bail!(
            "{SERVICE_PROGRAM} is not next to this program, in {}: the two are installed together",
            itself.parent().unwrap_or(&itself).display()
        );
    }
    let installed = warden_service::installed::install(&Source {
        service,
        command_line: Some(itself),
        rules: args.rules.clone(),
        sigdb: args.sigdb.clone(),
    })?;
    outln!("Warden's service is installed and runs.")?;
    outln!("Programs        {}", installed.layout.programs.display())?;
    outln!("Its log         {}", installed.layout.log().display())?;
    outln!(
        "Windows         starts it with the computer, as the system; its name there is {SERVICE_NAME}"
    )?;
    outln!("Every user who is logged on at this computer can now ask it:")?;
    outln!("  warden service status")?;
    outln!("  warden service scan <folder>")?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(windows)]
fn uninstall(args: &UninstallArgs) -> anyhow::Result<ExitCode> {
    let removed = warden_service::installed::uninstall(args.remove_state)?;
    if removed.was_registered {
        outln!("Warden's service was stopped and is not installed any more.")?;
    } else {
        outln!("Warden's service was not installed. What was left of an installation is removed.")?;
    }
    if removed.state_kept {
        outln!(
            "Kept            {} (its log, its settings, the folders that scans leave out and the history of its scans). To remove that too: warden service uninstall --remove-state",
            removed.layout.state.display()
        )?;
    }
    for (path, why) in &removed.left {
        outln!("Still there     {}: {why}", path.display())?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_says_how_long_the_list_is_and_to_some_how_it_stands() {
        const LISTS_IT: &str = "`warden service exclusions` lists it.";
        const LISTS_THEM: &str = "`warden service exclusions` lists them.";
        assert_eq!(
            left_out_line(0, None, None),
            "nothing: the list of folders that scans leave out is empty"
        );
        assert_eq!(
            left_out_line(0, Some(0), Some(0)),
            left_out_line(0, None, None)
        );
        // A caller that may not read the list is told how long it is,
        // and no more: not even that it could ask.
        assert_eq!(
            left_out_line(3, None, None),
            "3 folders in the list of what scans through the service leave out. Which, and \
             whether each is left out at this moment, is told to administrators."
        );
        assert_eq!(
            left_out_line(1, None, Some(1)),
            "1 folder in the list of what scans through the service leave out. Which, and \
             whether each is left out at this moment, is told to administrators."
        );
        // One that may is told how many are left out now, how many are
        // not, and into how many of the first others can write.
        assert_eq!(
            left_out_line(1, Some(0), Some(0)),
            format!(
                "1 folder in the list of what scans leave out: 1 left out of every scan through \
                 the service at this moment. {LISTS_IT}"
            )
        );
        assert_eq!(
            left_out_line(3, Some(1), Some(1)),
            format!(
                "3 folders in the list of what scans leave out: 2 left out of every scan \
                 through the service at this moment, 1 not (not there, or not the folder that \
                 was named); others than administrators can write into 1 of the 2. {LISTS_THEM}"
            )
        );
        assert_eq!(
            left_out_line(2, Some(2), Some(0)),
            format!(
                "2 folders in the list of what scans leave out: none left out of every scan \
                 through the service at this moment, 2 not (not there, or not the folder that \
                 was named). {LISTS_THEM}"
            )
        );
        assert_eq!(
            left_out_line(2, Some(0), Some(2)),
            format!(
                "2 folders in the list of what scans leave out: 2 left out of every scan \
                 through the service at this moment; others than administrators can write into \
                 2 of the 2. {LISTS_THEM}"
            )
        );
        // Numbers that no service gives are not taken apart: more that
        // rest than there are, and more that are open than are left
        // out.
        assert_eq!(
            left_out_line(2, Some(5), Some(9)),
            left_out_line(2, Some(2), Some(0))
        );
        assert_eq!(
            left_out_line(2, Some(1), Some(9)),
            format!(
                "2 folders in the list of what scans leave out: 1 left out of every scan \
                 through the service at this moment, 1 not (not there, or not the folder that \
                 was named); others than administrators can write into 1 of the 1. {LISTS_THEM}"
            )
        );
    }

    #[test]
    fn a_scan_says_what_it_did_not_leave_out_and_what_was_taken_out_of_the_list() {
        const POINTER: &str = "`warden service exclusions` shows the list, and `warden service \
                               changes` what was taken out of it, to an administrator.";
        assert_eq!(list_note(0, 0), None);
        // A folder that rests and stays: a drive that is away.
        assert_eq!(
            list_note(1, 0).unwrap(),
            format!(
                "1 folder of the list of what scans leave out was not left out by this scan: it \
                 was not there, was not the folder that was named, or could not be looked at. \
                 {POINTER}"
            )
        );
        // One that was gone when the scan started, and was taken out.
        assert_eq!(
            list_note(1, 1).unwrap(),
            format!(
                "1 folder of the list of what scans leave out was not left out by this scan: it \
                 was not there, was not the folder that was named, or could not be looked at. \
                 The service has taken 1 folder out of that list: the folder that was named is \
                 gone, or something else is at its place. Name the folder again if it is to be \
                 left out. {POINTER}"
            )
        );
        // Several, and not all of them taken out.
        assert_eq!(
            list_note(2000, 3).unwrap(),
            format!(
                "2,000 folders of the list of what scans leave out were not left out by this \
                 scan: they were not there, were not the folders that were named, or could not \
                 be looked at. The service has taken 3 folders out of that list: the folders \
                 that were named are gone, or something else is at their places. Name them \
                 again if they are to be left out. {POINTER}"
            )
        );
        // One that was left out by this scan and was gone when it
        // ended.
        assert_eq!(
            list_note(0, 1).unwrap(),
            format!(
                "The service has taken 1 folder out of the list of what scans leave out: the \
                 folder that was named is gone, or something else is at its place. Name the \
                 folder again if it is to be left out. {POINTER}"
            )
        );
    }

    /// How the scans of a schedule have gone, in the words of each
    /// case. A night that went well is one sentence; whatever else
    /// happened is said, and with it when a scan last scanned all that
    /// the schedule names.
    #[test]
    fn how_the_scans_of_a_schedule_have_gone_is_said_case_by_case() {
        use warden_ipc::LastRun;

        let runs = |last: Option<LastRun>, running: bool, all: Option<&str>| Runs {
            served: "2026-12-24 03:00".to_owned(),
            running,
            last,
            all_scanned: all.map(str::to_owned),
            rests_until: None,
        };
        let ended = |how: Option<RunEnd>, not_scanned: u64, nothing_scanned: bool| LastRun {
            started: "T1".to_owned(),
            ended: Some("T2".to_owned()),
            how,
            not_scanned,
            nothing_scanned,
        };
        assert_eq!(
            runs_in_words(&runs(None, false, None)),
            ["No scan of it has run yet."]
        );
        // It went well: when all was scanned is what the sentence says.
        assert_eq!(
            runs_in_words(&runs(
                Some(ended(Some(RunEnd::Finished), 0, false)),
                false,
                Some("T2")
            )),
            ["Its last scan started T1 and ran to its end, T2."]
        );
        // Every other end, each with when all was last scanned.
        for (how, said) in [
            (RunEnd::Failed, "Its last scan started T1 and failed, T2."),
            (
                RunEnd::Stopped,
                "Its last scan started T1 and was stopped by an administrator, T2.",
            ),
            (
                RunEnd::GivenUp,
                "Its last scan started T1 and was given up as a scan that did not move, T2.",
            ),
            (
                RunEnd::WithTheService,
                "Its last scan started T1 and was stopped with the service, T2.",
            ),
            (
                RunEnd::Other,
                "Its last scan started T1 and ended T2, in a way that this program does not \
                 know.",
            ),
        ] {
            assert_eq!(
                runs_in_words(&runs(Some(ended(Some(how), 0, false)), false, Some("T0"))),
                [said, "A scan last scanned all that the schedule names T0."],
                "{how:?}"
            );
        }
        // It ran to its end and did not scan all.
        assert_eq!(
            runs_in_words(&runs(
                Some(ended(Some(RunEnd::Finished), 1, false)),
                false,
                None
            )),
            [
                "Its last scan started T1 and ran to its end, T2.",
                "That scan did not scan 1 place that the schedule names.",
                "No scan has scanned all that the schedule names yet.",
            ]
        );
        assert_eq!(
            runs_in_words(&runs(
                Some(ended(Some(RunEnd::Finished), 3, true)),
                false,
                Some("T0")
            )),
            [
                "Its last scan started T1 and ran to its end, T2.",
                "That scan scanned nothing.",
                "That scan did not scan 3 places that the schedule names.",
                "A scan last scanned all that the schedule names T0.",
            ]
        );
        // One that runs, and one under which the service ended.
        let no_end = LastRun {
            ended: None,
            ..ended(None, 0, false)
        };
        assert_eq!(
            runs_in_words(&runs(Some(no_end.clone()), true, Some("T0"))),
            [
                "A scan of it has been running since T1.",
                "A scan last scanned all that the schedule names T0.",
            ]
        );
        assert_eq!(
            runs_in_words(&runs(Some(no_end.clone()), false, None)),
            [
                "Its last scan started T1 and has no end: the service ended while it ran.",
                "No scan has scanned all that the schedule names yet.",
            ]
        );
        // A schedule that rests says so, and until when, in the
        // service's own words made safe to print.
        let rests = Runs {
            rests_until: Some("T9\u{1b}[2J".to_owned()),
            ..runs(Some(no_end), false, Some("T0"))
        };
        let said = runs_in_words(&rests);
        assert_eq!(said.len(), 3, "{said:?}");
        assert_eq!(
            said[0],
            "Its last scan started T1 and has no end: the service ended while it ran."
        );
        assert!(
            said[1].starts_with("The schedule rests until T9")
                && said[1].ends_with(
                    ": the service ended under two of its scans in a row. It has one scan \
                     after that."
                )
                && !said[1].contains('\u{1b}'),
            "{said:?}"
        );
        assert_eq!(
            said[2],
            "A scan last scanned all that the schedule names T0."
        );
    }

    #[test]
    fn what_a_scan_passed_over_is_a_line_for_each_kind() {
        let kind = |why: &str, folders: bool, count: u64, paths: &[&str]| PassedOver {
            why: why.to_owned(),
            folders,
            count,
            paths: paths.iter().map(|&path| path.to_owned()).collect(),
        };
        for (kind, said) in [
            (
                kind("too_deep", true, 1, &["D:\\a"]),
                "1 folder that lay too deep: D:\\a",
            ),
            (
                kind("too_deep", true, 2, &["D:\\a", "D:\\b"]),
                "2 folders that lay too deep, the first: D:\\a, D:\\b",
            ),
            (
                kind("held_back", false, 1, &[]),
                "1 file that another program held back",
            ),
            (
                kind("held_back", false, 1_234, &["D:\\a"]),
                "1,234 files that another program held back, the first: D:\\a",
            ),
            (
                kind("in_use", true, 1, &[]),
                "1 folder that another program held",
            ),
            (
                kind("in_use", true, 2, &[]),
                "2 folders that another program held",
            ),
            (kind("in_use", false, 1, &[]), "1 file that is in use"),
            (kind("in_use", false, 2, &[]), "2 files that are in use"),
            (
                kind("cloud_placeholder", true, 1, &[]),
                "1 folder that is not on this disk",
            ),
            (
                kind("cloud_placeholder", true, 2, &[]),
                "2 folders that are not on this disk",
            ),
            (
                kind("too_large_to_read", false, 1, &["D:\\image.vhdx"]),
                "1 file that is larger than a scan reads: D:\\image.vhdx",
            ),
            (
                kind("too_large_to_read", false, 2, &[]),
                "2 files that are larger than a scan reads",
            ),
            // A kind that this program does not know keeps its word.
            (
                kind("of_a_later_kind", true, 1, &[]),
                "1 folder (of_a_later_kind)",
            ),
            (
                kind("of_a_later_kind", false, 2, &[]),
                "2 files (of_a_later_kind)",
            ),
        ] {
            assert_eq!(passed_over_line(&kind), said);
        }
    }

    /// A scan that has no user and whose start line is not there is
    /// shown as the service's own, and not as a scan of a user without
    /// a name.
    #[test]
    fn a_scan_that_nobody_asked_for_is_shown_as_the_services_own() {
        let scan = PastScan {
            scan: "run-3".to_owned(),
            started: String::new(),
            ended: "2026-12-24".to_owned(),
            who: String::new(),
            administrator: true,
            ending: Ending::Finished,
            start: None,
            end: None,
        };
        let lines = scan_lines(&scan, true);
        assert_eq!(lines[1], "    by the service itself; scan run-3");
        // To a caller who is shown its own scans, nobody is named.
        assert!(
            !scan_lines(&scan, false)
                .iter()
                .any(|line| line.contains("by "))
        );
    }

    #[test]
    fn a_terminal_that_takes_nothing_does_not_stop_the_reading() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Whoever writes to the terminal is held up at its first word,
        // as by a console in which text is selected, until the reading
        // is through with everything the service had to say.
        let read_is_done = &AtomicBool::new(false);
        let (open, gate) = mpsc::channel::<()>();
        let shown = &std::sync::Mutex::new(Vec::new());
        let held_up = &std::sync::Mutex::new(None);
        let read = with_a_voice(
            // The gate goes with whoever waits at it.
            move |what| {
                if held_up.lock().unwrap().is_none() {
                    let _ = gate.recv_timeout(Duration::from_secs(30));
                    *held_up.lock().unwrap() = Some(read_is_done.load(Ordering::SeqCst));
                }
                if let Say::Numbers(numbers) = what {
                    shown.lock().unwrap().push(numbers.files_scanned);
                }
            },
            |voice| {
                let mut read = 0_u64;
                for files_scanned in 0..5_000 {
                    say(
                        voice,
                        Say::Numbers(Progress {
                            files_scanned,
                            bytes_scanned: 0,
                            files_skipped: 0,
                            detections: 0,
                            elapsed: Duration::ZERO,
                        }),
                    );
                    read += 1;
                }
                read_is_done.store(true, Ordering::SeqCst);
                open.send(()).unwrap();
                read
            },
        );
        // Everything was read while nothing could be written, and all
        // of it was written afterwards, in its order.
        assert_eq!(read, 5_000);
        assert_eq!(*held_up.lock().unwrap(), Some(true));
        assert_eq!(*shown.lock().unwrap(), (0..5_000).collect::<Vec<u64>>());
    }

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
