//! Where the service listens, and the connection to it.
//!
//! On Windows the service is reached through a named pipe, elsewhere
//! through a Unix socket. An [`Endpoint`] is the address of either, and
//! [`Endpoint::connect`] gives a caller its [`Stream`]. The listening side
//! is the service's own and lives with it.
//!
//! # A name on Windows, a path elsewhere
//!
//! A pipe is named, and a name is all that is taken for one: letters,
//! digits, `.`, `_` and `-`. So what a user types can never turn into the
//! address of a pipe on another computer. A Unix socket is a file, and it
//! is addressed by its path.
//!
//! # What the other end may do with a caller
//!
//! A program that serves a pipe can ask Windows to act as its caller,
//! unless the caller forbids it when it opens the pipe. A caller cannot
//! see the program at the other end: whoever takes the pipe's name
//! first serves it.
//!
//! The installed service runs as the system and scans with its callers'
//! rights, so it has to be let. Nothing else has to be. And a pipe that
//! is opened so that the other end may act for the caller hands the
//! caller over at that moment, written to or not. So the question who
//! serves the pipe has to be settled before the opening, and
//! [`Endpoint::connect`] settles it from two things that a program
//! without an administrator's rights cannot make up:
//!
//! - **Where the pipe is.** Windows keeps a part of its pipe names for
//!   administrators and the system: under
//!   `\\.\pipe\ProtectedPrefix\Administrators\` nobody else can
//!   create a pipe, whatever name it asks for. The installed service's
//!   pipe is there (`Endpoint::protected`).
//! - **Whose the pipe is.** A pipe that the system owns was made with
//!   the system's rights or an administrator's.
//!
//! A pipe that is not in the protected part is opened in the way that
//! lets the other end see who is calling and nothing more, and that is
//! the connection. A service in a terminal is such a pipe: somebody's
//! own program, which is told who calls, and no more.
//!
//! A pipe in the protected part is the installed service's or it is
//! nothing, and connecting to it is done in two looks:
//!
//! 1. The pipe is opened in that same way, and its owner is read. If it
//!    is not the system's, connecting fails, and not a word was said:
//!    whatever answers there is not Warden's service, and what it would
//!    say is not to be printed as if it were.
//! 2. The pipe is opened again, this time letting the other end act as
//!    the caller, and the owner is read once more, on the connection
//!    that is about to be used. A pipe that is somebody else's by then
//!    gets no word either.
//!
//! Two cases are left as they are, on purpose. A program with an
//! administrator's rights could serve a pipe in the protected part and
//! write the system in as its owner; such a program can do what it
//! likes on the computer without anybody's pipe, so nothing is handed
//! to it that it did not have. And a program with more rights than a
//! user could be talked into opening the service's pipe itself, as the
//! file for its output perhaps. It is then the caller, rightly: what it
//! writes there is its own doing, it would have to write the service's
//! protocol, and whoever talked it into this does not see the answer.
//!
//! # Two wrong turns on the way here
//!
//! The first version of the second look rested on a sentence in
//! Windows' documentation: a program cannot act as a pipe's caller
//! before it has read from the pipe. If that held, a caller could open
//! any pipe in the lending way, look, and leave without a word, and
//! nothing would be lost. A test on Windows showed the service's own
//! listener naming a caller that had said nothing.
//!
//! The sentence is about a second way to open a pipe, in which Windows
//! takes the caller's identity along with each message. The second
//! version opened the pipe that way. A review then pointed at what the
//! second way does to the question who is calling: the caller becomes
//! whoever wrote the message that was read last. A program can be
//! handed a connection that somebody else made, and its writing there
//! would make it the caller.
//!
//! So the pipe is opened the plain way after all: the caller is whoever
//! opened it, for good. What keeps the opening from handing anything to
//! a stranger is where the pipe is and whose it is, as above. The
//! service, for its part, takes callers of the plain kind only.

use std::fmt;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::path::{Path, PathBuf};

/// Longest name of a pipe that is taken for an endpoint.
#[cfg(any(windows, test))]
const MAX_NAME_CHARS: usize = 128;

/// The name of the pipe when the service runs in a terminal and none is
/// given.
#[cfg(windows)]
const CONSOLE_PIPE: &str = "warden-console";

/// The system, as Windows writes it where it names the owner of
/// something.
#[cfg(windows)]
pub const SYSTEM: &str = "S-1-5-18";

/// Where Warden's pipes are that only an administrator or the system
/// can create: the part of the pipe names that Windows keeps for them,
/// and in it a folder of Warden's own.
#[cfg(windows)]
const PROTECTED: &str = r"\\.\pipe\ProtectedPrefix\Administrators\Warden\";

/// The name of the installed service's pipe, inside that folder.
#[cfg(windows)]
const INSTALLED_PIPE: &str = "service";

/// The file name of the socket when the service runs in a terminal and
/// none is given, inside the folder that the system keeps for the user's
/// running programs.
#[cfg(unix)]
const CONSOLE_SOCKET: &str = "warden-console.sock";

/// Why text is not the address of an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// The name of a pipe has a character that names of endpoints do not
    /// have, is empty, or is too long.
    #[error(
        "{0:?} is not the name of an endpoint: a name has up to 128 letters, digits, '.', '_' and '-'"
    )]
    BadName(String),
    /// The path of a socket is empty or cannot be made a full path.
    #[error("{0:?} is not the path of a socket")]
    BadPath(String),
    /// No endpoint was named, and this system has no place that only the
    /// user can write to where one would be by default.
    #[error(
        "no endpoint was named, and XDG_RUNTIME_DIR does not name a folder to keep a socket in: name one with --endpoint"
    )]
    NoDefault,
}

/// Where a service listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    #[cfg(windows)]
    pipe: String,
    #[cfg(unix)]
    socket: PathBuf,
}

/// Whether `name` can be the name of a pipe.
#[cfg(any(windows, test))]
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

impl Endpoint {
    /// The endpoint that `text` names: the name of a pipe on Windows, the
    /// path of a socket elsewhere.
    ///
    /// # Errors
    ///
    /// If `text` is not such a name or path.
    pub fn new(text: &str) -> Result<Self, EndpointError> {
        #[cfg(windows)]
        {
            if !is_name(text) {
                return Err(EndpointError::BadName(text.to_owned()));
            }
            Ok(Self {
                pipe: format!(r"\\.\pipe\{text}"),
            })
        }
        #[cfg(unix)]
        {
            if text.is_empty() {
                return Err(EndpointError::BadPath(text.to_owned()));
            }
            // A full path: the service and its callers are started in
            // different folders.
            let socket =
                std::path::absolute(text).map_err(|_| EndpointError::BadPath(text.to_owned()))?;
            Ok(Self { socket })
        }
    }

    /// Where a service that runs in a terminal listens when it is told
    /// nothing else, and where its callers look for it.
    ///
    /// # Errors
    ///
    /// On systems other than Windows, if the environment does not name
    /// the folder for the user's running programs. A socket in a folder
    /// that others can write to could be somebody else's.
    pub fn console() -> Result<Self, EndpointError> {
        #[cfg(windows)]
        {
            Self::new(CONSOLE_PIPE)
        }
        #[cfg(unix)]
        {
            let folder = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|folder| !folder.is_empty())
                .map(PathBuf::from)
                .filter(|folder| folder.is_absolute())
                .ok_or(EndpointError::NoDefault)?;
            Ok(Self {
                socket: folder.join(CONSOLE_SOCKET),
            })
        }
    }

    /// Where the service listens that is installed for all users of a
    /// computer: a fixed name in the part of the pipe names that
    /// Windows keeps for administrators and the system. Only Windows
    /// has an installed service.
    #[cfg(windows)]
    #[must_use]
    pub fn installed() -> Self {
        Self {
            pipe: format!("{PROTECTED}{INSTALLED_PIPE}"),
        }
    }

    /// Connects to the service that listens here.
    ///
    /// On Windows the other end may act as the caller if the pipe is in
    /// the part of the pipe names that Windows keeps for administrators
    /// and the system, and the system owns it. Otherwise it may only see
    /// who is calling: see the [module](self).
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::NotFound`] or
    /// [`io::ErrorKind::ConnectionRefused`] if nothing listens here, and
    /// whatever else the system says.
    pub fn connect(&self) -> io::Result<Stream> {
        #[cfg(windows)]
        {
            // Behind a name that users cannot take, the system's pipe
            // or none. Anywhere else, a pipe that is told who calls and
            // no more.
            if self.is_protected() {
                windows::connect(&self.pipe, Some(SYSTEM)).map(Stream)
            } else {
                windows::connect(&self.pipe, None).map(Stream)
            }
        }
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(&self.socket).map(Stream)
        }
    }

    /// [`connect`](Self::connect) for the tests of the service: the
    /// pipe has to belong to `owner`, written as Windows writes a user
    /// or a group, wherever the pipe is, and the other end may then act
    /// as the caller.
    ///
    /// The tests cannot run the service as the system, and on a
    /// developer's machine they cannot create a pipe in the protected
    /// part either, and they have to see the service act for a caller
    /// all the same. No program of Warden's has this function: it is
    /// there only in a build of the tests. Whom a caller trusts is not
    /// something that an option, a file or the environment can say.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect), and if the pipe is not `owner`'s.
    #[cfg(all(windows, feature = "test-trust"))]
    pub fn connect_trusting(&self, owner: &str) -> io::Result<Stream> {
        windows::connect(&self.pipe, Some(owner)).map(Stream)
    }

    /// The endpoint with this name in the part of the pipe names that
    /// Windows keeps for administrators and the system. A program
    /// without those rights cannot listen there, so it cannot take the
    /// name while the service is not running.
    ///
    /// # Errors
    ///
    /// If `name` is not the name of an endpoint.
    #[cfg(windows)]
    pub fn protected(name: &str) -> Result<Self, EndpointError> {
        if !is_name(name) {
            return Err(EndpointError::BadName(name.to_owned()));
        }
        Ok(Self {
            pipe: format!("{PROTECTED}{name}"),
        })
    }

    /// Whether this endpoint is in that part.
    #[cfg(windows)]
    #[must_use]
    pub fn is_protected(&self) -> bool {
        self.pipe.starts_with(PROTECTED)
    }

    /// Connects and leaves again without a word, in the way that gives
    /// nothing away. That is how a service that waits for a caller is
    /// made to look up.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect).
    pub fn knock(&self) -> io::Result<()> {
        #[cfg(windows)]
        {
            windows::knock(&self.pipe)
        }
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(&self.socket).map(drop)
        }
    }

    /// The full name of the pipe, as Windows wants it.
    #[cfg(windows)]
    #[must_use]
    pub fn pipe(&self) -> &str {
        &self.pipe
    }

    /// The path of the socket.
    #[cfg(unix)]
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(windows)]
        {
            f.write_str(&self.pipe)
        }
        #[cfg(unix)]
        {
            write!(f, "{}", self.socket.display())
        }
    }
}

/// Whether an error of [`Endpoint::connect`] means that nothing listens
/// at the endpoint, as opposed to something being wrong with what does.
#[must_use]
pub fn nobody_listens(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

/// A connection between the service and one caller, from either side.
#[derive(Debug)]
pub struct Stream(Inner);

#[cfg(windows)]
type Inner = std::fs::File;
#[cfg(unix)]
type Inner = std::os::unix::net::UnixStream;

impl From<Inner> for Stream {
    /// A connection that was opened some other way. On Windows that is
    /// the handle of a pipe, as a file.
    fn from(inner: Inner) -> Self {
        Self(inner)
    }
}

#[cfg(windows)]
impl Stream {
    /// Who owns the pipe that this is a connection to, in the form that
    /// Windows writes a user or a group in: `S-1-5-18` is the system,
    /// `S-1-5-32-544` the administrators of the computer.
    ///
    /// Whoever takes a pipe's name first serves it, and a caller cannot
    /// see the program at the other end. It can see who owns the pipe,
    /// and that says with whose rights the pipe was made.
    ///
    /// # Errors
    ///
    /// If Windows does not say: the pipe's access rights have to let the
    /// caller read them.
    pub fn owner(&self) -> io::Result<String> {
        crate::pipe::owner(&self.0)
    }
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(windows)]
mod windows {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};

    /// "The other end may find out who the caller is, and may not act as
    /// the caller": `SECURITY_IDENTIFICATION` of the Windows API.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    /// "The other end may act as the caller, on this computer":
    /// `SECURITY_IMPERSONATION` of the Windows API. Without the flag
    /// that would have Windows take the caller's identity along with
    /// each message: the caller is whoever opens the pipe, from the
    /// opening on.
    const SECURITY_IMPERSONATION: u32 = 0x0002_0000;
    /// Windows' error number for "all instances of the pipe are busy".
    const ERROR_PIPE_BUSY: i32 = 231;
    /// How long a caller waits for a pipe whose instances are all taken.
    const BUSY_PATIENCE: Duration = Duration::from_secs(5);

    /// What a caller asks of the pipe, right by right: to read from it
    /// (`FILE_READ_DATA`), to write to it (`FILE_WRITE_DATA`), and to
    /// read who owns it (`READ_CONTROL`).
    ///
    /// Not the usual "read and write". For a pipe, Windows keeps the
    /// right to add an instance, which is the right to serve the pipe,
    /// in the same bit as the right to append to a file, and "write"
    /// asks for that bit too. The installed service gives its callers
    /// every right they need and not that one, so a caller that asked
    /// for "write" would be turned away.
    const ACCESS: u32 = 0x0001 | 0x0002 | 0x0002_0000;

    /// Opens the client's end of a pipe, with what the other end may do
    /// with the caller.
    ///
    /// A pipe has as many ends for callers as its server has made, and
    /// between two of them there is a moment when all are taken. Windows
    /// says "busy" then, and that is waited out for a few seconds.
    fn open(pipe: &str, other_end_may: u32) -> io::Result<File> {
        let started = Instant::now();
        loop {
            let opened = OpenOptions::new()
                .access_mode(ACCESS)
                .security_qos_flags(other_end_may)
                .open(pipe);
            match opened {
                Err(error)
                    if error.raw_os_error() == Some(ERROR_PIPE_BUSY)
                        && started.elapsed() < BUSY_PATIENCE =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => return other,
            }
        }
    }

    /// Connects to a pipe and leaves again.
    pub(super) fn knock(pipe: &str) -> io::Result<()> {
        open(pipe, SECURITY_IDENTIFICATION).map(drop)
    }

    /// Connects to a pipe. Without `trusted`, the other end may see who
    /// is calling, and that is all. With it, the pipe has to belong to
    /// `trusted`, and the other end may then act as the caller: see the
    /// top of this file for the two looks.
    pub(super) fn connect(pipe: &str, trusted: Option<&str>) -> io::Result<File> {
        let looked_at = open(pipe, SECURITY_IDENTIFICATION)?;
        let Some(trusted) = trusted else {
            return Ok(looked_at);
        };
        // Somebody else's pipe, or one that does not say whose it is,
        // gets no word: not at this level, and not at the next.
        belongs_to(&looked_at, pipe, trusted)?;
        // The first connection is given up before the second is made: a
        // service has only so many places.
        drop(looked_at);
        let lent = open(pipe, SECURITY_IMPERSONATION)?;
        // Closed without a word if this fails. That takes nothing back:
        // whoever serves the pipe now had this caller from the moment
        // of the opening. It keeps the caller from talking to a
        // stranger, and is the second of two checks, not the one that
        // the opening rests on.
        belongs_to(&lent, pipe, trusted)?;
        Ok(lent)
    }

    /// Whether the pipe behind `connection` belongs to `trusted`, as an
    /// error that says whose it is if it does not.
    fn belongs_to(connection: &File, pipe: &str, trusted: &str) -> io::Result<()> {
        match crate::pipe::owner(connection) {
            Ok(owner) if owner == trusted => Ok(()),
            Ok(owner) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the pipe {pipe} belongs to {owner} and not to {trusted}, so whatever \
                     answers there is not the service that was asked for; nothing was said \
                     to it"
                ),
            )),
            Err(error) => Err(io::Error::new(
                error.kind(),
                format!(
                    "who owns the pipe {pipe} could not be read, so nothing was said to it: \
                     {error}"
                ),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_letters_digits_and_three_marks() {
        for name in ["warden", "warden-console", "a.b_c-1", "X"] {
            assert!(is_name(name), "{name:?}");
        }
        let long = "a".repeat(MAX_NAME_CHARS + 1);
        for name in [
            "",
            "two words",
            r"\\server\pipe\x",
            r"..\x",
            "a/b",
            "a\\b",
            "naïve",
            "a\0b",
            long.as_str(),
        ] {
            assert!(!is_name(name), "{name:?}");
        }
        assert!(is_name(&"a".repeat(MAX_NAME_CHARS)));
    }

    #[cfg(windows)]
    #[test]
    fn a_name_becomes_a_pipe_of_this_computer() {
        let endpoint = Endpoint::new("warden-test").unwrap();
        assert_eq!(endpoint.pipe(), r"\\.\pipe\warden-test");
        assert_eq!(endpoint.to_string(), r"\\.\pipe\warden-test");
        assert_eq!(
            Endpoint::new(r"\\other\pipe\warden"),
            Err(EndpointError::BadName(r"\\other\pipe\warden".to_owned()))
        );
        assert_eq!(
            Endpoint::console().unwrap().pipe(),
            r"\\.\pipe\warden-console"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_pipe_that_nobody_serves_is_nobody_listening() {
        let endpoint = Endpoint::new("warden-test-nobody-serves-this").unwrap();
        let error = endpoint.connect().unwrap_err();
        assert!(nobody_listens(&error), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_path_is_made_a_full_path() {
        let endpoint = Endpoint::new("some/where.sock").unwrap();
        assert!(endpoint.socket().is_absolute());
        assert!(endpoint.socket().ends_with("some/where.sock"));
        assert_eq!(
            Endpoint::new(""),
            Err(EndpointError::BadPath(String::new()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_that_is_not_there_is_nobody_listening() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = Endpoint::new(dir.path().join("none.sock").to_str().unwrap()).unwrap();
        let error = endpoint.connect().unwrap_err();
        assert!(nobody_listens(&error), "{error}");
    }
}
