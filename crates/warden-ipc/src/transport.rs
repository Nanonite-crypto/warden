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
//! unless the caller forbids it when it connects. A caller cannot know in
//! advance that the program at the other end is the service: whoever
//! takes the pipe's name first serves it. So [`Endpoint::connect`] lets
//! the other end see who is calling and nothing more.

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

    /// Connects to the service that listens here.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::NotFound`] or
    /// [`io::ErrorKind::ConnectionRefused`] if nothing listens here, and
    /// whatever else the system says.
    pub fn connect(&self) -> io::Result<Stream> {
        #[cfg(windows)]
        {
            windows::connect(&self.pipe).map(Stream)
        }
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(&self.socket).map(Stream)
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
    /// Windows' error number for "all instances of the pipe are busy".
    const ERROR_PIPE_BUSY: i32 = 231;
    /// How long a caller waits for a pipe whose instances are all taken.
    const BUSY_PATIENCE: Duration = Duration::from_secs(5);

    /// Opens the client's end of a pipe.
    ///
    /// A pipe has as many ends for callers as its server has made, and
    /// between two of them there is a moment when all are taken. Windows
    /// says "busy" then, and that is waited out for a few seconds.
    pub(super) fn connect(pipe: &str) -> io::Result<File> {
        let started = Instant::now();
        loop {
            let opened = OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_IDENTIFICATION)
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
