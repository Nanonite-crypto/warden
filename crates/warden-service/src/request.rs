//! What a caller may ask to have scanned.
//!
//! A request names files and folders as text, and the text is a
//! stranger's. Before the service does anything with it, each path has to
//! be one that means the same in the service as it meant to the caller,
//! and one on this computer.
//!
//! - **A full path.** The service was started in another folder than its
//!   caller, so "this folder" would be a different one.
//! - **No `..`.** A path says where it leads without going back up. What
//!   the service later compares against a path, an exclusion for one, is
//!   then compared against where the path really goes. Where `..` leads
//!   depends on links along the way, so it cannot be worked out from the
//!   text, and such a path is turned down. A `.` leads nowhere and is
//!   dropped, with doubled separators.
//! - **On Windows, a path on a drive of this computer.** `C:\Users\me`,
//!   and not a share on another computer, a device or a pipe, in any of
//!   the ways Windows has for writing those. A service that opens
//!   `\\somewhere\share` on request has been made to log on to a computer
//!   of the caller's choosing.
//! - **On Windows, a path that Windows reads as it is written.** Windows
//!   drops a dot or a space at the end of a name, takes `NUL` or `COM1`
//!   for a device in whatever folder it is said to be, and reads a colon
//!   as the start of a stream's name. A path with any of these is opened
//!   as something else than it says.
//!
//! A path that passes is not thereby one the caller may read. That is
//! decided where the file is opened.

use std::path::{Component, Path, PathBuf};

/// Most paths in one request.
pub const MAX_ROOTS: usize = 64;

/// Most bytes of all the paths of one request together.
///
/// A report names the paths it scanned, and that part of it has to fit a
/// frame however the text is escaped.
pub const MAX_ROOT_BYTES: usize = 64 * 1024;

/// How much of a path that is turned down is shown in the answer.
const SHOWN_CHARS: usize = 200;

/// Checks the paths of a scan request and returns them as paths.
///
/// # Errors
///
/// What is wrong with the request, as a sentence for the caller.
pub fn roots(roots: &[String]) -> Result<Vec<PathBuf>, String> {
    if roots.is_empty() {
        return Err("nothing to scan: the request names no path".to_owned());
    }
    if roots.len() > MAX_ROOTS {
        return Err(format!(
            "the request names {} paths, and one request takes {MAX_ROOTS}",
            roots.len()
        ));
    }
    let bytes: usize = roots.iter().map(String::len).sum();
    if bytes > MAX_ROOT_BYTES {
        return Err(format!(
            "the paths of the request are {bytes} bytes long together, and one request takes {MAX_ROOT_BYTES}"
        ));
    }
    roots.iter().map(|root| path(root)).collect()
}

/// Checks one path.
fn path(text: &str) -> Result<PathBuf, String> {
    let refuse = |why: &str| {
        Err(format!(
            "{} cannot be scanned through the service: {why}",
            shown(text)
        ))
    };
    if text.is_empty() {
        return Err("a path of the request is empty".to_owned());
    }
    if text.contains('\0') {
        return refuse("a path has no NUL in it");
    }
    let path = Path::new(text);
    if !on_this_computer(path) {
        return refuse(if cfg!(windows) {
            "it is not a full path on a drive of this computer, such as C:\\Users\\me"
        } else {
            "it is not a full path"
        });
    }
    if path.components().any(|part| part == Component::ParentDir) {
        return refuse("a path to the service has no '..' in it");
    }
    #[cfg(windows)]
    if let Some(why) = read_as_something_else(path) {
        return refuse(why);
    }
    // Put together again from its parts: without a '.' along the way, and
    // with one separator where the text had several.
    Ok(path.components().collect())
}

/// Why Windows would open something else than this path says, if it
/// would.
#[cfg(any(windows, test))]
fn read_as_something_else(path: &Path) -> Option<&'static str> {
    for part in path.components() {
        let Component::Normal(name) = part else {
            continue;
        };
        // The path was text when it came, so its parts are text.
        let name = name.to_string_lossy();
        if name.contains(':') {
            return Some(
                "a ':' after the drive names a stream of a file, and those are not scanned by name",
            );
        }
        if name.ends_with('.') || name.ends_with(' ') {
            return Some("Windows drops a dot or a space at the end of a name");
        }
        if is_device_name(&name) {
            return Some("one of its names is a device's to Windows, such as NUL or COM1");
        }
    }
    None
}

/// Whether Windows takes a file name for a device, whatever folder it is
/// said to be in: `NUL`, `con`, `COM1.txt`.
#[cfg(any(windows, test))]
fn is_device_name(name: &str) -> bool {
    // What counts is the name up to its first dot, without spaces at its
    // end, in either case.
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    // COM and LPT with one digit, also one of the three superscript
    // digits that Windows takes for it.
    let mut rest = None;
    for port in ["COM", "LPT"] {
        if let Some(found) = stem.strip_prefix(port) {
            rest = Some(found);
        }
    }
    let Some(rest) = rest else {
        return false;
    };
    let mut digits = rest.chars();
    matches!(
        (digits.next(), digits.next()),
        (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Whether a path is a full path to a place on this computer.
#[cfg(windows)]
fn on_this_computer(path: &Path) -> bool {
    use std::path::Prefix;

    let mut parts = path.components();
    // `C:` and then `\`: a drive, and from its top. Everything else that
    // Windows calls a full path starts with a prefix of another kind:
    // `\\server\share`, `\\.\device`, and the `\\?\` forms of all three.
    let drive = matches!(
        parts.next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    );
    drive && matches!(parts.next(), Some(Component::RootDir))
}

/// Whether a path is a full path to a place on this computer.
#[cfg(not(windows))]
fn on_this_computer(path: &Path) -> bool {
    path.is_absolute()
}

/// A path as it is shown in an answer: in quotes, without characters that
/// rewrite a terminal, and not at its full length if that is long.
fn shown(text: &str) -> String {
    format!("\"{}\"", warden_engine::text::printable(text, SHOWN_CHARS))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Result<Vec<PathBuf>, String> {
        roots(&[text.to_owned()])
    }

    #[cfg(windows)]
    const GOOD: &str = r"C:\Users\me\Downloads";
    #[cfg(not(windows))]
    const GOOD: &str = "/home/me/Downloads";

    #[test]
    fn a_full_path_is_taken_as_it_is() {
        assert_eq!(one(GOOD).unwrap(), [PathBuf::from(GOOD)]);
    }

    #[test]
    fn a_request_names_at_least_one_path_and_not_too_many() {
        assert!(roots(&[]).unwrap_err().contains("names no path"));
        let many = vec![GOOD.to_owned(); MAX_ROOTS];
        assert_eq!(roots(&many).unwrap().len(), MAX_ROOTS);
        let too_many = vec![GOOD.to_owned(); MAX_ROOTS + 1];
        assert!(roots(&too_many).unwrap_err().contains("65 paths"));
    }

    #[test]
    fn the_paths_of_a_request_have_a_length_together() {
        let long = format!("{GOOD}{}", "x".repeat(MAX_ROOT_BYTES / 2));
        let error = roots(&[long.clone(), long]).unwrap_err();
        assert!(error.contains("bytes long together"), "{error}");
        // The answer does not repeat them.
        assert!(error.len() < 200);
    }

    #[test]
    fn a_path_that_depends_on_where_one_stands_is_turned_down() {
        for text in ["", "Downloads", "./Downloads", "../x", "~/Downloads"] {
            assert!(one(text).is_err(), "{text:?} was taken");
        }
    }

    #[test]
    fn a_path_that_goes_back_up_is_turned_down() {
        #[cfg(windows)]
        let detours = [r"C:\Users\me\..\other", r"C:\..", r"C:\a\b\.."];
        #[cfg(not(windows))]
        let detours = ["/home/me/../other", "/..", "/a/b/.."];
        for text in detours {
            let error = one(text).unwrap_err();
            assert!(error.contains("no '..'"), "{text:?}: {error}");
        }
    }

    #[test]
    fn a_path_is_tidied_and_means_the_same() {
        #[cfg(windows)]
        let (untidy, tidy) = (r"c:/Users\.\me\\Downloads\", r"c:\Users\me\Downloads");
        #[cfg(not(windows))]
        let (untidy, tidy) = ("/home/./me//Downloads/", "/home/me/Downloads");
        assert_eq!(one(untidy).unwrap(), [PathBuf::from(tidy)]);
    }

    #[test]
    fn a_path_with_a_nul_is_turned_down() {
        let text = format!("{GOOD}\0.txt");
        assert!(one(&text).unwrap_err().contains("NUL"));
    }

    #[cfg(windows)]
    #[test]
    fn only_a_drive_of_this_computer_is_taken() {
        for text in [
            r"\\server\share\folder",
            r"\\?\C:\Users\me",
            r"\\?\UNC\server\share",
            r"\\.\pipe\warden",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"\Users\me",
            r"C:Users\me",
            "C:",
            "/Users/me",
        ] {
            let error = one(text).unwrap_err();
            assert!(
                error.contains("drive of this computer"),
                "{text:?}: {error}"
            );
        }
        for text in [r"C:\", r"D:\a", "c:/Users/me", r"C:\Users\me\file.txt"] {
            assert!(one(text).is_ok(), "{text:?} was turned down");
        }
    }

    #[test]
    fn names_that_windows_takes_for_devices_are_known() {
        for name in [
            "NUL",
            "nul",
            "Con",
            "PRN",
            "AUX",
            "COM1",
            "com9",
            "LPT0",
            "lpt3",
            "NUL.txt",
            "com1.tar.gz",
            "AUX ",
            "CONIN$",
            "conout$",
            "COM\u{b9}",
            "LPT\u{b3}",
        ] {
            assert!(is_device_name(name), "{name:?}");
        }
        for name in [
            "NULL", "CONSOLE", "COM", "COM10", "LPT", "LPT12", "COMA", "a.NUL", "xCON", "file.txt",
            "", "COM1x",
        ] {
            assert!(!is_device_name(name), "{name:?}");
        }
    }

    #[test]
    fn a_path_that_windows_reads_as_something_else_is_found() {
        for text in [
            "x/NUL",
            "x/com1.txt/y",
            "x/file.txt:stream",
            "x/name./y",
            "x/name /y",
            "x/y.",
        ] {
            assert!(
                read_as_something_else(Path::new(text)).is_some(),
                "{text:?} passed"
            );
        }
        for text in ["x/y/z.txt", "x/.hidden/y", "x/a b/c", "x/NULL/COM10"] {
            assert_eq!(read_as_something_else(Path::new(text)), None, "{text:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn such_a_path_is_turned_down() {
        for text in [
            r"C:\Users\me\NUL",
            r"C:\Users\me\file.txt:hidden",
            r"C:\Users\me\name.",
        ] {
            assert!(one(text).is_err(), "{text:?} was taken");
        }
    }

    #[test]
    fn what_is_turned_down_is_shown_short_and_without_control_characters() {
        let text = format!("relative\u{1b}[2J{}", "x".repeat(5_000));
        let error = one(&text).unwrap_err();
        assert!(!error.contains('\u{1b}'));
        assert!(error.len() < 1_000, "{} bytes", error.len());
    }
}
