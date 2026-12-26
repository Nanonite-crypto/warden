//! How Warden writes the path of a file so that it names that file and no
//! other.
//!
//! # The trouble
//!
//! Windows does not take a path as it is written. It drops a dot or a
//! space from the end of a name, and it takes `NUL`, `CON`, `COM1` and
//! their like for devices in whatever folder they are said to be. The file
//! system underneath does neither, so a program can make a file named
//! `setup.exe.` next to `setup.exe`, or one named `NUL`. A program that
//! then opens such a file by its path gets something else: the namesake
//! without the dot, nothing at all, or the device.
//!
//! For a scanner that is a hiding place, and for a quarantine it is worse:
//! asked to take `setup.exe.`, it takes `setup.exe`.
//!
//! # The two forms
//!
//! A path that begins with `\\?\` is taken as it is written. So Warden
//! keeps two forms of a path apart:
//!
//! - [`exact`] is the form to open a file by. On Windows it begins with
//!   `\\?\`. It is made from what a person wrote or a listing gave: made
//!   full, with `.` and `..` worked out and one `\` between names, and with
//!   every name left as it stands.
//! - [`shown`] is the form for people and reports: the ordinary one,
//!   `C:\Users\me\file.txt`, wherever that names the same file. Where it
//!   would not, the path stays in the `\\?\` form. A path in a report
//!   therefore always names its file, and [`exact`] of it is the path the
//!   file was opened by.
//!
//! On other systems a name is what it says. There [`exact`] makes a path
//! full and [`shown`] changes nothing.
//!
//! # What a path may be
//!
//! A file on a drive or on a share: `C:\...` and `\\server\share\...`, and
//! the `\\?\` forms of these two. Devices (`\\.\...`) and the other
//! `\\?\` forms, which name a volume or an object of the system directly,
//! are turned down: Warden compares paths, an exclusion against a file,
//! a file against what starts it, and a place that can be written in
//! many ways cannot be compared.

use std::borrow::Cow;
use std::io;
use std::path::{Path, PathBuf};

/// The path that names exactly what `path` says, in full: the form to
/// open a file by.
///
/// On Windows the result begins with `\\?\`. A path that is not full is
/// completed from the current folder, `.` and `..` are worked out from
/// the text of the path, and `/` separates names as `\` does. No name is
/// changed: a dot or a space at its end stays, and `NUL` is a file's name.
/// A path that begins with `\\?\` already is returned as it is.
///
/// On other systems this is [`std::path::absolute`].
///
/// # Errors
///
/// If the path is empty or has a NUL in it, if the current folder is
/// needed and cannot be had, and on Windows if the path names a device or
/// is neither on a drive nor on a share.
pub fn exact(path: &Path) -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let text: Vec<u16> = path.as_os_str().encode_wide().collect();
        let made = windows::exact(&text, &ThisProcess)?;
        Ok(PathBuf::from(OsString::from_wide(&made)))
    }
    #[cfg(not(windows))]
    {
        std::path::absolute(path)
    }
}

/// The path as it is written for people: without `\\?\` at its start
/// where the ordinary form names the same file.
///
/// A path with a name that Windows reads as something else stays as it
/// is, and so does every path that is not one that [`exact`] makes. On
/// other systems nothing is changed.
#[must_use]
pub fn shown(path: &Path) -> Cow<'_, Path> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let text: Vec<u16> = path.as_os_str().encode_wide().collect();
        match windows::shown(&text) {
            Some(ordinary) => Cow::Owned(PathBuf::from(OsString::from_wide(&ordinary))),
            None => Cow::Borrowed(path),
        }
    }
    #[cfg(not(windows))]
    {
        Cow::Borrowed(path)
    }
}

/// [`shown`] for a path that is owned, without a copy where nothing
/// changes.
#[must_use]
pub fn into_shown(path: PathBuf) -> PathBuf {
    match shown(&path) {
        Cow::Owned(ordinary) => ordinary,
        Cow::Borrowed(_) => path,
    }
}

/// Whether Windows opens a file of this name when it is given the name in
/// an ordinary path.
///
/// It does not if the name ends in a dot or a space, which Windows drops,
/// or if Windows takes it for a device: `NUL`, `con`, `COM1.txt`. The
/// answer is about Windows whatever system asks.
#[must_use]
pub fn windows_reads_as_written(name: &str) -> bool {
    let name: Vec<u16> = name.encode_utf16().collect();
    windows::reads_as_written(&name)
}

/// Whether a path is written in the `\\?\` form.
///
/// Such a path is shown in quotes where it is shown to people: what it
/// has at its end may be a space.
#[must_use]
pub fn is_literal(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().starts_with(br"\\?\")
}

/// The current folders of this process.
#[cfg(windows)]
struct ThisProcess;

#[cfg(windows)]
impl windows::Start for ThisProcess {
    fn current(&self) -> io::Result<Vec<u16>> {
        use std::os::windows::ffi::OsStrExt;

        Ok(std::env::current_dir()?.as_os_str().encode_wide().collect())
    }

    fn on_drive(&self, letter: u16) -> io::Result<Vec<u16>> {
        use std::os::windows::ffi::OsStrExt;

        // Windows keeps a current folder for every drive, and only
        // Windows knows it. Asked for the full form of "D:", it says
        // which folder that is.
        let drive = String::from_utf16_lossy(&[letter, u16::from(b':')]);
        Ok(std::path::absolute(drive)?
            .as_os_str()
            .encode_wide()
            .collect())
    }
}

/// The work on a path as Windows has it: a row of 16-bit units.
///
/// Nothing in here asks the system anything, so it is the same on every
/// system, and is tested on every system.
#[cfg_attr(not(windows), allow(dead_code))]
mod windows {
    use std::io;

    const BACKSLASH: u16 = b'\\' as u16;
    const SLASH: u16 = b'/' as u16;
    const COLON: u16 = b':' as u16;
    const DOT: u16 = b'.' as u16;
    const SPACE: u16 = b' ' as u16;
    const QUESTION: u16 = b'?' as u16;

    /// `\\?\`
    const LITERAL: [u16; 4] = [BACKSLASH, BACKSLASH, QUESTION, BACKSLASH];

    /// Where a path starts from that does not say so itself.
    pub(crate) trait Start {
        /// The current folder, as a full path.
        fn current(&self) -> io::Result<Vec<u16>>;
        /// The current folder on a drive, as a full path: what `D:name`
        /// starts from.
        fn on_drive(&self, letter: u16) -> io::Result<Vec<u16>>;
    }

    /// A path in the literal form, taken apart: what it is on, and the
    /// names from there.
    struct Taken {
        on: On,
        names: Vec<Vec<u16>>,
    }

    /// What a path is on.
    enum On {
        /// A drive, by its letter as it was written.
        Drive(u16),
        /// A share of a computer.
        Share { server: Vec<u16>, share: Vec<u16> },
    }

    impl Taken {
        /// The path in the literal form.
        fn literal(&self) -> Vec<u16> {
            let mut path = LITERAL.to_vec();
            match &self.on {
                On::Drive(letter) => path.extend([*letter, COLON]),
                On::Share { server, share } => {
                    path.extend("UNC".encode_utf16());
                    path.push(BACKSLASH);
                    path.extend(server);
                    path.push(BACKSLASH);
                    path.extend(share);
                }
            }
            self.names_onto(&mut path);
            path
        }

        /// The path in the ordinary form.
        fn ordinary(&self) -> Vec<u16> {
            let mut path = Vec::new();
            match &self.on {
                On::Drive(letter) => path.extend([*letter, COLON]),
                On::Share { server, share } => {
                    path.extend([BACKSLASH, BACKSLASH]);
                    path.extend(server);
                    path.push(BACKSLASH);
                    path.extend(share);
                }
            }
            self.names_onto(&mut path);
            path
        }

        /// The names, each after a `\`. The top itself is written with a
        /// `\` at its end.
        fn names_onto(&self, path: &mut Vec<u16>) {
            if self.names.is_empty() {
                path.push(BACKSLASH);
            }
            for name in &self.names {
                path.push(BACKSLASH);
                path.extend(name);
            }
        }

        /// Follows the rest of a path that is not in the literal form:
        /// `\` and `/` separate, `.` stays where it is, `..` goes one
        /// up and never above the top, and every other name is taken as
        /// it stands.
        fn follow(&mut self, rest: &[u16]) {
            for name in rest.split(|&unit| is_separator(unit)) {
                if name.is_empty() || name == [DOT] {
                    continue;
                }
                if name == [DOT, DOT] {
                    self.names.pop();
                    continue;
                }
                self.names.push(name.to_vec());
            }
        }
    }

    fn is_separator(unit: u16) -> bool {
        unit == BACKSLASH || unit == SLASH
    }

    fn is_letter(unit: u16) -> bool {
        u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_alphabetic())
    }

    fn refused(why: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, why)
    }

    /// Takes a path in the literal form apart. `None` if it is not one on
    /// a drive or a share, or is not in the literal form at all.
    fn take_literal(path: &[u16]) -> Option<Taken> {
        let rest = path.strip_prefix(&LITERAL)?;
        let (on, rest) = if rest.len() >= 2 && is_letter(rest[0]) && rest[1] == COLON {
            (On::Drive(rest[0]), &rest[2..])
        } else {
            let unc: Vec<u16> = "UNC".encode_utf16().collect();
            let after = rest.get(..3).filter(|start| {
                start
                    .iter()
                    .zip(&unc)
                    .all(|(&unit, &letter)| ascii_upper(unit) == letter)
            })?;
            let rest = rest[after.len()..].strip_prefix(&[BACKSLASH])?;
            let mut parts = rest.splitn(3, |&unit| unit == BACKSLASH);
            let server = parts.next().filter(|server| !server.is_empty())?;
            let share = parts.next().filter(|share| !share.is_empty())?;
            let used = server.len() + 1 + share.len();
            (
                On::Share {
                    server: server.to_vec(),
                    share: share.to_vec(),
                },
                &rest[used..],
            )
        };
        // What follows is a `\` and the names. One `\` at the very end
        // names the same place and is left out. A share may stand without
        // any; a drive without is not the top folder of the drive but
        // the drive itself, as a device.
        let names = match rest {
            [] if matches!(on, On::Share { .. }) => Vec::new(),
            [BACKSLASH] => Vec::new(),
            [BACKSLASH, names @ ..] => names
                .strip_suffix(&[BACKSLASH])
                .unwrap_or(names)
                .split(|&unit| unit == BACKSLASH)
                .map(<[u16]>::to_vec)
                .collect(),
            _ => return None,
        };
        Some(Taken { on, names })
    }

    /// A full path that is not in the literal form, taken apart. `None`
    /// if it is not full: it does not say which drive or share it is on,
    /// or not that it starts at the top of it.
    fn take_full(path: &[u16]) -> io::Result<Option<Taken>> {
        if path.len() >= 2 && is_separator(path[0]) && is_separator(path[1]) {
            let rest = &path[2..];
            let mut parts = rest.splitn(3, |&unit| is_separator(unit));
            let server = parts.next().unwrap_or_default();
            if server == [DOT] || server == [QUESTION] {
                return Err(refused(
                    "it names a device, and Warden takes files on a drive or a share",
                ));
            }
            let share = parts.next().unwrap_or_default();
            if server.is_empty() || share.is_empty() {
                return Err(refused(
                    "it names a computer and no share on it, or neither",
                ));
            }
            let mut taken = Taken {
                on: On::Share {
                    server: server.to_vec(),
                    share: share.to_vec(),
                },
                names: Vec::new(),
            };
            taken.follow(parts.next().unwrap_or_default());
            return Ok(Some(taken));
        }
        if path.len() >= 3 && is_letter(path[0]) && path[1] == COLON && is_separator(path[2]) {
            let mut taken = Taken {
                on: On::Drive(path[0]),
                names: Vec::new(),
            };
            taken.follow(&path[3..]);
            return Ok(Some(taken));
        }
        Ok(None)
    }

    /// A folder that a path starts from, taken apart. The system names it
    /// in full; if it does not, there is nothing to start from.
    fn take_start(folder: &[u16]) -> io::Result<Taken> {
        if let Some(taken) = take_literal(folder) {
            return Ok(taken);
        }
        take_full(folder)?.ok_or_else(|| {
            io::Error::other("the current folder is not a full path on a drive or a share")
        })
    }

    /// The path that names exactly what `path` says, in the literal form.
    pub(crate) fn exact(path: &[u16], start: &dyn Start) -> io::Result<Vec<u16>> {
        if path.is_empty() {
            return Err(refused("an empty path names nothing"));
        }
        if path.contains(&0) {
            return Err(refused("a path has no NUL in it"));
        }
        if path.starts_with(&LITERAL) {
            // Taken as it is written, which is what the form is for. Only
            // what it is on is looked at.
            return match take_literal(path) {
                Some(_) => Ok(path.to_vec()),
                None => Err(refused(
                    "of the paths that begin with \\\\?\\, Warden takes those on a drive or a share",
                )),
            };
        }
        if let Some(taken) = take_full(path)? {
            return Ok(taken.literal());
        }
        // Not a full path. Where it starts from is the system's to say.
        let mut taken;
        let rest;
        if path.len() >= 2 && is_letter(path[0]) && path[1] == COLON {
            // "D:name": from the current folder of that drive.
            taken = take_start(&start.on_drive(path[0])?)?;
            rest = &path[2..];
        } else if is_separator(path[0]) {
            // "\name": from the top of where the current folder is.
            taken = take_start(&start.current()?)?;
            taken.names.clear();
            rest = path;
        } else {
            taken = take_start(&start.current()?)?;
            rest = path;
        }
        taken.follow(rest);
        Ok(taken.literal())
    }

    /// The ordinary form of a path in the literal form, if that names the
    /// same file. `None` if the path is to stay as it is.
    pub(crate) fn shown(path: &[u16]) -> Option<Vec<u16>> {
        let taken = take_literal(path)?;
        taken
            .names
            .iter()
            .all(|name| reads_as_written(name))
            .then(|| taken.ordinary())
    }

    /// Whether Windows, given this name in an ordinary path, opens a file
    /// of this name.
    pub(crate) fn reads_as_written(name: &[u16]) -> bool {
        let Some(&last) = name.last() else {
            return false;
        };
        // Windows drops these from the end of a name. That takes in "."
        // and "..", which are no names of files.
        if last == DOT || last == SPACE {
            return false;
        }
        // Cannot be in a name, and separates names in an ordinary path.
        if name.iter().any(|&unit| is_separator(unit)) {
            return false;
        }
        !is_device(name)
    }

    fn ascii_upper(unit: u16) -> u16 {
        match u8::try_from(unit) {
            Ok(byte) => u16::from(byte.to_ascii_uppercase()),
            Err(_) => unit,
        }
    }

    /// Whether Windows takes a name for a device, whatever folder it is
    /// said to be in: `NUL`, `con`, `COM1.txt`.
    ///
    /// Which names these are has changed between versions of Windows.
    /// This is the longest list, that of Microsoft's documentation of
    /// naming files: a name that an older Windows would read as a device
    /// is not written in the ordinary form on a newer one either.
    fn is_device(name: &[u16]) -> bool {
        // What counts is the name up to its first dot, without spaces at
        // its end, in either case.
        let stem = name.split(|&unit| unit == DOT).next().unwrap_or(name);
        let end = stem
            .iter()
            .rposition(|&unit| unit != SPACE)
            .map_or(0, |last| last + 1);
        let stem: Vec<u16> = stem[..end].iter().map(|&unit| ascii_upper(unit)).collect();
        let is = |text: &str| stem.iter().copied().eq(text.encode_utf16());
        if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
            .into_iter()
            .any(is)
        {
            return true;
        }
        // COM and LPT with one digit, also one of the three superscript
        // digits that Windows takes for it.
        let [port @ .., digit] = stem.as_slice() else {
            return false;
        };
        let is_port = |text: &str| port.iter().copied().eq(text.encode_utf16());
        let is_digit = (u16::from(b'0')..=u16::from(b'9')).contains(digit)
            || [0x00b9, 0x00b2, 0x00b3].contains(digit);
        is_digit && (is_port("COM") || is_port("LPT"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn wide(text: &str) -> Vec<u16> {
            text.encode_utf16().collect()
        }

        fn text(wide: &[u16]) -> String {
            String::from_utf16(wide).unwrap()
        }

        /// A process whose current folder is `current`, and whose current
        /// folder on every drive is `<drive>:\on-<drive>`.
        struct In(&'static str);

        impl Start for In {
            fn current(&self) -> io::Result<Vec<u16>> {
                Ok(wide(self.0))
            }

            fn on_drive(&self, letter: u16) -> io::Result<Vec<u16>> {
                let letter = char::from(u8::try_from(letter).unwrap());
                Ok(wide(&format!(r"{letter}:\on-{letter}")))
            }
        }

        fn exact_in(current: &'static str, path: &str) -> Result<String, String> {
            exact(&wide(path), &In(current))
                .map(|made| text(&made))
                .map_err(|error| error.to_string())
        }

        fn made(path: &str) -> String {
            exact_in(r"C:\work", path).unwrap()
        }

        #[test]
        fn a_full_path_gets_the_prefix_and_keeps_its_names() {
            assert_eq!(made(r"C:\dir\file.txt"), r"\\?\C:\dir\file.txt");
            assert_eq!(made(r"c:\Dir\File.TXT"), r"\\?\c:\Dir\File.TXT");
            assert_eq!(made(r"C:\"), r"\\?\C:\");
            assert_eq!(made(r"C:\dir\"), r"\\?\C:\dir");
        }

        #[test]
        fn names_that_windows_reads_as_something_else_stay_as_they_are() {
            assert_eq!(made(r"C:\dir\setup.exe."), r"\\?\C:\dir\setup.exe.");
            assert_eq!(made(r"C:\dir\invoice.exe "), r"\\?\C:\dir\invoice.exe ");
            assert_eq!(made(r"C:\dir\NUL"), r"\\?\C:\dir\NUL");
            assert_eq!(made(r"C:\dir.\COM1\aux.txt"), r"\\?\C:\dir.\COM1\aux.txt");
            assert_eq!(made(r"C:\dir\..."), r"\\?\C:\dir\...");
        }

        #[test]
        fn dots_and_slashes_are_worked_out_from_the_text() {
            assert_eq!(made("C:/dir//sub/./file"), r"\\?\C:\dir\sub\file");
            assert_eq!(made(r"C:\dir\sub\..\file."), r"\\?\C:\dir\file.");
            assert_eq!(made(r"C:\..\..\file"), r"\\?\C:\file");
            assert_eq!(made(r"C:\dir\sub\..\.."), r"\\?\C:\");
        }

        #[test]
        fn a_share_gets_the_form_for_shares() {
            assert_eq!(
                made(r"\\server\share\dir\..\file "),
                r"\\?\UNC\server\share\file "
            );
            assert_eq!(made(r"\\server\share"), r"\\?\UNC\server\share\");
            assert_eq!(made("//server/share/a/b"), r"\\?\UNC\server\share\a\b");
        }

        #[test]
        fn a_path_that_is_not_full_starts_from_the_current_folder() {
            assert_eq!(made("file."), r"\\?\C:\work\file.");
            assert_eq!(made(r"sub\file"), r"\\?\C:\work\sub\file");
            assert_eq!(made(r"..\file"), r"\\?\C:\file");
            assert_eq!(made("."), r"\\?\C:\work");
            assert_eq!(made(r"sub\.."), r"\\?\C:\work");
            assert_eq!(made(".."), r"\\?\C:\");
            // The current folder is taken as it is named, not read again.
            assert_eq!(
                exact_in(r"\\?\C:\work.", "file").unwrap(),
                r"\\?\C:\work.\file"
            );
            assert_eq!(
                exact_in(r"\\server\share\deep", r"..\file").unwrap(),
                r"\\?\UNC\server\share\file"
            );
        }

        #[test]
        fn a_path_from_the_top_starts_where_the_current_folder_is() {
            assert_eq!(
                exact_in(r"D:\work\deep", r"\dir\file").unwrap(),
                r"\\?\D:\dir\file"
            );
            assert_eq!(
                exact_in(r"\\server\share\deep", "/dir/file").unwrap(),
                r"\\?\UNC\server\share\dir\file"
            );
            assert_eq!(exact_in(r"D:\work", r"\").unwrap(), r"\\?\D:\");
        }

        #[test]
        fn a_path_on_a_drive_that_is_not_full_starts_from_that_drives_folder() {
            assert_eq!(made("D:file."), r"\\?\D:\on-D\file.");
            assert_eq!(made("D:"), r"\\?\D:\on-D");
            assert_eq!(made(r"D:..\file"), r"\\?\D:\file");
        }

        #[test]
        fn a_path_in_the_literal_form_is_left_alone() {
            for path in [
                r"\\?\C:\dir\setup.exe.",
                r"\\?\C:\",
                r"\\?\C:\dir\..\odd/name",
                r"\\?\UNC\server\share\file ",
                r"\\?\unc\server\share",
            ] {
                assert_eq!(made(path), path);
            }
        }

        #[test]
        fn devices_and_the_other_literal_forms_are_turned_down() {
            for path in [
                r"\\.\NUL",
                r"\\.\C:\dir\file",
                "//./pipe/name",
                r"\\?/C:\dir",
                "//?/C:/dir",
                r"\\?\GLOBALROOT\Device\HarddiskVolume3\file",
                r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}\file",
                r"\\?\C:dir",
                r"\\?\C:",
                r"\\?\UNC\server",
                r"\\?\UNC\\share\file",
                r"\\?\",
                r"\\server",
                r"\\server\",
                r"\\\share\file",
                "",
                "C:\\dir\\a\0b",
            ] {
                assert!(exact_in(r"C:\work", path).is_err(), "{path:?}");
            }
        }

        #[test]
        fn the_current_folder_has_to_be_a_full_path() {
            assert!(exact_in("work", "file").is_err());
            assert!(exact_in(r"\\.\C:\work", "file").is_err());
            // A full path does not ask for it.
            assert_eq!(exact_in("work", r"C:\file").unwrap(), r"\\?\C:\file");
        }

        fn ordinary(path: &str) -> Option<String> {
            shown(&wide(path)).map(|shown| text(&shown))
        }

        #[test]
        fn an_ordinary_name_is_shown_without_the_prefix() {
            assert_eq!(
                ordinary(r"\\?\C:\dir\file.txt").as_deref(),
                Some(r"C:\dir\file.txt")
            );
            assert_eq!(ordinary(r"\\?\C:\").as_deref(), Some(r"C:\"));
            assert_eq!(ordinary(r"\\?\C:\dir\").as_deref(), Some(r"C:\dir"));
            assert_eq!(
                ordinary(r"\\?\UNC\server\share\dir\file").as_deref(),
                Some(r"\\server\share\dir\file")
            );
            assert_eq!(
                ordinary(r"\\?\UNC\server\share").as_deref(),
                Some(r"\\server\share\")
            );
            // Not what Windows takes for devices, only close to it.
            for name in ["COM10", "nulls.txt", "console", "LPT", "aux2", "a.nul"] {
                let path = format!(r"\\?\C:\dir\{name}");
                assert_eq!(ordinary(&path), Some(format!(r"C:\dir\{name}")), "{name}");
            }
        }

        #[test]
        fn a_path_with_a_name_that_would_be_read_differently_keeps_the_prefix() {
            for path in [
                r"\\?\C:\dir\setup.exe.",
                r"\\?\C:\dir\invoice.exe ",
                r"\\?\C:\dir.\file.txt",
                r"\\?\C:\dir\NUL",
                r"\\?\C:\dir\nul.txt",
                r"\\?\C:\dir\Com1",
                "\\\\?\\C:\\dir\\LPT\u{b9}.log",
                r"\\?\C:\dir\aux .txt",
                r"\\?\C:\dir\CONIN$",
                r"\\?\C:\dir\..\file",
                r"\\?\C:\dir\.\file",
                r"\\?\C:\dir\\file",
                r"\\?\C:\dir\odd/name",
                r"\\?\UNC\server\share\file.",
            ] {
                assert_eq!(ordinary(path), None, "{path:?}");
            }
        }

        #[test]
        fn what_is_not_a_literal_path_on_a_drive_or_a_share_is_left_alone() {
            for path in [
                r"C:\dir\file.txt",
                r"\\server\share\file",
                "relative",
                r"\\?\GLOBALROOT\Device\file",
                r"\\?\C:",
                r"\\.\NUL",
                "",
            ] {
                assert_eq!(ordinary(path), None, "{path:?}");
            }
        }

        #[test]
        fn what_is_shown_names_the_file_it_was_made_from() {
            // The property the two forms are for: the exact form of what
            // a report shows is the path the file was opened by.
            for path in [
                r"\\?\C:\dir\file.txt",
                r"\\?\C:\dir\setup.exe.",
                r"\\?\C:\dir.\NUL",
                r"\\?\C:\",
                r"\\?\UNC\server\share\dir\file ",
                r"\\?\UNC\server\share\dir\file",
            ] {
                let seen = ordinary(path).unwrap_or_else(|| path.to_owned());
                assert_eq!(made(&seen), path, "shown as {seen:?}");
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
                assert!(is_device(&wide(name)), "{name:?}");
            }
            for name in [
                "NULL", "CONSOLE", "COM", "COM10", "LPT", "LPT12", "COMA", "a.NUL", "xCON",
                "file.txt", "", "COM1x",
            ] {
                assert!(!is_device(&wide(name)), "{name:?}");
            }
        }

        #[test]
        fn a_name_is_read_as_written_unless_windows_changes_it() {
            for name in ["file.txt", "a b", ".hidden", "a.b.c", "nul2", "COM", "x"] {
                assert!(reads_as_written(&wide(name)), "{name:?}");
            }
            for name in [
                "",
                "file.",
                "file ",
                "file. .",
                ".",
                "..",
                "NUL",
                "nul",
                "NUL.txt",
                "nul .txt",
                "CON",
                "PRN",
                "AUX",
                "COM1",
                "com9.log",
                "COM0",
                "LPT1",
                "LPT\u{b2}",
                "CONIN$",
                "conout$",
                "a/b",
                r"a\b",
            ] {
                assert!(!reads_as_written(&wide(name)), "{name:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_about_a_name_is_about_windows_on_every_system() {
        assert!(windows_reads_as_written("report.pdf"));
        assert!(!windows_reads_as_written("report.pdf."));
        assert!(!windows_reads_as_written("NUL"));
    }

    #[test]
    fn a_literal_path_is_known_by_its_start() {
        assert!(is_literal(Path::new(r"\\?\C:\dir\file ")));
        assert!(!is_literal(Path::new(r"C:\dir\file")));
        assert!(!is_literal(Path::new("/home/me/file")));
    }

    #[cfg(not(windows))]
    #[test]
    fn elsewhere_a_path_is_made_full_and_shown_as_it_is() {
        let made = exact(Path::new("some/file.")).unwrap();
        assert!(made.is_absolute());
        assert!(made.ends_with("some/file."));
        assert_eq!(shown(&made), made.as_path());
        assert_eq!(into_shown(made.clone()), made);
        assert!(exact(Path::new("")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn on_windows_the_two_forms_are_made_from_real_paths() {
        let made = exact(Path::new(r"C:\Windows\System32\..\notepad.exe.")).unwrap();
        assert_eq!(made, Path::new(r"\\?\C:\Windows\notepad.exe."));
        assert_eq!(shown(&made), made.as_path());
        let plain = exact(Path::new("C:/Windows/notepad.exe")).unwrap();
        assert_eq!(plain, Path::new(r"\\?\C:\Windows\notepad.exe"));
        assert_eq!(shown(&plain), Path::new(r"C:\Windows\notepad.exe"));
        assert_eq!(into_shown(plain), PathBuf::from(r"C:\Windows\notepad.exe"));
        // A path that is not full starts from the current folder, which
        // is a full path here.
        let here = exact(Path::new("some-file.")).unwrap();
        assert!(is_literal(&here), "{}", here.display());
        assert!(here.ends_with("some-file."), "{}", here.display());
        assert!(exact(Path::new(r"\\.\NUL")).is_err());
        assert!(exact(Path::new("")).is_err());
    }
}
